package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tranhoangtu-it/twokey/internal/rules"
	"github.com/tranhoangtu-it/twokey/internal/runenv"
)

func TestEveryReplayScenarioIsHeld(t *testing.T) {
	engine, err := loadEngine("")
	if err != nil {
		t.Fatal(err)
	}
	for name, sc := range scenarios {
		err := explain(io.Discard, engine, sc.method, sc.url, sc.header, []byte(sc.body))
		if !errors.Is(err, errHeld) {
			t.Errorf("scenario %q is not held (err=%v)", name, err)
		}
	}
}

func TestExplainPassesSafeRequests(t *testing.T) {
	engine, err := loadEngine("")
	if err != nil {
		t.Fatal(err)
	}
	if err := explain(io.Discard, engine, "GET", "https://api.github.com/repos/a/b", nil, nil); err != nil {
		t.Fatalf("safe GET should pass, got %v", err)
	}
	if err := explain(io.Discard, engine, "GET", "not a url", nil, nil); err == nil || errors.Is(err, errHeld) {
		t.Fatalf("bad URL must be a usage error, got %v", err)
	}
}

func TestRequireLoopback(t *testing.T) {
	for addr, ok := range map[string]bool{
		"127.0.0.1:7171": true, "localhost:1": true, "[::1]:7171": true,
		"0.0.0.0:7171": false, ":7171": false, "192.168.1.5:7171": false, "nope": false,
	} {
		if err := requireLoopback(addr); (err == nil) != ok {
			t.Errorf("requireLoopback(%q) err=%v, want ok=%v", addr, err, ok)
		}
	}
}

func TestCurlHomeKeepsUserConfigAndAddsRevokeBestEffort(t *testing.T) {
	user := t.TempDir()
	if err := os.WriteFile(filepath.Join(user, ".curlrc"), []byte("user-agent = \"me\"\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CURL_HOME", user)
	dir, err := curlHome(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, ".curlrc"))
	if err != nil {
		t.Fatal(err)
	}
	got := string(data)
	if !strings.HasPrefix(got, "user-agent = \"me\"\n") || !strings.HasSuffix(got, "ssl-revoke-best-effort\n") {
		t.Fatalf("unexpected curlrc:\n%s", got)
	}
}

func TestStrictRunArgs(t *testing.T) {
	args := strings.Join(strictRunArgs("node:22", "/proj", "/h/.twokey", "twokey-gw-7171", true, false,
		[]string{"claude", "--yes"}), " ")
	for _, want := range []string{
		"--network " + strictNetwork, "-i", "/proj:/work", "-w /work",
		"HTTPS_PROXY=http://twokey-gw-7171:7171", "/twokey/ca.pem:ro", "node:22 claude --yes",
	} {
		if !strings.Contains(args, want) {
			t.Errorf("missing %q in: %s", want, args)
		}
	}
	for _, secret := range []string{"ca-key.pem", "ntfy-topic"} {
		if strings.Contains(args, secret) {
			t.Fatalf("%s must never be mounted into the agent container: %s", secret, args)
		}
	}
	if strings.Contains(args, " -t ") {
		t.Error("no TTY flag when not attached to a terminal")
	}
}

func TestPhoneTopicIsPersistentAndPrivate(t *testing.T) {
	dir := t.TempDir()
	t1, err := phoneTopic(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	t2, _ := phoneTopic(dir, false)
	if t1 != t2 || len(t1) < 16 {
		t.Fatalf("topic must be stable and long: %q %q", t1, t2)
	}
	t3, _ := phoneTopic(dir, true)
	if t3 == t1 {
		t.Fatal("rotate must produce a new topic")
	}
	if _, err := os.Stat(filepath.Join(dir, phoneTopicFile)); err != nil {
		t.Fatal(err)
	}
}

func TestExplainJSONOutput(t *testing.T) {
	engine, err := loadEngine("")
	if err != nil {
		t.Fatal(err)
	}
	var heldBuf bytes.Buffer
	err = explainWithFormat(&heldBuf, engine, "DELETE", "https://api.openai.com/v1/files/file-123", nil, nil, true)
	if !errors.Is(err, errHeld) {
		t.Fatalf("expected errHeld, got %v", err)
	}
	var heldRes explainJSONResult
	if err := json.Unmarshal(heldBuf.Bytes(), &heldRes); err != nil {
		t.Fatalf("invalid json: %v\n%s", err, heldBuf.String())
	}
	if !heldRes.Hold || !heldRes.Watched || len(heldRes.Matches) != 1 || heldRes.Matches[0].RuleID != "openai.file.delete" {
		t.Fatalf("unexpected held JSON: %+v", heldRes)
	}

	var safeBuf bytes.Buffer
	if err := explainWithFormat(&safeBuf, engine, "POST", "https://api.openai.com/v1/chat/completions", nil, nil, true); err != nil {
		t.Fatalf("safe openai POST failed: %v", err)
	}
	var safeRes explainJSONResult
	if err := json.Unmarshal(safeBuf.Bytes(), &safeRes); err != nil {
		t.Fatalf("invalid safe json: %v", err)
	}
	if safeRes.Hold || !safeRes.Watched || len(safeRes.Matches) != 0 {
		t.Fatalf("unexpected safe JSON: %+v", safeRes)
	}
}

func TestRulesJSONOutput(t *testing.T) {
	engine, err := loadEngine("")
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := writeRules(&buf, engine, true); err != nil {
		t.Fatal(err)
	}
	var rows []ruleJSON
	if err := json.Unmarshal(buf.Bytes(), &rows); err != nil {
		t.Fatalf("invalid rules json: %v\n%s", err, buf.String())
	}
	seen := map[string]bool{}
	for _, r := range rows {
		seen[r.Provider] = true
	}
	for _, want := range []string{"openai", "stripe", "dockerhub", "auth0", "huggingface"} {
		if !seen[want] {
			t.Errorf("missing provider %q in rules JSON output", want)
		}
	}
}

func TestRulesProviderAndSeverityFilters(t *testing.T) {
	engine, err := loadEngine("")
	if err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	if err := writeRulesFiltered(&buf, engine, "auth0", "critical", true); err != nil {
		t.Fatal(err)
	}
	var rows []ruleJSON
	if err := json.Unmarshal(buf.Bytes(), &rows); err != nil {
		t.Fatalf("invalid filtered json: %v\n%s", err, buf.String())
	}
	if len(rows) != 3 {
		t.Fatalf("expected 3 critical auth0 rules, got %d (%+v)", len(rows), rows)
	}
	for _, r := range rows {
		if r.Provider != "auth0" || r.Severity != "critical" {
			t.Fatalf("unexpected filtered row: %+v", r)
		}
	}

	var hfBuf bytes.Buffer
	if err := writeRulesFiltered(&hfBuf, engine, "huggingface", "", false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(hfBuf.String(), "4 rules across 1 providers") {
		t.Fatalf("unexpected huggingface filtered summary:\n%s", hfBuf.String())
	}

	if err := writeRulesFiltered(&bytes.Buffer{}, engine, "", "bogus", false); err == nil {
		t.Fatal("expected invalid severity error")
	}
}

func TestExplainFromHTTPFile(t *testing.T) {
	httpPath := filepath.Join(t.TempDir(), "linear-delete.http")
	content := strings.Join([]string{
		"POST https://api.linear.app/graphql",
		"Content-Type: application/json",
		"",
		`{"query":"mutation { issueDelete(id: \"iss_42\") { success } }"}`,
		"###",
		"GET https://api.linear.app/graphql",
	}, "\n")
	if err := os.WriteFile(httpPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	raw, err := os.ReadFile(httpPath)
	if err != nil {
		t.Fatal(err)
	}
	req, fullURL, err := rules.ParseHTTPRequest(raw)
	if err != nil {
		t.Fatalf("ParseHTTPRequest failed: %v", err)
	}

	engine, err := loadEngine("")
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	err = explainWithFormat(&buf, engine, req.Method, fullURL, req.Header, req.Body, true)
	if !errors.Is(err, errHeld) {
		t.Fatalf("expected errHeld, got %v", err)
	}
	var res explainJSONResult
	if err := json.Unmarshal(buf.Bytes(), &res); err != nil {
		t.Fatalf("invalid json: %v\n%s", err, buf.String())
	}
	if !res.Hold || len(res.Matches) != 1 || res.Matches[0].RuleID != "linear.issue.delete" || res.Matches[0].Resource != "iss_42" {
		t.Fatalf("unexpected explain --http result: %+v", res)
	}

	if err := cmdExplain([]string{"--http", httpPath, "--url", "https://example.com"}); err == nil {
		t.Fatal("expected error when passing both --http and --url")
	}
}

func TestExplainWithAllowlist(t *testing.T) {
	allowYAML := []byte(strings.Join([]string{
		"allow:",
		"  - rule: fastly.purge.all",
		"    resource: SU1Z0isxP7zGVKX40Z1234",
		"    reason: staging CDN purge allowed in CI",
	}, "\n"))
	allows, err := rules.ParseAllow(allowYAML)
	if err != nil {
		t.Fatal(err)
	}

	engine, err := loadEngine("")
	if err != nil {
		t.Fatal(err)
	}

	// Matching allow entry suppresses hold and records suppressed match in JSON
	var jsonBuf bytes.Buffer
	if err := explainWithAllow(&jsonBuf, engine, "POST", "https://api.fastly.com/service/SU1Z0isxP7zGVKX40Z1234/purge_all", nil, nil, allows, true); err != nil {
		t.Fatalf("expected allowed purge to pass, got %v", err)
	}
	var res explainJSONResult
	if err := json.Unmarshal(jsonBuf.Bytes(), &res); err != nil {
		t.Fatalf("invalid json: %v\n%s", err, jsonBuf.String())
	}
	if res.Hold || len(res.Matches) != 0 || len(res.Suppressed) != 1 || res.Suppressed[0].RuleID != "fastly.purge.all" {
		t.Fatalf("unexpected explain allow result: %+v", res)
	}

	// Text output explains why it passed
	var textBuf bytes.Buffer
	if err := explainWithAllow(&textBuf, engine, "POST", "https://api.fastly.com/service/SU1Z0isxP7zGVKX40Z1234/purge_all", nil, nil, allows, false); err != nil {
		t.Fatalf("expected allowed purge text output to pass, got %v", err)
	}
	if !strings.Contains(textBuf.String(), "allowed by allowlist (fastly.purge.all)") {
		t.Fatalf("expected allowlist note in output, got:\n%s", textBuf.String())
	}

	// Non-matching resource stays held; missing --allow file fails
	if err := explainWithAllow(&bytes.Buffer{}, engine, "DELETE", "https://api.confluent.cloud/cmk/v2/clusters/lkc-prod", nil, nil, allows, false); !errors.Is(err, errHeld) {
		t.Fatalf("expected unmatched confluent cluster delete to stay held, got %v", err)
	}

	allowPath := filepath.Join(t.TempDir(), "allow.yaml")
	if err := os.WriteFile(allowPath, allowYAML, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := cmdExplain([]string{"--method", "POST", "--url", "https://api.fastly.com/service/SU1Z0isxP7zGVKX40Z1234/purge_all", "--allow", allowPath}); err != nil {
		t.Fatalf("cmdExplain --allow failed: %v", err)
	}
	if err := cmdExplain([]string{"--method", "GET", "--url", "https://api.fastly.com/service/x", "--allow", filepath.Join(t.TempDir(), "missing.yaml")}); err == nil {
		t.Fatal("expected error when --allow file does not exist")
	}
}

func TestAllowListDetectsTrustedModifiedAndMissing(t *testing.T) {
	home := t.TempDir()
	work := t.TempDir()
	allowA := filepath.Join(work, "a.yaml")
	allowB := filepath.Join(work, "b.yaml")
	yamlA := "allow:\n  - rule: grafana.dashboard.delete\n    resource: dash-*\n    reason: temp\n"
	yamlB := "allow:\n  - rule: scaleway.instance.delete\n    resource: fr-par-1/*\n"
	if err := os.WriteFile(allowA, []byte(yamlA), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(allowB, []byte(yamlB), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := trustAllow(home, allowA); err != nil {
		t.Fatal(err)
	}
	if _, err := trustAllow(home, allowB); err != nil {
		t.Fatal(err)
	}
	// Modify allowA after trusting, delete allowB
	if err := os.WriteFile(allowA, []byte(yamlA+"  - rule: fastly.purge.all\n    resource: s1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(allowB); err != nil {
		t.Fatal(err)
	}

	var jsonBuf bytes.Buffer
	if err := writeAllowList(&jsonBuf, home, true); err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Trusted []trustedAllowEntry `json:"trusted"`
	}
	if err := json.Unmarshal(jsonBuf.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid json: %v\n%s", err, jsonBuf.String())
	}
	if len(parsed.Trusted) != 2 {
		t.Fatalf("expected 2 entries, got %+v", parsed.Trusted)
	}

	statuses := map[string]trustedAllowEntry{}
	for _, e := range parsed.Trusted {
		statuses[filepath.Base(e.Path)] = e
	}
	if statuses["a.yaml"].Status != "modified" || statuses["a.yaml"].Rules != 2 {
		t.Fatalf("expected a.yaml modified with 2 rules, got %+v", statuses["a.yaml"])
	}
	if statuses["b.yaml"].Status != "missing" {
		t.Fatalf("expected b.yaml missing, got %+v", statuses["b.yaml"])
	}

	var textBuf bytes.Buffer
	if err := writeAllowList(&textBuf, home, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(textBuf.String(), "modified") || !strings.Contains(textBuf.String(), "missing") {
		t.Fatalf("unexpected text allow list output:\n%s", textBuf.String())
	}
}

func TestRulesHostFilter(t *testing.T) {
	engine, err := loadEngine("")
	if err != nil {
		t.Fatal(err)
	}

	var sendgridJSON bytes.Buffer
	if err := writeRulesWithFilters(&sendgridJSON, engine, "", "", "sendgrid.com", true); err != nil {
		t.Fatal(err)
	}
	var sgRules []ruleJSON
	if err := json.Unmarshal(sendgridJSON.Bytes(), &sgRules); err != nil {
		t.Fatalf("invalid json: %v\n%s", err, sendgridJSON.String())
	}
	if len(sgRules) != 4 {
		t.Fatalf("expected 4 sendgrid rules, got %d: %+v", len(sgRules), sgRules)
	}

	var wildcardText bytes.Buffer
	if err := writeRulesWithFilters(&wildcardText, engine, "", "critical", "https://acme.grafana.net/api/datasources", false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(wildcardText.String(), "grafana.datasource.delete") || !strings.Contains(wildcardText.String(), "1 rules across 1 providers") {
		t.Fatalf("unexpected wildcard host filter output:\n%s", wildcardText.String())
	}

	var mailgunText bytes.Buffer
	if err := writeRulesWithFilters(&mailgunText, engine, "mailgun", "", "api.mailgun.net", false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(mailgunText.String(), "4 rules across 1 providers") {
		t.Fatalf("unexpected mailgun host filter output:\n%s", mailgunText.String())
	}
}

func TestRulesIDAndMethodFilters(t *testing.T) {
	engine, err := loadEngine("")
	if err != nil {
		t.Fatal(err)
	}

	var idJSON bytes.Buffer
	if err := writeRulesWithQuery(&idJSON, engine, ruleListFilter{
		ID:     "tailscale.*.delete",
		Method: "delete",
	}, true); err != nil {
		t.Fatal(err)
	}
	var tailscaleRules []ruleJSON
	if err := json.Unmarshal(idJSON.Bytes(), &tailscaleRules); err != nil {
		t.Fatalf("invalid json: %v\n%s", err, idJSON.String())
	}
	if len(tailscaleRules) != 4 {
		t.Fatalf("expected 4 tailscale delete rules, got %d: %+v", len(tailscaleRules), tailscaleRules)
	}

	var clerkText bytes.Buffer
	if err := writeRulesWithQuery(&clerkText, engine, ruleListFilter{
		Provider: "clerk",
		Method:   "POST",
	}, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(clerkText.String(), "0 rules across 0 providers") {
		t.Fatalf("expected 0 clerk POST rules, got:\n%s", clerkText.String())
	}

	var postBuf bytes.Buffer
	if err := writeRulesWithQuery(&postBuf, engine, ruleListFilter{
		ID:     "railway.volume.*",
		Method: "post",
	}, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(postBuf.String(), "railway.volume.delete") || !strings.Contains(postBuf.String(), "1 rules across 1 providers") {
		t.Fatalf("expected graphql mutation rule to match POST method, got:\n%s", postBuf.String())
	}
}

func TestRulesStatsHumanAndJSON(t *testing.T) {
	engine, err := loadEngine("")
	if err != nil {
		t.Fatal(err)
	}

	var jsonBuf bytes.Buffer
	if err := writeRulesWithQuery(&jsonBuf, engine, ruleListFilter{Stats: true}, true); err != nil {
		t.Fatal(err)
	}
	var report rulesStatsReport
	if err := json.Unmarshal(jsonBuf.Bytes(), &report); err != nil {
		t.Fatalf("invalid stats json: %v\n%s", err, jsonBuf.String())
	}
	if report.TotalRules != 453 || report.TotalProviders != 113 {
		t.Fatalf("expected 453 rules across 113 providers, got %d across %d", report.TotalRules, report.TotalProviders)
	}
	if report.ByProvider["clever-cloud"] != 4 || report.ByProvider["porter"] != 4 || report.ByProvider["zeabur"] != 4 || report.ByProvider["shuttle"] != 4 || report.ByProvider["coolify"] != 4 || report.ByProvider["aptible"] != 4 || report.ByProvider["qovery"] != 4 || report.ByProvider["depot"] != 4 || report.ByProvider["koyeb"] != 4 || report.ByProvider["northflank"] != 4 || report.ByProvider["raygun"] != 4 || report.ByProvider["mezmo"] != 4 || report.ByProvider["rollbar"] != 4 || report.ByProvider["bugsnag"] != 4 || report.ByProvider["opsgenie"] != 4 || report.ByProvider["betterstack"] != 4 || report.ByProvider["checkly"] != 4 || report.ByProvider["statuspage"] != 4 || report.ByProvider["honeycomb"] != 4 || report.ByProvider["newrelic"] != 4 || report.ByProvider["mixpanel"] != 4 || report.ByProvider["segment"] != 4 || report.ByProvider["contentful"] != 4 || report.ByProvider["calendly"] != 4 || report.ByProvider["webflow"] != 4 || report.ByProvider["zendesk"] != 4 || report.ByProvider["posthog"] != 4 || report.ByProvider["convex"] != 4 || report.ByProvider["discord"] != 4 || report.ByProvider["intercom"] != 4 || report.ByProvider["clickup"] != 4 || report.ByProvider["box"] != 4 || report.ByProvider["airtable"] != 4 || report.ByProvider["asana"] != 4 || report.ByProvider["shopify"] != 4 || report.ByProvider["hubspot"] != 4 || report.ByProvider["xai"] != 4 || report.ByProvider["langsmith"] != 4 || report.ByProvider["perplexity"] != 4 || report.ByProvider["deepgram"] != 4 || report.ByProvider["modal"] != 4 || report.ByProvider["cohere"] != 4 || report.ByProvider["meilisearch"] != 4 || report.ByProvider["weaviate"] != 4 || report.ByProvider["replicate"] != 4 || report.ByProvider["elevenlabs"] != 4 || report.ByProvider["fireworks"] != 4 || report.ByProvider["groq"] != 4 || report.ByProvider["together"] != 4 || report.ByProvider["mistral"] != 4 {
		t.Fatalf("missing new packs in stats: %+v", report.ByProvider)
	}

	var humanBuf bytes.Buffer
	if err := writeRulesWithQuery(&humanBuf, engine, ruleListFilter{Provider: "pulumi", Stats: true}, false); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Rules: 4 across 1 provider(s)", "critical: 2, high: 2", "Providers:", "pulumi             4"} {
		if !strings.Contains(humanBuf.String(), want) {
			t.Fatalf("missing %q in rules --stats output:\n%s", want, humanBuf.String())
		}
	}
}

func TestAllowCheckLifecycleAndJSON(t *testing.T) {
	home := t.TempDir()
	work := t.TempDir()
	allowFile := filepath.Join(work, "allow.yaml")
	validYAML := "allow:\n  - rule: doppler.project.delete\n    resource: staging-*\n    reason: ephemeral\n"

	// missing file -> status "missing" + non-nil error
	var missingBuf bytes.Buffer
	if err := writeAllowCheck(&missingBuf, home, allowFile, true); err == nil {
		t.Fatal("expected error for missing allow file")
	}
	var res struct {
		Status  string `json:"status"`
		Trusted bool   `json:"trusted"`
		Rules   int    `json:"rules"`
		SHA256  string `json:"sha256"`
	}
	if err := json.Unmarshal(missingBuf.Bytes(), &res); err != nil {
		t.Fatalf("invalid json: %v\n%s", err, missingBuf.String())
	}
	if res.Status != "missing" || res.Trusted {
		t.Fatalf("expected missing/untrusted, got %+v", res)
	}

	// invalid YAML -> status "invalid" + non-nil error
	if err := os.WriteFile(allowFile, []byte("allow:\n  - bad: [unclosed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var invalidBuf bytes.Buffer
	if err := writeAllowCheck(&invalidBuf, home, allowFile, true); err == nil {
		t.Fatal("expected error for invalid allow YAML")
	}
	if err := json.Unmarshal(invalidBuf.Bytes(), &res); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	if res.Status != "invalid" || res.Trusted || res.SHA256 == "" {
		t.Fatalf("expected invalid status with sha256, got %+v", res)
	}

	// valid but untrusted -> status "untrusted" + non-nil error
	if err := os.WriteFile(allowFile, []byte(validYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	var untrustedBuf bytes.Buffer
	if err := writeAllowCheck(&untrustedBuf, home, allowFile, true); err == nil {
		t.Fatal("expected error for untrusted allow file")
	}
	if err := json.Unmarshal(untrustedBuf.Bytes(), &res); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	if res.Status != "untrusted" || res.Trusted || res.Rules != 1 {
		t.Fatalf("expected untrusted with 1 rule, got %+v", res)
	}

	// trust -> status "trusted" + nil error
	if _, err := trustAllow(home, allowFile); err != nil {
		t.Fatal(err)
	}
	var trustedBuf bytes.Buffer
	if err := writeAllowCheck(&trustedBuf, home, allowFile, true); err != nil {
		t.Fatalf("expected trusted allow file to pass check: %v", err)
	}
	if err := json.Unmarshal(trustedBuf.Bytes(), &res); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	if res.Status != "trusted" || !res.Trusted || res.Rules != 1 || res.SHA256 == "" {
		t.Fatalf("expected trusted status, got %+v", res)
	}

	// mutate after trusting -> status "modified" + non-nil error (human output too)
	if err := os.WriteFile(allowFile, []byte(validYAML+"  - rule: algolia.index.delete\n    resource: dev_*\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var modBuf bytes.Buffer
	if err := writeAllowCheck(&modBuf, home, allowFile, false); err == nil {
		t.Fatal("expected error for modified allow file")
	}
	if !strings.Contains(modBuf.String(), "modified (2 rule(s))") {
		t.Fatalf("unexpected human check output: %q", modBuf.String())
	}
}

func TestExplainHTTPAllAndJSON(t *testing.T) {
	if err := cmdExplain([]string{"--all", "--url", "https://api.cloud.qdrant.io/x"}); err == nil {
		t.Fatal("expected error when --all is passed without --http")
	}

	httpDoc := strings.Join([]string{
		"# destructive cluster delete",
		"DELETE https://api.cloud.qdrant.io/api/cluster/v1/accounts/acct-1/clusters/cls-9",
		"###",
		"# safe read request",
		"GET https://api.cloudinary.com/v1_1/acme/folders/prod",
		"",
	}, "\n")
	items, err := rules.ParseHTTPRequests([]byte(httpDoc))
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 2 {
		t.Fatalf("expected 2 requests, got %d", len(items))
	}

	engine, err := loadEngine("")
	if err != nil {
		t.Fatal(err)
	}

	var jsonBuf bytes.Buffer
	if err := explainHTTPAll(&jsonBuf, engine, items, nil, true); !errors.Is(err, errHeld) {
		t.Fatalf("expected errHeld when multi-request fixture includes destructive call, got %v", err)
	}
	var results []explainJSONResult
	if err := json.Unmarshal(jsonBuf.Bytes(), &results); err != nil {
		t.Fatalf("invalid json: %v\n%s", err, jsonBuf.String())
	}
	if len(results) != 2 || !results[0].Hold || results[1].Hold {
		t.Fatalf("unexpected explain --all results: %+v", results)
	}

	var safeHuman bytes.Buffer
	if err := explainHTTPAll(&safeHuman, engine, items[1:], nil, false); err != nil {
		t.Fatalf("expected safe-only batch to pass, got %v", err)
	}
	if !strings.Contains(safeHuman.String(), "[1/1]") || !strings.Contains(safeHuman.String(), "would pass") {
		t.Fatalf("unexpected human batch output:\n%s", safeHuman.String())
	}
}

func TestRulesQueryFilterHumanStatsAndJSON(t *testing.T) {
	engine, err := loadEngine("")
	if err != nil {
		t.Fatal(err)
	}

	var jsonBuf bytes.Buffer
	if err := writeRulesWithQuery(&jsonBuf, engine, ruleListFilter{Query: "multi-tenant"}, true); err != nil {
		t.Fatal(err)
	}
	var matched []ruleJSON
	if err := json.Unmarshal(jsonBuf.Bytes(), &matched); err != nil {
		t.Fatalf("invalid json: %v\n%s", err, jsonBuf.String())
	}
	if len(matched) != 1 || matched[0].ID != "weaviate.tenants.delete" {
		t.Fatalf("expected weaviate.tenants.delete match, got %+v", matched)
	}

	var statsBuf bytes.Buffer
	if err := writeRulesWithQuery(&statsBuf, engine, ruleListFilter{Query: "meilisearch", Stats: true}, false); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Rules: 4 across 1 provider(s)", "meilisearch        4"} {
		if !strings.Contains(statsBuf.String(), want) {
			t.Fatalf("missing %q in stats output:\n%s", want, statsBuf.String())
		}
	}
}

func TestExplainHTTPAllOnlyHold(t *testing.T) {
	if err := cmdExplain([]string{"--only-hold", "--url", "https://api.replicate.com/v1/models/a/b"}); err == nil {
		t.Fatal("expected error when --only-hold is passed without --all")
	}

	httpDoc := strings.Join([]string{
		"# held replicate delete",
		"DELETE https://api.replicate.com/v1/models/acme/v1",
		"###",
		"# safe elevenlabs read",
		"GET https://api.elevenlabs.io/v1/voices/v1",
		"",
	}, "\n")
	items, err := rules.ParseHTTPRequests([]byte(httpDoc))
	if err != nil {
		t.Fatal(err)
	}
	engine, err := loadEngine("")
	if err != nil {
		t.Fatal(err)
	}

	var onlyHeldJSON bytes.Buffer
	if err := explainHTTPAllWithOptions(&onlyHeldJSON, engine, items, nil, true, true); !errors.Is(err, errHeld) {
		t.Fatalf("expected errHeld, got %v", err)
	}
	var filtered []explainJSONResult
	if err := json.Unmarshal(onlyHeldJSON.Bytes(), &filtered); err != nil {
		t.Fatalf("invalid json: %v\n%s", err, onlyHeldJSON.String())
	}
	if len(filtered) != 1 || !filtered[0].Hold || !strings.Contains(filtered[0].URL, "api.replicate.com") {
		t.Fatalf("expected only the 1 held request, got %+v", filtered)
	}

	var emptyHoldHuman bytes.Buffer
	if err := explainHTTPAllWithOptions(&emptyHoldHuman, engine, items[1:], nil, false, true); err != nil {
		t.Fatalf("expected safe batch with --only-hold to succeed, got %v", err)
	}
	if !strings.Contains(emptyHoldHuman.String(), "0 requests would be held") {
		t.Fatalf("unexpected --only-hold safe output:\n%s", emptyHoldHuman.String())
	}
}

func TestWriteEnvVarsShellsAndJSON(t *testing.T) {
	vars := []runenv.KV{
		{Key: "HTTPS_PROXY", Value: "http://127.0.0.1:7171"},
		{Key: "SSL_CERT_FILE", Value: "/tmp/ca's/cert.pem"},
	}

	var fishBuf bytes.Buffer
	if err := writeEnvVars(&fishBuf, vars, "fish", false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(fishBuf.String(), "set -gx HTTPS_PROXY 'http://127.0.0.1:7171'") {
		t.Fatalf("unexpected fish output:\n%s", fishBuf.String())
	}

	var cmdBuf bytes.Buffer
	if err := writeEnvVars(&cmdBuf, vars, "cmd", false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cmdBuf.String(), "set HTTPS_PROXY=http://127.0.0.1:7171") {
		t.Fatalf("unexpected cmd output:\n%s", cmdBuf.String())
	}

	var pwshBuf bytes.Buffer
	if err := writeEnvVars(&pwshBuf, vars, "pwsh", false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(pwshBuf.String(), "$env:SSL_CERT_FILE = '/tmp/ca''s/cert.pem'") {
		t.Fatalf("unexpected pwsh output:\n%s", pwshBuf.String())
	}

	var jsonBuf bytes.Buffer
	if err := writeEnvVars(&jsonBuf, vars, "ignored", true); err != nil {
		t.Fatal(err)
	}
	var parsed []envVarJSON
	if err := json.Unmarshal(jsonBuf.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid env json: %v\n%s", err, jsonBuf.String())
	}
	if len(parsed) != 2 || parsed[0].Key != "HTTPS_PROXY" {
		t.Fatalf("unexpected env json: %+v", parsed)
	}

	var badBuf bytes.Buffer
	if err := writeEnvVars(&badBuf, vars, "tcsh", false); err == nil {
		t.Fatal("expected error for unsupported shell")
	}
}

func TestRulesProvidersListHumanAndJSON(t *testing.T) {
	engine, err := loadEngine("")
	if err != nil {
		t.Fatal(err)
	}

	var humanBuf bytes.Buffer
	if err := writeRulesWithQuery(&humanBuf, engine, ruleListFilter{
		Severity:      "critical",
		Query:         "perplexity",
		ProvidersOnly: true,
	}, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(humanBuf.String(), "perplexity (2)") || !strings.Contains(humanBuf.String(), "1 provider(s) (2 rules)") {
		t.Fatalf("unexpected providers human output:\n%s", humanBuf.String())
	}

	var jsonBuf bytes.Buffer
	if err := writeRulesWithQuery(&jsonBuf, engine, ruleListFilter{
		Host:          "api.deepgram.com",
		ProvidersOnly: true,
	}, true); err != nil {
		t.Fatal(err)
	}
	var got []providerRuleCount
	if err := json.Unmarshal(jsonBuf.Bytes(), &got); err != nil {
		t.Fatalf("invalid providers json: %v\n%s", err, jsonBuf.String())
	}
	if len(got) != 1 || got[0].Provider != "deepgram" || got[0].Rules != 4 {
		t.Fatalf("unexpected providers json: %+v", got)
	}
}

func TestAllowListStatusFilterAndExitCode(t *testing.T) {
	home := t.TempDir()
	work := t.TempDir()
	allowA := filepath.Join(work, "a.yaml")
	allowB := filepath.Join(work, "b.yaml")
	allowText := "allow:\n  - rule: openai.file.delete\n    resource: file-demo\n"
	if err := os.WriteFile(allowA, []byte(allowText), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(allowB, []byte(allowText), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := trustAllow(home, allowA); err != nil {
		t.Fatal(err)
	}
	if _, err := trustAllow(home, allowB); err != nil {
		t.Fatal(err)
	}

	// All trusted -> --exit-code succeeds.
	var okBuf bytes.Buffer
	if err := writeAllowListWithOptions(&okBuf, home, allowListOptions{Status: "trusted", ExitCode: true}); err != nil {
		t.Fatalf("expected nil with all trusted, got %v", err)
	}

	// Drift a.yaml -> modified; filter by --status modified and assert --exit-code fails after JSON output.
	if err := os.WriteFile(allowA, []byte(allowText+"  - rule: xai.file.delete\n    resource: file-2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var modBuf bytes.Buffer
	err := writeAllowListWithOptions(&modBuf, home, allowListOptions{
		JSON:     true,
		Status:   " MODIFIED ",
		ExitCode: true,
	})
	if !errors.Is(err, errAllowDrift) {
		t.Fatalf("expected errAllowDrift, got %v", err)
	}
	var parsed struct {
		Trusted []trustedAllowEntry `json:"trusted"`
	}
	if jerr := json.Unmarshal(modBuf.Bytes(), &parsed); jerr != nil {
		t.Fatalf("invalid json: %v\n%s", jerr, modBuf.String())
	}
	if len(parsed.Trusted) != 1 || parsed.Trusted[0].Status != "modified" || filepath.Base(parsed.Trusted[0].Path) != "a.yaml" {
		t.Fatalf("expected only modified a.yaml, got %+v", parsed.Trusted)
	}

	// Invalid status returns an explicit error.
	var badBuf bytes.Buffer
	if err := writeAllowListWithOptions(&badBuf, home, allowListOptions{Status: "unknown"}); err == nil {
		t.Fatal("expected error for invalid --status")
	}
}

func TestRulesLimitFlag(t *testing.T) {
	engine, err := loadEngine("")
	if err != nil {
		t.Fatal(err)
	}

	var negBuf bytes.Buffer
	if err := writeRulesWithQuery(&negBuf, engine, ruleListFilter{Limit: -1}, false); err == nil {
		t.Fatal("expected error for negative --limit")
	}

	var jsonBuf bytes.Buffer
	if err := writeRulesWithQuery(&jsonBuf, engine, ruleListFilter{Provider: "airtable", Limit: 2}, true); err != nil {
		t.Fatal(err)
	}
	var got []ruleJSON
	if err := json.Unmarshal(jsonBuf.Bytes(), &got); err != nil {
		t.Fatalf("invalid json: %v\n%s", err, jsonBuf.String())
	}
	if len(got) != 2 {
		t.Fatalf("expected 2 rules with --limit 2, got %d", len(got))
	}
}

func TestReplayJSONListAndScenario(t *testing.T) {
	engine, err := loadEngine("")
	if err != nil {
		t.Fatal(err)
	}

	var listBuf bytes.Buffer
	if err := writeReplay(&listBuf, engine, "", true); err != nil {
		t.Fatal(err)
	}
	var listed []replayScenarioJSON
	if err := json.Unmarshal(listBuf.Bytes(), &listed); err != nil {
		t.Fatalf("invalid replay list json: %v\n%s", err, listBuf.String())
	}
	if len(listed) != len(scenarios) || listed[0].Name == "" {
		t.Fatalf("unexpected scenario list: %+v", listed)
	}

	var scenarioBuf bytes.Buffer
	if err := writeReplay(&scenarioBuf, engine, "pocketos", true); err != nil {
		t.Fatal(err)
	}
	var res replayVerdictJSON
	if err := json.Unmarshal(scenarioBuf.Bytes(), &res); err != nil {
		t.Fatalf("invalid replay verdict json: %v\n%s", err, scenarioBuf.String())
	}
	if res.Scenario != "pocketos" || !res.Verdict.Hold || len(res.Verdict.Matches) == 0 {
		t.Fatalf("expected pocketos to hold with match details, got %+v", res)
	}

	if err := cmdReplay([]string{"pocketos", "--live", "--json"}); err == nil {
		t.Fatal("expected error combining --live and --json")
	}
}

func TestRulesExcludeProviderFlag(t *testing.T) {
	engine, err := loadEngine("")
	if err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	if err := writeRulesWithQuery(&buf, engine, ruleListFilter{
		ExcludeProvider: "aws, GCP ",
		Stats:           true,
	}, true); err != nil {
		t.Fatal(err)
	}
	var stats rulesStatsReport
	if err := json.Unmarshal(buf.Bytes(), &stats); err != nil {
		t.Fatalf("invalid json: %v\n%s", err, buf.String())
	}
	if stats.ByProvider["aws"] != 0 || stats.ByProvider["gcp"] != 0 {
		t.Fatalf("expected aws and gcp excluded, got %+v", stats.ByProvider)
	}
	if stats.TotalProviders != 111 || stats.ByProvider["clever-cloud"] != 4 || stats.ByProvider["porter"] != 4 || stats.ByProvider["zeabur"] != 4 || stats.ByProvider["shuttle"] != 4 || stats.ByProvider["coolify"] != 4 || stats.ByProvider["aptible"] != 4 || stats.ByProvider["qovery"] != 4 || stats.ByProvider["depot"] != 4 || stats.ByProvider["koyeb"] != 4 || stats.ByProvider["northflank"] != 4 || stats.ByProvider["raygun"] != 4 || stats.ByProvider["mezmo"] != 4 || stats.ByProvider["rollbar"] != 4 || stats.ByProvider["bugsnag"] != 4 || stats.ByProvider["opsgenie"] != 4 || stats.ByProvider["betterstack"] != 4 || stats.ByProvider["checkly"] != 4 || stats.ByProvider["statuspage"] != 4 || stats.ByProvider["honeycomb"] != 4 || stats.ByProvider["newrelic"] != 4 || stats.ByProvider["mixpanel"] != 4 || stats.ByProvider["segment"] != 4 || stats.ByProvider["contentful"] != 4 || stats.ByProvider["calendly"] != 4 || stats.ByProvider["webflow"] != 4 || stats.ByProvider["zendesk"] != 4 || stats.ByProvider["posthog"] != 4 || stats.ByProvider["convex"] != 4 {
		t.Fatalf("expected 111 remaining providers including clever-cloud and porter, got %d providers", stats.TotalProviders)
	}
}

func TestRulesSortFlag(t *testing.T) {
	engine, err := loadEngine("")
	if err != nil {
		t.Fatal(err)
	}

	if err := writeRulesWithQuery(&bytes.Buffer{}, engine, ruleListFilter{Sort: "bogus"}, false); err == nil {
		t.Fatal("expected error for invalid --sort")
	}

	var sevBuf bytes.Buffer
	if err := writeRulesWithQuery(&sevBuf, engine, ruleListFilter{
		Provider: "posthog",
		Sort:     "severity",
	}, true); err != nil {
		t.Fatal(err)
	}
	var sevRules []ruleJSON
	if err := json.Unmarshal(sevBuf.Bytes(), &sevRules); err != nil {
		t.Fatal(err)
	}
	if len(sevRules) != 4 || sevRules[0].ID != "posthog.project.delete" || sevRules[1].ID != "posthog.cohort.delete" {
		t.Fatalf("unexpected severity-sorted posthog rules: %+v", sevRules)
	}

	var idBuf bytes.Buffer
	if err := writeRulesWithQuery(&idBuf, engine, ruleListFilter{
		Provider: "convex",
		Sort:     "id",
	}, true); err != nil {
		t.Fatal(err)
	}
	var idRules []ruleJSON
	if err := json.Unmarshal(idBuf.Bytes(), &idRules); err != nil {
		t.Fatal(err)
	}
	if len(idRules) != 4 || idRules[0].ID != "convex.custom-domain.delete" || idRules[3].ID != "convex.table.delete" {
		t.Fatalf("unexpected id-sorted convex rules: %+v", idRules)
	}
}

func TestRulesExitCodeFlag(t *testing.T) {
	engine, err := loadEngine("")
	if err != nil {
		t.Fatal(err)
	}

	var emptyBuf bytes.Buffer
	err = writeRulesWithQuery(&emptyBuf, engine, ruleListFilter{
		Provider: "nonexistent-provider-xyz",
		ExitCode: true,
	}, true)
	if !errors.Is(err, errNoMatchingRules) {
		t.Fatalf("expected errNoMatchingRules on empty filtered set, got %v", err)
	}
	if strings.TrimSpace(emptyBuf.String()) != "[]" {
		t.Fatalf("expected JSON [] rendered before error exit, got %q", emptyBuf.String())
	}

	var matchBuf bytes.Buffer
	if err := writeRulesWithQuery(&matchBuf, engine, ruleListFilter{
		Provider: "webflow",
		ExitCode: true,
	}, true); err != nil {
		t.Fatalf("expected nil with matching webflow rules, got %v", err)
	}
}

func TestRulesMinSeverityFlag(t *testing.T) {
	engine, err := loadEngine("")
	if err != nil {
		t.Fatal(err)
	}

	err = writeRulesWithQuery(&bytes.Buffer{}, engine, ruleListFilter{MinSeverity: "severe"}, false)
	if err == nil || !strings.Contains(err.Error(), "--min-severity") {
		t.Fatalf("expected invalid --min-severity error, got %v", err)
	}

	var buf bytes.Buffer
	if err := writeRulesWithQuery(&buf, engine, ruleListFilter{
		Provider:    "contentful",
		MinSeverity: "critical",
		Sort:        "id",
	}, true); err != nil {
		t.Fatal(err)
	}
	var got []ruleJSON
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].ID != "contentful.environment.delete" || got[1].ID != "contentful.space.delete" {
		t.Fatalf("unexpected critical-or-above contentful rules: %+v", got)
	}

	var calBuf bytes.Buffer
	if err := writeRulesWithQuery(&calBuf, engine, ruleListFilter{
		Provider:    "calendly",
		MinSeverity: "high",
	}, true); err != nil {
		t.Fatal(err)
	}
	var calGot []ruleJSON
	if err := json.Unmarshal(calBuf.Bytes(), &calGot); err != nil {
		t.Fatal(err)
	}
	if len(calGot) != 4 {
		t.Fatalf("expected 4 calendly rules >= high, got %d", len(calGot))
	}
}

func TestRulesPathFlag(t *testing.T) {
	engine, err := loadEngine("")
	if err != nil {
		t.Fatal(err)
	}

	var segBuf bytes.Buffer
	if err := writeRulesWithQuery(&segBuf, engine, ruleListFilter{
		Provider: "segment",
		Path:     "/WAREHOUSES",
	}, true); err != nil {
		t.Fatal(err)
	}
	var segGot []ruleJSON
	if err := json.Unmarshal(segBuf.Bytes(), &segGot); err != nil {
		t.Fatal(err)
	}
	if len(segGot) != 1 || segGot[0].ID != "segment.warehouse.delete" {
		t.Fatalf("expected segment.warehouse.delete for --path /WAREHOUSES, got %+v", segGot)
	}

	var mpBuf bytes.Buffer
	if err := writeRulesWithQuery(&mpBuf, engine, ruleListFilter{
		Provider: "mixpanel",
		Path:     "/api/app/projects",
		Sort:     "id",
	}, true); err != nil {
		t.Fatal(err)
	}
	var mpGot []ruleJSON
	if err := json.Unmarshal(mpBuf.Bytes(), &mpGot); err != nil {
		t.Fatal(err)
	}
	if len(mpGot) != 3 || mpGot[0].ID != "mixpanel.board.delete" || mpGot[1].ID != "mixpanel.cohort.delete" || mpGot[2].ID != "mixpanel.project.delete" {
		t.Fatalf("unexpected mixpanel --path matches: %+v", mpGot)
	}
}

func TestRulesReverseFlag(t *testing.T) {
	engine, err := loadEngine("")
	if err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	if err := writeRulesWithQuery(&buf, engine, ruleListFilter{
		Provider: "convex",
		Sort:     "id",
		Reverse:  true,
		Limit:    2,
	}, true); err != nil {
		t.Fatal(err)
	}
	var got []ruleJSON
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].ID != "convex.table.delete" || got[1].ID != "convex.project.delete" {
		t.Fatalf("unexpected reversed convex rules: %+v", got)
	}

	var provBuf bytes.Buffer
	if err := writeRulesWithQuery(&provBuf, engine, ruleListFilter{
		Query:         "zeabur",
		ProvidersOnly: true,
		Reverse:       true,
	}, true); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(provBuf.String(), `"zeabur"`) {
		t.Fatalf("expected zeabur in reversed provider summary: %s", provBuf.String())
	}
}

func TestRulesExcludeIDFlag(t *testing.T) {
	engine, err := loadEngine("")
	if err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	if err := writeRulesWithQuery(&buf, engine, ruleListFilter{
		Provider:  "porter",
		ExcludeID: "porter.app.*, porter.addon.delete",
		Sort:      "id",
	}, true); err != nil {
		t.Fatal(err)
	}
	var got []ruleJSON
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].ID != "porter.cluster.delete" || got[1].ID != "porter.datastore.delete" {
		t.Fatalf("unexpected porter rules after --exclude-id: %+v", got)
	}
}
