package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

const sampleAudit = `{"time":"2026-11-01T10:00:00Z","id":"1","method":"POST","url":"https://backboard.railway.com/graphql/v2","matches":[{"rule":"railway.volume.delete","provider":"railway","operation":"volumeDelete","resource":"pg-data-prod"}],"approved":false,"by":"terminal","reason":"denied by human"}
not json
{"time":"2026-11-03T10:00:00Z","id":"2","method":"DELETE","url":"https://api.github.com/repos/acme/old","matches":[{"rule":"github.repo.delete","provider":"github","operation":"delete repository","resource":"acme/old"}],"approved":true,"by":"ntfy","reason":"approved on phone"}
{"time":"2026-11-04T09:00:00Z","id":"3","method":"SQL","url":"postgres db:5432","matches":[{"rule":"postgres.drop-table","provider":"postgres","operation":"DROP TABLE","resource":"users"},{"rule":"postgres.drop-table","provider":"postgres","operation":"DROP TABLE","resource":"orders"}],"approved":true,"by":"observe","reason":"observe mode"}
{"time":"2026-11-04T09:30:00Z","id":"4","method":"DELETE","url":"https://api.github.com/repos/acme/x","matches":[{"rule":"github.repo.delete","provider":"github","operation":"delete repository","resource":"acme/x"}],"approved":false,"by":"timeout","reason":"no human decision within 2m0s"}
`

var logNow = time.Date(2026, 11, 4, 10, 0, 0, 0, time.UTC)

func runLog(t *testing.T, o logOptions) string {
	t.Helper()
	o.now = logNow
	var out bytes.Buffer
	if err := printLog(&out, strings.NewReader(sampleAudit), o); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

func TestLogShowsNewestLastWithDecisions(t *testing.T) {
	out := runLog(t, logOptions{n: 20})
	for _, want := range []string{"DENIED", "APPROVED", "OBSERVED", "pg-data-prod", "users (+1 more)", "timeout", "1 malformed line"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Index(out, "pg-data-prod") > strings.Index(out, "acme/x") {
		t.Error("entries must be oldest first, newest last")
	}
}

func TestLogFilters(t *testing.T) {
	if out := runLog(t, logOptions{n: 1}); !strings.Contains(out, "acme/x") || strings.Contains(out, "users") {
		t.Errorf("-n 1:\n%s", out)
	}
	if out := runLog(t, logOptions{n: 20, denied: true}); strings.Contains(out, "acme/old") || !strings.Contains(out, "acme/x") || !strings.Contains(out, "pg-data-prod") {
		t.Errorf("--denied:\n%s", out)
	}
	if out := runLog(t, logOptions{n: 20, provider: "GitHub"}); strings.Contains(out, "pg-data-prod") || !strings.Contains(out, "acme/old") {
		t.Errorf("--provider:\n%s", out)
	}
	if out := runLog(t, logOptions{n: 20, since: 2 * time.Hour}); strings.Contains(out, "acme/old") || !strings.Contains(out, "users") {
		t.Errorf("--since:\n%s", out)
	}
}

// One huge entry (a long URL from the agent) must not make the log unreadable.
func TestLogSurvivesOversizedLines(t *testing.T) {
	huge := `{"time":"2026-11-04T09:59:00Z","id":"9","method":"DELETE","url":"https://api.github.com/` +
		strings.Repeat("a", maxAuditLine+10) + `","approved":false,"by":"timeout","reason":"x"}`
	var out bytes.Buffer
	err := printLog(&out, strings.NewReader(sampleAudit+huge+"\n"), logOptions{n: 20, now: logNow})
	if err != nil || !strings.Contains(out.String(), "acme/x") {
		t.Fatalf("err=%v out=%s", err, out.String())
	}
}

func TestLogJSONEscapesControlCharacters(t *testing.T) {
	tampered := `{"time":"2026-11-04T09:59:00Z","id":"9","method":"DELETE","url":"x` + "\x1b" + `[2J","approved":false,"by":"timeout","reason":"x"}` + "\n"
	var out bytes.Buffer
	if err := printLog(&out, strings.NewReader(tampered), logOptions{n: 20, json: true, now: logNow}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "\x1b") {
		t.Fatalf("raw escape reached the terminal: %q", out.String())
	}
}

func TestLogJSONRoundTrips(t *testing.T) {
	out := runLog(t, logOptions{n: 20, json: true, provider: "github"})
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 2 {
		t.Fatalf("want 2 JSON lines, got:\n%s", out)
	}
	for _, l := range lines {
		var v map[string]any
		if err := json.Unmarshal([]byte(l), &v); err != nil {
			t.Fatalf("not JSON: %q", l)
		}
	}
}

func TestLogStatsHumanAndJSON(t *testing.T) {
	// --stats must summarize across all filtered lines even if -n is tiny.
	human := runLog(t, logOptions{n: 1, stats: true})
	for _, want := range []string{
		"Total: 4",
		"approved: 1",
		"denied: 2",
		"observed: 1",
		"github           2",
		"postgres         1",
		"railway          1",
		"1 malformed line",
	} {
		if !strings.Contains(human, want) {
			t.Errorf("stats human missing %q in:\n%s", want, human)
		}
	}

	rawJSON := runLog(t, logOptions{stats: true, json: true, provider: "github"})
	var got logStatsReport
	if err := json.Unmarshal([]byte(strings.TrimSpace(rawJSON)), &got); err != nil {
		t.Fatalf("stats JSON parse failed: %v\n%s", err, rawJSON)
	}
	if got.Total != 2 || got.Approved != 1 || got.Denied != 1 || got.Malformed != 1 {
		t.Fatalf("unexpected stats summary: %+v", got)
	}
	if got.Providers["github"] != 2 || len(got.Providers) != 1 {
		t.Fatalf("unexpected provider breakdown: %+v", got.Providers)
	}
	if got.Rules["github.repo.delete"] != 2 {
		t.Fatalf("unexpected rule breakdown: %+v", got.Rules)
	}
}

func TestLogRuleFilterAndRuleStats(t *testing.T) {
	globOut := runLog(t, logOptions{n: 20, rule: "github.*"})
	if !strings.Contains(globOut, "acme/old") || !strings.Contains(globOut, "acme/x") {
		t.Fatalf("expected github entries in:\n%s", globOut)
	}
	if strings.Contains(globOut, "pg-data-prod") || strings.Contains(globOut, "users") {
		t.Fatalf("non-github entry leaked into github.* filter:\n%s", globOut)
	}

	suffixOut := runLog(t, logOptions{n: 20, rule: "*.delete", provider: "railway"})
	if !strings.Contains(suffixOut, "pg-data-prod") || strings.Contains(suffixOut, "acme/x") {
		t.Fatalf("combined --provider railway --rule *.delete mismatch:\n%s", suffixOut)
	}

	statsOut := runLog(t, logOptions{stats: true, rule: "postgres.*"})
	for _, want := range []string{"Total: 1", "Rules:", "postgres.drop-table"} {
		if !strings.Contains(statsOut, want) {
			t.Fatalf("missing %q in rule stats:\n%s", want, statsOut)
		}
	}
}

func TestLogDecisionFilter(t *testing.T) {
	observed := runLog(t, logOptions{n: 20, decision: "observed"})
	if !strings.Contains(observed, "OBSERVED") || strings.Contains(observed, "DENIED") || strings.Contains(observed, "APPROVED") {
		t.Fatalf("expected only OBSERVED entries, got:\n%s", observed)
	}

	approved := runLog(t, logOptions{n: 20, decision: "APPROVED"})
	if !strings.Contains(approved, "acme/old") || strings.Contains(approved, "acme/x") {
		t.Fatalf("expected only APPROVED entry, got:\n%s", approved)
	}

	if _, err := normalizeDecisionFilter("bogus"); err == nil {
		t.Fatal("expected invalid --decision error")
	}
}

func TestLogMethodFilterAndEmptyJSON(t *testing.T) {
	postOut := runLog(t, logOptions{n: 20, method: "POST"})
	if !strings.Contains(postOut, "pg-data-prod") || strings.Contains(postOut, "acme/old") || strings.Contains(postOut, "acme/x") {
		t.Fatalf("expected only POST entry (pg-data-prod), got:\n%s", postOut)
	}

	delStatsOut := runLog(t, logOptions{stats: true, json: true, method: "delete"})
	var statsDoc logStatsReport
	if err := json.Unmarshal([]byte(strings.TrimSpace(delStatsOut)), &statsDoc); err != nil {
		t.Fatalf("method stats JSON parse failed: %v\n%s", err, delStatsOut)
	}
	if statsDoc.Total != 2 || statsDoc.Approved != 1 || statsDoc.Denied != 1 {
		t.Fatalf("unexpected DELETE stats: %+v", statsDoc)
	}

	emptyHome := t.TempDir()
	var buf strings.Builder
	if err := runLogDir(&buf, emptyHome, logOptions{json: true, stats: true}); err != nil {
		t.Fatalf("runLogDir empty stats json: %v", err)
	}
	var emptyStats logStatsReport
	if err := json.Unmarshal([]byte(strings.TrimSpace(buf.String())), &emptyStats); err != nil {
		t.Fatalf("empty log --stats --json must be valid JSON, got %q (%v)", buf.String(), err)
	}
	if emptyStats.Total != 0 || emptyStats.Providers == nil {
		t.Fatalf("unexpected empty stats: %+v", emptyStats)
	}

	buf.Reset()
	if err := runLogDir(&buf, emptyHome, logOptions{json: true}); err != nil {
		t.Fatalf("runLogDir empty json: %v", err)
	}
	if strings.TrimSpace(buf.String()) != "" {
		t.Fatalf("empty log --json must emit no prose, got %q", buf.String())
	}
}

func TestLogResourceGlobFilter(t *testing.T) {
	acmeOut := runLog(t, logOptions{n: 20, resource: "acme/*"})
	if !strings.Contains(acmeOut, "acme/old") || !strings.Contains(acmeOut, "acme/x") {
		t.Fatalf("expected acme/* entries in:\n%s", acmeOut)
	}
	if strings.Contains(acmeOut, "pg-data-prod") || strings.Contains(acmeOut, "users") {
		t.Fatalf("non-acme resource leaked into acme/* filter:\n%s", acmeOut)
	}

	ordersOut := runLog(t, logOptions{n: 20, resource: "orders"})
	if !strings.Contains(ordersOut, "users (+1 more)") || strings.Contains(ordersOut, "acme/old") {
		t.Fatalf("expected multi-match entry with resource 'orders' in:\n%s", ordersOut)
	}

	prodStats := runLog(t, logOptions{stats: true, json: true, resource: "*prod*"})
	var doc logStatsReport
	if err := json.Unmarshal([]byte(strings.TrimSpace(prodStats)), &doc); err != nil {
		t.Fatalf("resource stats JSON parse failed: %v\n%s", err, prodStats)
	}
	if doc.Total != 1 || doc.Providers["railway"] != 1 {
		t.Fatalf("unexpected *prod* stats: %+v", doc)
	}
}

func TestLogHostFilterAndExitCode(t *testing.T) {
	ghOut := runLog(t, logOptions{n: 20, host: "*.github.com"})
	if !strings.Contains(ghOut, "acme/old") || !strings.Contains(ghOut, "acme/x") {
		t.Fatalf("expected GitHub entries for *.github.com in:\n%s", ghOut)
	}
	if strings.Contains(ghOut, "pg-data-prod") || strings.Contains(ghOut, "users") {
		t.Fatalf("non-GitHub entry leaked into --host filter:\n%s", ghOut)
	}

	var buf bytes.Buffer
	err := printLog(&buf, strings.NewReader(sampleAudit), logOptions{n: 1, host: "backboard.railway.com", exitCode: true, now: logNow})
	if !errors.Is(err, errMatchingLogEntries) {
		t.Fatalf("expected errMatchingLogEntries, got %v", err)
	}
	if !strings.Contains(buf.String(), "pg-data-prod") {
		t.Fatalf("expected printed entry before returning exit-code error, got:\n%s", buf.String())
	}

	buf.Reset()
	if err := printLog(&buf, strings.NewReader(sampleAudit), logOptions{n: 20, host: "missing.example.com", exitCode: true, now: logNow}); err != nil {
		t.Fatalf("expected nil error when no entry matches --host, got %v", err)
	}
}

func TestLogExcludeProvider(t *testing.T) {
	out := runLog(t, logOptions{n: 20, excludeProvider: " GitHub , postgres "})
	if !strings.Contains(out, "pg-data-prod") {
		t.Fatalf("expected railway entry pg-data-prod to remain:\n%s", out)
	}
	if strings.Contains(out, "acme/old") || strings.Contains(out, "acme/x") || strings.Contains(out, "users") {
		t.Fatalf("excluded github/postgres entries appeared in:\n%s", out)
	}

	statsOut := runLog(t, logOptions{stats: true, json: true, excludeProvider: "github"})
	var doc logStatsReport
	if err := json.Unmarshal([]byte(strings.TrimSpace(statsOut)), &doc); err != nil {
		t.Fatalf("exclude-provider stats JSON parse failed: %v\n%s", err, statsOut)
	}
	if doc.Total != 2 || doc.Providers["github"] != 0 || doc.Providers["railway"] != 1 || doc.Providers["postgres"] != 1 {
		t.Fatalf("unexpected exclude-provider stats: %+v", doc)
	}
}

func TestLogQueryFilter(t *testing.T) {
	urlOut := runLog(t, logOptions{n: 20, query: "BACKBOARD.RAILWAY"})
	if !strings.Contains(urlOut, "pg-data-prod") {
		t.Fatalf("expected railway entry matching URL query, got:\n%s", urlOut)
	}
	if strings.Contains(urlOut, "acme/old") || strings.Contains(urlOut, "acme/x") || strings.Contains(urlOut, "users") {
		t.Fatalf("unexpected non-matching entries for URL query:\n%s", urlOut)
	}

	opOut := runLog(t, logOptions{n: 20, query: "orders"})
	if !strings.Contains(opOut, "users (+1 more)") || strings.Contains(opOut, "pg-data-prod") {
		t.Fatalf("expected multi-match entry matching resource keyword, got:\n%s", opOut)
	}

	decOut := runLog(t, logOptions{n: 20, query: "OBSERVED"})
	if !strings.Contains(decOut, "users (+1 more)") || strings.Contains(decOut, "acme/old") || strings.Contains(decOut, "acme/x") {
		t.Fatalf("expected only observed entry matching keyword, got:\n%s", decOut)
	}
}

func TestLogExcludeRule(t *testing.T) {
	out := runLog(t, logOptions{n: 20, excludeRule: " github.* , *.drop-table "})
	if !strings.Contains(out, "pg-data-prod") {
		t.Fatalf("expected railway volume entry to remain after excluding github and drop-table:\n%s", out)
	}
	if strings.Contains(out, "acme/old") || strings.Contains(out, "acme/x") || strings.Contains(out, "users") {
		t.Fatalf("excluded rule entries leaked into output:\n%s", out)
	}
}

func TestLogExcludeHost(t *testing.T) {
	out := runLog(t, logOptions{n: 20, excludeHost: " *.github.com , missing.invalid "})
	if !strings.Contains(out, "pg-data-prod") || !strings.Contains(out, "users") {
		t.Fatalf("expected railway and postgres entries to remain:\n%s", out)
	}
	if strings.Contains(out, "acme/old") || strings.Contains(out, "acme/x") {
		t.Fatalf("excluded github host entries appeared in:\n%s", out)
	}

	statsOut := runLog(t, logOptions{stats: true, json: true, excludeHost: "*.github.com,backboard.railway.com"})
	var doc logStatsReport
	if err := json.Unmarshal([]byte(strings.TrimSpace(statsOut)), &doc); err != nil {
		t.Fatalf("exclude-host stats JSON parse failed: %v\n%s", err, statsOut)
	}
	if doc.Total != 1 || doc.Providers["postgres"] != 1 || doc.Providers["github"] != 0 || doc.Providers["railway"] != 0 {
		t.Fatalf("unexpected exclude-host stats: %+v", doc)
	}
}

func TestLogExcludeResource(t *testing.T) {
	out := runLog(t, logOptions{n: 20, excludeResource: " acme/old , *prod* "})
	if !strings.Contains(out, "acme/x") || !strings.Contains(out, "users") {
		t.Fatalf("expected acme/x and users to remain:\n%s", out)
	}
	if strings.Contains(out, "acme/old") || strings.Contains(out, "pg-data-prod") {
		t.Fatalf("excluded resource entries appeared in:\n%s", out)
	}

	statsOut := runLog(t, logOptions{stats: true, json: true, excludeResource: "acme/*,pg-data-prod"})
	var doc logStatsReport
	if err := json.Unmarshal([]byte(strings.TrimSpace(statsOut)), &doc); err != nil {
		t.Fatalf("exclude-resource stats JSON parse failed: %v\n%s", err, statsOut)
	}
	if doc.Total != 1 || doc.Providers["postgres"] != 1 || doc.Providers["github"] != 0 || doc.Providers["railway"] != 0 {
		t.Fatalf("unexpected exclude-resource stats: %+v", doc)
	}
}

func TestLogExcludeMethod(t *testing.T) {
	out := runLog(t, logOptions{n: 20, excludeMethod: " DELETE , sql "})
	if !strings.Contains(out, "pg-data-prod") {
		t.Fatalf("expected POST entry pg-data-prod to remain:\n%s", out)
	}
	if strings.Contains(out, "acme/old") || strings.Contains(out, "acme/x") || strings.Contains(out, "users") {
		t.Fatalf("excluded DELETE/SQL entries appeared in:\n%s", out)
	}

	statsOut := runLog(t, logOptions{stats: true, json: true, excludeMethod: "delete"})
	var doc logStatsReport
	if err := json.Unmarshal([]byte(strings.TrimSpace(statsOut)), &doc); err != nil {
		t.Fatalf("exclude-method stats JSON parse failed: %v\n%s", err, statsOut)
	}
	if doc.Total != 2 || doc.Providers["github"] != 0 || doc.Providers["railway"] != 1 || doc.Providers["postgres"] != 1 {
		t.Fatalf("unexpected exclude-method stats: %+v", doc)
	}
}

func TestLogExcludeDecision(t *testing.T) {
	out := runLog(t, logOptions{n: 20, excludeDecision: " denied , observed "})
	if !strings.Contains(out, "acme/old") {
		t.Fatalf("expected APPROVED entry acme/old to remain:\n%s", out)
	}
	if strings.Contains(out, "pg-data-prod") || strings.Contains(out, "acme/x") || strings.Contains(out, "users") {
		t.Fatalf("excluded DENIED/OBSERVED entries appeared in:\n%s", out)
	}

	statsOut := runLog(t, logOptions{stats: true, json: true, excludeDecision: "approved"})
	var doc logStatsReport
	if err := json.Unmarshal([]byte(strings.TrimSpace(statsOut)), &doc); err != nil {
		t.Fatalf("exclude-decision stats JSON parse failed: %v\n%s", err, statsOut)
	}
	if doc.Total != 3 || doc.Approved != 0 || doc.Denied != 2 || doc.Observed != 1 {
		t.Fatalf("unexpected exclude-decision stats: %+v", doc)
	}

	var errBuf bytes.Buffer
	if err := printLog(&errBuf, strings.NewReader(sampleAudit), logOptions{excludeDecision: "bogus"}); err == nil {
		t.Fatal("expected invalid --exclude-decision to return an error")
	}
}

func TestLogReverseOrder(t *testing.T) {
	revAll := runLog(t, logOptions{n: 0, reverse: true, json: true})
	linesAll := strings.Split(strings.TrimSpace(revAll), "\n")
	if len(linesAll) != 4 {
		t.Fatalf("expected 4 entries for reverse n=0, got %d:\n%s", len(linesAll), revAll)
	}
	if !strings.Contains(linesAll[0], `"id":"4"`) || !strings.Contains(linesAll[0], `"acme/x"`) || !strings.Contains(linesAll[3], `"id":"1"`) || !strings.Contains(linesAll[3], `"pg-data-prod"`) {
		t.Fatalf("expected newest entry ('id':'4'/'acme/x') first and oldest ('id':'1'/'pg-data-prod') last:\n%s", revAll)
	}

	revTail := runLog(t, logOptions{n: 2, reverse: true, json: true})
	linesTail := strings.Split(strings.TrimSpace(revTail), "\n")
	if len(linesTail) != 2 || !strings.Contains(linesTail[0], `"id":"4"`) || !strings.Contains(linesTail[1], `"id":"3"`) {
		t.Fatalf("expected last 2 reversed ('id':'4', 'id':'3'), got:\n%s", revTail)
	}
}
