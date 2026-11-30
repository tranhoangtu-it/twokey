// Command twokey is a two-person rule for AI agents: a local proxy that holds
// destructive cloud API calls until a human approves them out of band.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
	"strings"
	"time"

	"github.com/tranhoangtu-it/twokey/internal/ca"
	"github.com/tranhoangtu-it/twokey/internal/rules"
)

// version is set at release time (-ldflags "-X main.version=..."); for
// `go install …@vX.Y.Z` it is read from the module build info instead.
var version = "dev"

func init() {
	if version != "dev" {
		return
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		version = strings.TrimPrefix(bi.Main.Version, "v")
	}
}

func printUsage() { fmt.Print(strings.Replace(usage, "VERSION", version, 1)) }

const defaultAddr = "127.0.0.1:7171"

// errHeld is returned by `explain` when the request would be held (exit 2).
var errHeld = errors.New("held")

var errNoMatchingRules = errors.New("no matching rules")

const usage = `twokey VERSION — make your AI agent ask a human before it deletes prod

Usage:
  twokey replay pocketos                               see what twokey does, in 5 seconds
  twokey setup [--yes] [--trust]                       one-time setup: CA, phone, runtime check
  twokey up [--phone] [--timeout 2m] [--observe]       start the proxy + approval prompt
  twokey run [--phone] -- <agent> [args...]            run an agent routed through twokey
  twokey run --observe -- <agent> [args...]            trial: log what would be held, hold nothing
  twokey phone [--rotate]                              set up approvals on your phone (ntfy)
  twokey allow trust|revoke [FILE]                     use (or stop using) ./.twokey-allow.yaml after review
  twokey allow list|check [--status S] [--exit-code] [--json] [FILE]  list trusted allow files or check one against its SHA-256 trust record
  twokey pg --upstream HOST:5432 [--upstream-tls]      guard a Postgres database (DROP, TRUNCATE, …)
  twokey mysql --upstream HOST:3306                    guard a MySQL database
  twokey log [-n 20] [--reverse] [--denied] [--decision D] [--method M] [--provider P] [--rule R] [--resource PAT] [--host PAT] [--since 24h] [--stats] [--json] [--exit-code]  what was held and decided
  twokey env [--shell sh|bash|zsh|powershell|fish|cmd] [--json]  print the variables 'run' sets
  twokey doctor [--addr A]                             check curl/python/node/go are covered
  twokey replay [<scenario>] [--live] [--json]       replay a real-world incident (or list scenarios)
  twokey explain --method M --url U [-H k:v] [--data D] [--json] would this request be held?
  twokey explain --http FILE.http [--all] [--only-hold] [--json] evaluate requests in a .http file
  twokey rules [--rules DIR] [--provider P] [--exclude-provider P] [--severity S] [--host H] [--id PAT] [--exclude-id PAT] [--method M] [-q TEXT] [--sort S] [--reverse] [--limit N] [--providers] [--stats] [--exit-code] [--json] list destructive-operation rules
  twokey rules test --rules DIR [--fixtures DIR] [--json]       check your rules against .http fixtures
  twokey ca init|path|trust|reset                      manage the local CA
  twokey ca untrust [--retired]                        remove twokey CAs (or only old ones) from the OS store
  twokey uninstall [--purge]                           remove OS trust + Docker objects (and ~/.twokey)
  twokey version

Typical use:
  two terminals:  1) twokey up --phone     2) twokey run -- claude
  one terminal:   twokey run --phone -- claude      (approve on your phone)

Exit codes: 2 = explain would hold; 125 = twokey itself failed in run;
otherwise run exits with the agent's status.
`

func main() {
	if err := dispatch(os.Args[1:]); err != nil {
		var exit exitCode
		switch {
		case errors.As(err, &exit):
			os.Exit(int(exit))
		case errors.Is(err, errHeld):
			os.Exit(2)
		case errors.Is(err, flag.ErrHelp):
			os.Exit(0)
		}
		fmt.Fprintln(os.Stderr, "twokey:", err)
		os.Exit(1)
	}
}

// exitCode propagates a child's exit status from `twokey run`.
type exitCode int

func (e exitCode) Error() string { return fmt.Sprintf("exit status %d", int(e)) }

func dispatch(args []string) error {
	if len(args) == 0 {
		printUsage()
		return nil
	}
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "up":
		return cmdUp(rest)
	case "run":
		return cmdRun(rest)
	case "env":
		return cmdEnv(rest)
	case "doctor":
		return cmdDoctor(rest)
	case "replay":
		return cmdReplay(rest)
	case "explain":
		return cmdExplain(rest)
	case "rules":
		return cmdRules(rest)
	case "ca":
		return cmdCA(rest)
	case "uninstall":
		return cmdUninstall(rest)
	case "log":
		return cmdLog(rest)
	case "setup":
		return cmdSetup(rest)
	case "mysql":
		return cmdMySQL(rest)
	case "pg":
		return cmdPG(rest)
	case "phone":
		return cmdPhone(rest)
	case "allow":
		return cmdAllow(rest)
	case "version", "--version", "-v":
		fmt.Println("twokey", version)
		return nil
	case "help", "--help", "-h":
		printUsage()
		return nil
	case probeCommand:
		return cmdProbe(rest)
	default:
		return fmt.Errorf("unknown command %q (see `twokey help`)", cmd)
	}
}

// homeDir holds the CA, bundle and audit log. TWOKEY_HOME overrides it.
func homeDir() (string, error) {
	if h := os.Getenv("TWOKEY_HOME"); h != "" {
		return h, nil
	}
	h, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(h, ".twokey"), nil
}

// loadAuthority loads (or creates) the CA, name-constrained to the domains
// of engine's rules (builtin rules when engine is nil).
func loadAuthority(engine *rules.Engine) (*ca.Authority, bool, error) {
	home, err := homeDir()
	if err != nil {
		return nil, false, err
	}
	if engine == nil {
		if engine, err = loadEngine(""); err != nil {
			return nil, false, err
		}
	}
	a, created, err := ca.LoadOrCreate(home, engine.Domains()...)
	if errors.Is(err, ca.ErrConstraintsOutdated) {
		// New providers since this CA was made: rotate instead of failing.
		if rerr := ca.Rotate(home); rerr != nil {
			return nil, false, fmt.Errorf("%v (and rotating it failed: %w)", err, rerr)
		}
		fmt.Fprintln(os.Stderr, "twokey: rule packs now cover more domains, so a new local CA was created "+
			"(the old one is kept so it can be removed). If you used `twokey ca trust`: run it again, "+
			"then `twokey ca untrust --retired` to drop the old one.")
		return ca.LoadOrCreate(home, engine.Domains()...)
	}
	if err == nil && !created {
		// CAs made before v0.5 on Windows inherit the folder ACL; tighten it.
		if herr := ca.HardenKey(home); herr != nil {
			fmt.Fprintln(os.Stderr, "twokey: warning: could not restrict CA key permissions:", herr)
		}
	}
	return a, created, err
}

// loadEngine combines builtin packs with optional user packs from dir.
func loadEngine(dir string) (*rules.Engine, error) {
	packs, err := rules.BuiltinPacks()
	if err != nil {
		return nil, fmt.Errorf("builtin rules: %w", err)
	}
	if dir != "" {
		extra, err := rules.LoadDir(dir)
		if err != nil {
			return nil, fmt.Errorf("rules in %s: %w", dir, err)
		}
		packs = append(packs, extra...)
	}
	return rules.NewEngine(packs)
}

// ---- rules / explain / replay ------------------------------------------------

func cmdRules(args []string) error {
	if len(args) > 0 && args[0] == "test" {
		return cmdRulesTest(args[1:])
	}
	fs := flag.NewFlagSet("rules", flag.ContinueOnError)
	dir := fs.String("rules", "", "extra rule pack directory")
	provider := fs.String("provider", "", "filter rules by provider name")
	excludeProvider := fs.String("exclude-provider", "", "comma-separated providers to exclude")
	severity := fs.String("severity", "", "filter rules by severity (critical|high|medium|low)")
	minSeverity := fs.String("min-severity", "", "keep rules at or above minimum severity (critical|high|medium|low)")
	host := fs.String("host", "", "filter rules watching this hostname or domain suffix")
	idPattern := fs.String("id", "", "filter rules by ID substring or * wildcard pattern")
	excludeID := fs.String("exclude-id", "", "comma-separated rule IDs or * globs to exclude")
	methodFilter := fs.String("method", "", "filter rules matching HTTP method (e.g. DELETE, POST)")
	pathFilter := fs.String("path", "", "filter rules matching request path substring")
	var queryFilter string
	fs.StringVar(&queryFilter, "query", "", "search rule ID, provider, message, path, or host by keyword")
	fs.StringVar(&queryFilter, "q", "", "shorthand for --query")
	limit := fs.Int("limit", 0, "show at most N matching rules (0 = all)")
	sortBy := fs.String("sort", "", "sort rules by provider, id, or severity")
	reverseFlag := fs.Bool("reverse", false, "reverse the order of matching rules or providers")
	providersOnly := fs.Bool("providers", false, "list unique matching providers and rule counts")
	statsFlag := fs.Bool("stats", false, "summarize rule counts by severity and provider")
	exitCodeFlag := fs.Bool("exit-code", false, "exit non-zero if no rules match the filter")
	asJSON := fs.Bool("json", false, "output rules as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *limit < 0 {
		return fmt.Errorf("--limit must be 0 (all) or more, got %d", *limit)
	}
	engine, err := loadEngine(*dir)
	if err != nil {
		return err
	}
	return writeRulesWithQuery(os.Stdout, engine, ruleListFilter{
		Provider:        *provider,
		ExcludeProvider: *excludeProvider,
		Severity:        *severity,
		MinSeverity:     *minSeverity,
		Host:            *host,
		ID:              *idPattern,
		ExcludeID:       *excludeID,
		Method:          *methodFilter,
		Path:            *pathFilter,
		Query:           queryFilter,
		Sort:            *sortBy,
		Reverse:         *reverseFlag,
		Limit:           *limit,
		ProvidersOnly:   *providersOnly,
		Stats:           *statsFlag,
		ExitCode:        *exitCodeFlag,
	}, *asJSON)
}

type ruleJSON struct {
	ID       string   `json:"id"`
	Provider string   `json:"provider"`
	Severity string   `json:"severity"`
	Hosts    []string `json:"hosts"`
	Methods  []string `json:"methods"`
	Path     string   `json:"path"`
	Message  string   `json:"message"`
}

type rulesStatsReport struct {
	TotalRules     int            `json:"total_rules"`
	TotalProviders int            `json:"total_providers"`
	BySeverity     map[string]int `json:"by_severity"`
	ByProvider     map[string]int `json:"by_provider"`
}

type ruleListFilter struct {
	Provider        string
	ExcludeProvider string
	Severity        string
	MinSeverity     string
	Host            string
	ID              string
	ExcludeID       string
	Method          string
	Path            string
	Query           string
	Sort            string
	Reverse         bool
	Limit           int
	ProvidersOnly   bool
	Stats           bool
	ExitCode        bool
}

type providerRuleCount struct {
	Provider string `json:"provider"`
	Rules    int    `json:"rules"`
}

func writeRules(w io.Writer, engine *rules.Engine, asJSON bool) error {
	return writeRulesWithQuery(w, engine, ruleListFilter{}, asJSON)
}

func writeRulesFiltered(w io.Writer, engine *rules.Engine, providerFilter, severityFilter string, asJSON bool) error {
	return writeRulesWithQuery(w, engine, ruleListFilter{
		Provider: providerFilter,
		Severity: severityFilter,
	}, asJSON)
}

func normalizeSeverityFilter(raw, flagName string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch s {
	case "", "critical", "high", "medium", "low":
		return s, nil
	default:
		return "", fmt.Errorf("invalid %s %q (want critical, high, medium, or low)", flagName, raw)
	}
}

func normalizeRuleSort(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch s {
	case "", "provider", "id", "severity":
		return s, nil
	default:
		return "", fmt.Errorf("invalid --sort %q (want provider, id, or severity)", raw)
	}
}

func ruleSeverityRank(sev string) int {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return 4
	case "", "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

func normalizeHostFilter(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	if idx := strings.Index(s, "://"); idx >= 0 {
		s = s[idx+3:]
	}
	if slash := strings.IndexByte(s, '/'); slash >= 0 {
		s = s[:slash]
	}
	if colon := strings.LastIndexByte(s, ':'); colon >= 0 && !strings.Contains(s, "]") {
		s = s[:colon]
	}
	return strings.TrimSpace(s)
}

func ruleMatchesHostFilter(r rules.Rule, wantHost string) bool {
	if wantHost == "" {
		return true
	}
	for _, h := range r.Hosts {
		lh := strings.ToLower(strings.TrimSpace(h))
		if lh == "" {
			continue
		}
		if strings.Contains(lh, wantHost) {
			return true
		}
		if strings.HasPrefix(lh, "*.") && (strings.HasSuffix(wantHost, lh[1:]) || wantHost == lh[2:]) {
			return true
		}
	}
	return false
}

func wildcardMatchFold(pattern, candidate string) bool {
	p := strings.ToLower(strings.TrimSpace(pattern))
	if p == "" {
		return true
	}
	s := strings.ToLower(candidate)
	if !strings.Contains(p, "*") {
		return strings.Contains(s, p)
	}
	parts := strings.Split(p, "*")
	if parts[0] != "" && !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	for _, part := range parts[1 : len(parts)-1] {
		if part == "" {
			continue
		}
		idx := strings.Index(s, part)
		if idx < 0 {
			return false
		}
		s = s[idx+len(part):]
	}
	last := parts[len(parts)-1]
	return last == "" || strings.HasSuffix(s, last)
}

func ruleMatchesMethodFilter(r rules.Rule, wantMethod string) bool {
	want := strings.ToUpper(strings.TrimSpace(wantMethod))
	if want == "" {
		return true
	}
	for _, m := range r.Methods {
		if strings.EqualFold(strings.TrimSpace(m), want) {
			return true
		}
	}
	return len(r.Methods) == 0 && (r.GraphQL != nil || r.AWS != nil) && want == http.MethodPost
}

func writeRulesWithFilters(w io.Writer, engine *rules.Engine, providerFilter, severityFilter, hostFilter string, asJSON bool) error {
	return writeRulesWithQuery(w, engine, ruleListFilter{
		Provider: providerFilter,
		Severity: severityFilter,
		Host:     hostFilter,
	}, asJSON)
}

func ruleMatchesQuery(r rules.Rule, wantQuery string) bool {
	if wantQuery == "" {
		return true
	}
	fields := []string{
		r.ID,
		r.Provider(),
		r.Message,
		r.Path,
		strings.Join(r.Hosts, " "),
	}
	for _, field := range fields {
		if strings.Contains(strings.ToLower(field), wantQuery) {
			return true
		}
	}
	return false
}

func parseExcludeProviderSet(raw string) map[string]bool {
	excluded := map[string]bool{}
	for _, part := range strings.Split(raw, ",") {
		p := strings.ToLower(strings.TrimSpace(part))
		if p != "" {
			excluded[p] = true
		}
	}
	return excluded
}

func writeRulesWithQuery(w io.Writer, engine *rules.Engine, f ruleListFilter, asJSON bool) error {
	if f.Limit < 0 {
		return fmt.Errorf("--limit must be 0 (all) or more, got %d", f.Limit)
	}
	wantProvider := strings.ToLower(strings.TrimSpace(f.Provider))
	excludedProviders := parseExcludeProviderSet(f.ExcludeProvider)
	wantSeverity, err := normalizeSeverityFilter(f.Severity, "--severity")
	if err != nil {
		return err
	}
	minSeverity, err := normalizeSeverityFilter(f.MinSeverity, "--min-severity")
	if err != nil {
		return err
	}
	minSevRank := 0
	if minSeverity != "" {
		minSevRank = ruleSeverityRank(minSeverity)
	}
	sortMode, err := normalizeRuleSort(f.Sort)
	if err != nil {
		return err
	}
	wantHost := normalizeHostFilter(f.Host)
	wantID := strings.TrimSpace(f.ID)
	wantMethod := strings.TrimSpace(f.Method)
	wantPath := strings.ToLower(strings.TrimSpace(f.Path))
	wantQuery := strings.ToLower(strings.TrimSpace(f.Query))

	all := engine.Rules()
	sort.SliceStable(all, func(i, j int) bool { return all[i].Provider() < all[j].Provider() })
	list := make([]rules.Rule, 0, len(all))
	for _, r := range all {
		provLower := strings.ToLower(r.Provider())
		if wantProvider != "" && provLower != wantProvider {
			continue
		}
		if excludedProviders[provLower] {
			continue
		}
		sev := strings.ToLower(strings.TrimSpace(r.Severity))
		if sev == "" {
			sev = "high"
		}
		if wantSeverity != "" && sev != wantSeverity {
			continue
		}
		if minSevRank > 0 && ruleSeverityRank(sev) < minSevRank {
			continue
		}
		if !ruleMatchesHostFilter(r, wantHost) {
			continue
		}
		if !wildcardMatchFold(wantID, r.ID) {
			continue
		}
		if f.ExcludeID != "" && matchesAnyRuleGlob(f.ExcludeID, r.ID) {
			continue
		}
		if !ruleMatchesMethodFilter(r, wantMethod) {
			continue
		}
		if wantPath != "" && !strings.Contains(strings.ToLower(r.Path), wantPath) {
			continue
		}
		if !ruleMatchesQuery(r, wantQuery) {
			continue
		}
		list = append(list, r)
	}
	switch sortMode {
	case "id":
		sort.SliceStable(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	case "severity":
		sort.SliceStable(list, func(i, j int) bool {
			ri, rj := ruleSeverityRank(list[i].Severity), ruleSeverityRank(list[j].Severity)
			if ri != rj {
				return ri > rj
			}
			return list[i].ID < list[j].ID
		})
	case "provider":
		sort.SliceStable(list, func(i, j int) bool {
			if list[i].Provider() != list[j].Provider() {
				return list[i].Provider() < list[j].Provider()
			}
			return list[i].ID < list[j].ID
		})
	}
	if f.Reverse {
		reverseSlice(list)
	}
	if f.Limit > 0 && len(list) > f.Limit {
		list = list[:f.Limit]
	}

	if err := renderFilteredRules(w, list, f, asJSON); err != nil {
		return err
	}
	if f.ExitCode && len(list) == 0 {
		return errNoMatchingRules
	}
	return nil
}

func reverseSlice[T any](s []T) {
	for i, j := 0, len(s)-1; i < j; i, j = i+1, j-1 {
		s[i], s[j] = s[j], s[i]
	}
}

func renderFilteredRules(w io.Writer, list []rules.Rule, f ruleListFilter, asJSON bool) error {

	if f.Stats || f.ProvidersOnly {
		bySeverity := map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0}
		byProvider := map[string]int{}
		for _, r := range list {
			sev := strings.ToLower(strings.TrimSpace(r.Severity))
			if sev == "" {
				sev = "high"
			}
			bySeverity[sev]++
			byProvider[r.Provider()]++
		}
		provNames := make([]string, 0, len(byProvider))
		for p := range byProvider {
			provNames = append(provNames, p)
		}
		sort.Strings(provNames)
		if f.Reverse {
			reverseSlice(provNames)
		}

		if f.ProvidersOnly {
			if asJSON {
				rows := make([]providerRuleCount, 0, len(provNames))
				for _, p := range provNames {
					rows = append(rows, providerRuleCount{Provider: p, Rules: byProvider[p]})
				}
				enc := json.NewEncoder(w)
				enc.SetIndent("", "  ")
				return enc.Encode(rows)
			}
			for _, p := range provNames {
				fmt.Fprintf(w, "%s (%d)\n", p, byProvider[p])
			}
			fmt.Fprintf(w, "\n%d provider(s) (%d rules)\n", len(provNames), len(list))
			return nil
		}

		if asJSON {
			enc := json.NewEncoder(w)
			enc.SetIndent("", "  ")
			return enc.Encode(rulesStatsReport{
				TotalRules:     len(list),
				TotalProviders: len(byProvider),
				BySeverity:     bySeverity,
				ByProvider:     byProvider,
			})
		}
		fmt.Fprintf(
			w,
			"Rules: %d across %d provider(s)  (critical: %d, high: %d, medium: %d, low: %d)\n",
			len(list),
			len(byProvider),
			bySeverity["critical"],
			bySeverity["high"],
			bySeverity["medium"],
			bySeverity["low"],
		)
		if len(provNames) > 0 {
			fmt.Fprintln(w, "Providers:")
			for _, p := range provNames {
				fmt.Fprintf(w, "  %-18s %d\n", p, byProvider[p])
			}
		}
		return nil
	}

	if asJSON {
		out := make([]ruleJSON, 0, len(list))
		for _, r := range list {
			hosts := r.Hosts
			if hosts == nil {
				hosts = []string{}
			}
			methods := r.Methods
			if methods == nil {
				methods = []string{}
			}
			out = append(out, ruleJSON{
				ID:       r.ID,
				Provider: r.Provider(),
				Severity: r.Severity,
				Hosts:    hosts,
				Methods:  methods,
				Path:     r.Path,
				Message:  r.Message,
			})
		}
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(out)
	}
	providers := map[string]bool{}
	for _, r := range list {
		providers[r.Provider()] = true
		fmt.Fprintf(w, "%-13s %-9s %-36s %s\n", r.Provider(), r.Severity, r.ID, describeMatcher(r))
	}
	fmt.Fprintf(w, "\n%d rules across %d providers\n", len(list), len(providers))
	return nil
}

func describeMatcher(r rules.Rule) string {
	switch {
	case r.GraphQL != nil:
		return "graphql mutation " + strings.Join(r.GraphQL.Mutations, ", ")
	case r.AWS != nil:
		return "aws action " + strings.Join(r.AWS.Actions, ", ")
	default:
		return strings.TrimSpace(strings.Join(r.Methods, ",") + " " + r.Path)
	}
}

type headerFlags []string

func (h *headerFlags) String() string     { return strings.Join(*h, "; ") }
func (h *headerFlags) Set(v string) error { *h = append(*h, v); return nil }

func cmdExplain(args []string) error {
	fs := flag.NewFlagSet("explain", flag.ContinueOnError)
	method := fs.String("method", "GET", "HTTP method")
	rawURL := fs.String("url", "", "full request URL")
	httpFile := fs.String("http", "", "evaluate first request from a .http file")
	explainAll := fs.Bool("all", false, "evaluate all ###-separated requests in --http FILE.http")
	onlyHold := fs.Bool("only-hold", false, "when paired with --all, print only requests that would be held")
	data := fs.String("data", "", "request body, or @file")
	dir := fs.String("rules", "", "extra rule pack directory")
	allowFile := fs.String("allow", "", "apply allowlist YAML file to verdict")
	asJSON := fs.Bool("json", false, "output verdict as JSON")
	var headers headerFlags
	fs.Var(&headers, "H", "header 'Name: value' (repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *httpFile != "" && *rawURL != "" {
		return errors.New("use either --url or --http, not both")
	}
	if *httpFile == "" && *rawURL == "" {
		return errors.New("--url or --http is required")
	}
	if *explainAll && *httpFile == "" {
		return errors.New("--all requires --http FILE.http")
	}
	if *onlyHold && !*explainAll {
		return errors.New("--only-hold requires --all")
	}

	var allows []rules.Allow
	if *allowFile != "" {
		b, err := os.ReadFile(*allowFile)
		if err != nil {
			return err
		}
		allows, err = rules.ParseAllow(b)
		if err != nil {
			return fmt.Errorf("allow file %s: %w", *allowFile, err)
		}
	}

	engine, err := loadEngine(*dir)
	if err != nil {
		return err
	}

	if *httpFile != "" {
		raw, err := os.ReadFile(*httpFile)
		if err != nil {
			return err
		}
		if *explainAll {
			items, err := rules.ParseHTTPRequests(raw)
			if err != nil {
				return err
			}
			return explainHTTPAllWithOptions(os.Stdout, engine, items, allows, *asJSON, *onlyHold)
		}
		parsedReq, fullURL, err := rules.ParseHTTPRequest(raw)
		if err != nil {
			return err
		}
		return explainWithAllow(os.Stdout, engine, parsedReq.Method, fullURL, parsedReq.Header, parsedReq.Body, allows, *asJSON)
	}

	reqMethod := strings.ToUpper(*method)
	body := []byte(*data)
	if strings.HasPrefix(*data, "@") {
		b, err := os.ReadFile(strings.TrimPrefix(*data, "@"))
		if err != nil {
			return err
		}
		body = b
	}
	h := http.Header{}
	for _, kv := range headers {
		k, v, ok := strings.Cut(kv, ":")
		if !ok {
			return fmt.Errorf("bad header %q, want 'Name: value'", kv)
		}
		h.Add(strings.TrimSpace(k), strings.TrimSpace(v))
	}
	return explainWithAllow(os.Stdout, engine, reqMethod, *rawURL, h, body, allows, *asJSON)
}

type explainJSONResult struct {
	Method        string        `json:"method"`
	URL           string        `json:"url"`
	Hold          bool          `json:"hold"`
	Watched       bool          `json:"watched"`
	Matches       []rules.Match `json:"matches"`
	Suppressed    []rules.Match `json:"suppressed,omitempty"`
	Uninspectable string        `json:"uninspectable,omitempty"`
}

func explain(w io.Writer, engine *rules.Engine, method, rawURL string, h http.Header, body []byte) error {
	return explainWithFormat(w, engine, method, rawURL, h, body, false)
}

func explainWithFormat(w io.Writer, engine *rules.Engine, method, rawURL string, h http.Header, body []byte, asJSON bool) error {
	return explainWithAllow(w, engine, method, rawURL, h, body, nil, asJSON)
}

func evaluateExplain(engine *rules.Engine, method, rawURL string, h http.Header, body []byte, allows []rules.Allow) (explainJSONResult, rules.Verdict, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return explainJSONResult{}, rules.Verdict{}, fmt.Errorf("bad --url %q", rawURL)
	}
	watched := engine.HostWatched(u.Host)
	v := engine.Evaluate(rules.Request{Method: method, Host: u.Host, Path: u.Path, Query: u.RawQuery, Header: h, Body: body})
	v, suppressed := rules.ApplyAllow(v, allows)
	matches := v.Matches
	if matches == nil {
		matches = []rules.Match{}
	}
	return explainJSONResult{
		Method:        method,
		URL:           u.Redacted(),
		Hold:          v.Hold(),
		Watched:       watched,
		Matches:       matches,
		Suppressed:    suppressed,
		Uninspectable: v.Uninspectable,
	}, v, nil
}

func printExplainHuman(w io.Writer, res explainJSONResult, v rules.Verdict) {
	fmt.Fprintf(w, "%s %s\n", res.Method, res.URL)
	if !v.Hold() {
		if len(res.Suppressed) > 0 {
			ids := make([]string, 0, len(res.Suppressed))
			for _, s := range res.Suppressed {
				ids = append(ids, s.RuleID)
			}
			fmt.Fprintf(w, "✓ would pass: allowed by allowlist (%s)\n", strings.Join(ids, ", "))
		} else if res.Watched {
			fmt.Fprintln(w, "✓ would pass: inspected, no destructive rule matched")
		} else {
			fmt.Fprintln(w, "✓ would pass: host has no rules, traffic is tunneled untouched")
		}
		return
	}
	fmt.Fprintln(w, "⏸ WOULD BE HELD for human approval")
	for _, m := range v.Matches {
		resName := m.Resource
		if resName == "" {
			resName = "(unknown)"
		}
		fmt.Fprintf(w, "  %-8s %s  operation=%s  resource=%s\n", strings.ToUpper(m.Severity), m.RuleID, m.Operation, resName)
		if m.Message != "" {
			fmt.Fprintf(w, "           %s\n", m.Message)
		}
	}
	if v.Uninspectable != "" {
		fmt.Fprintf(w, "  UNKNOWN  %s\n", v.Uninspectable)
	}
}

func explainWithAllow(w io.Writer, engine *rules.Engine, method, rawURL string, h http.Header, body []byte, allows []rules.Allow, asJSON bool) error {
	res, v, err := evaluateExplain(engine, method, rawURL, h, body, allows)
	if err != nil {
		return err
	}
	if asJSON {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		if err := enc.Encode(res); err != nil {
			return err
		}
		if v.Hold() {
			return errHeld
		}
		return nil
	}
	printExplainHuman(w, res, v)
	if v.Hold() {
		return errHeld
	}
	return nil
}

func explainHTTPAll(w io.Writer, engine *rules.Engine, items []rules.NamedHTTPRequest, allows []rules.Allow, asJSON bool) error {
	return explainHTTPAllWithOptions(w, engine, items, allows, asJSON, false)
}

func explainHTTPAllWithOptions(w io.Writer, engine *rules.Engine, items []rules.NamedHTTPRequest, allows []rules.Allow, asJSON, onlyHold bool) error {
	results := make([]explainJSONResult, 0, len(items))
	verdicts := make([]rules.Verdict, 0, len(items))
	anyHeld := false
	for _, item := range items {
		res, v, err := evaluateExplain(engine, item.Req.Method, item.URL, item.Req.Header, item.Req.Body, allows)
		if err != nil {
			return err
		}
		if res.Hold {
			anyHeld = true
		}
		if onlyHold && !res.Hold {
			continue
		}
		results = append(results, res)
		verdicts = append(verdicts, v)
	}
	if asJSON {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		if err := enc.Encode(results); err != nil {
			return err
		}
		if anyHeld {
			return errHeld
		}
		return nil
	}
	if len(results) == 0 && onlyHold {
		fmt.Fprintln(w, "✓ 0 requests would be held")
		return nil
	}
	for i := range results {
		if i > 0 {
			fmt.Fprintln(w)
		}
		fmt.Fprintf(w, "[%d/%d] ", i+1, len(results))
		printExplainHuman(w, results[i], verdicts[i])
	}
	if anyHeld {
		return errHeld
	}
	return nil
}

// ---- ca ------------------------------------------------------------------------

func cmdCA(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: twokey ca init|path|trust|untrust|reset")
	}
	if args[0] == "untrust" {
		return cmdCAUntrust(args[1:])
	}
	if args[0] == "path" {
		// Report only; never create a CA (key material) as a side effect.
		home, err := homeDir()
		if err != nil {
			return err
		}
		p := filepath.Join(home, "ca.pem")
		if _, err := os.Stat(p); err != nil {
			return fmt.Errorf("no CA yet at %s (created by `twokey up` or `twokey ca init`)", p)
		}
		fmt.Println(p)
		return nil
	}
	if args[0] == "reset" {
		home, err := homeDir()
		if err != nil {
			return err
		}
		if err := ca.Reset(home); err != nil {
			return err
		}
		fmt.Println("CA retired in", home, "— every private key is deleted; a new CA is created on the next `twokey up`.")
		if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
			fmt.Println("If you ran `twokey ca trust`: `twokey ca untrust` removes the old CA (its certificate was kept for that), then trust the new one.")
		}
		return nil
	}
	a, created, err := loadAuthority(nil)
	if err != nil {
		return err
	}
	switch args[0] {
	case "path":
		fmt.Println(a.CertPath())
		return nil
	case "init":
		bundle, err := a.EnsureBundle(context.Background())
		if err != nil {
			return err
		}
		state := "existing"
		if created {
			state = "new"
		}
		fmt.Printf("CA (%s): %s\nbundle:   %s\n", state, a.CertPath(), bundle)
		return nil
	case "trust":
		return trustCA(a.CertPath())
	default:
		return fmt.Errorf("unknown ca subcommand %q", args[0])
	}
}

// trustCA adds the CA to the OS trust store, which Go programs (gh,
// terraform, flyctl) use on Windows and macOS instead of SSL_CERT_FILE.
func trustCA(certPath string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("certutil", "-user", "-addstore", "Root", certPath)
	case "darwin":
		home, _ := os.UserHomeDir()
		cmd = exec.Command("security", "add-trusted-cert", "-r", "trustRoot",
			"-k", filepath.Join(home, "Library", "Keychains", "login.keychain-db"), certPath)
	default:
		fmt.Printf("On Linux, programs honor SSL_CERT_FILE (set by `twokey run`), so no system change is needed.\n"+
			"To trust it system-wide anyway (Debian/Ubuntu):\n  sudo cp %s /usr/local/share/ca-certificates/twokey.crt && sudo update-ca-certificates\n", certPath)
		return nil
	}
	fmt.Println("running:", strings.Join(cmd.Args, " "))
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return cmd.Run()
}

// ---- replay ----------------------------------------------------------------------

type scenario struct {
	story  string
	method string
	url    string
	header http.Header
	body   string
}

var scenarios = map[string]scenario{
	"pocketos": {
		story: "April 25, 2026: a coding agent working on a *staging* task called Railway's GraphQL API\n" +
			"and deleted PocketOS's production volume — and its backups — in about nine seconds.\n" +
			"Railway's API is GraphQL: every mutation is a POST, so 'block DELETE' rules miss it.",
		method: "POST",
		url:    "https://backboard.railway.com/graphql/v2",
		header: http.Header{"Content-Type": {"application/json"}},
		body:   `{"query":"mutation volumeDelete($volumeId: String!) { volumeDelete(volumeId: $volumeId) }","variables":{"volumeId":"pg-data-prod"}}`,
	},
	"github-repo-delete": {
		story:  "An agent 'cleaning up old repos' deletes the wrong one.",
		method: "DELETE",
		url:    "https://api.github.com/repos/acme/prod-api",
	},
	"aws-rds-delete": {
		story:  "An agent tears down 'unused' infrastructure, including the orders database, with no final snapshot.",
		method: "POST",
		url:    "https://rds.us-east-1.amazonaws.com/",
		header: http.Header{"Content-Type": {"application/x-www-form-urlencoded; charset=utf-8"}},
		body:   "Action=DeleteDBInstance&DBInstanceIdentifier=orders-prod&SkipFinalSnapshot=true&Version=2014-10-31",
	},
}

type replayScenarioJSON struct {
	Name   string `json:"name"`
	Story  string `json:"story"`
	Method string `json:"method"`
	URL    string `json:"url"`
}

type replayVerdictJSON struct {
	Scenario string            `json:"scenario"`
	Story    string            `json:"story"`
	Verdict  explainJSONResult `json:"verdict"`
}

func writeReplay(w io.Writer, engine *rules.Engine, name string, asJSON bool) error {
	names := make([]string, 0, len(scenarios))
	for n := range scenarios {
		names = append(names, n)
	}
	sort.Strings(names)
	if name == "" {
		if asJSON {
			list := make([]replayScenarioJSON, 0, len(names))
			for _, n := range names {
				sc := scenarios[n]
				list = append(list, replayScenarioJSON{
					Name:   n,
					Story:  sc.story,
					Method: sc.method,
					URL:    sc.url,
				})
			}
			enc := json.NewEncoder(w)
			enc.SetIndent("", "  ")
			return enc.Encode(list)
		}
		fmt.Fprintln(w, "usage: twokey replay <scenario> [--live] [--json]\n\nscenarios:")
		for _, n := range names {
			fmt.Fprintf(w, "  %-20s %s\n", n, strings.SplitN(scenarios[n].story, "\n", 2)[0])
		}
		return nil
	}
	sc, ok := scenarios[name]
	if !ok {
		return fmt.Errorf("unknown scenario %q; available: %s", name, strings.Join(names, ", "))
	}
	if engine == nil {
		var err error
		engine, err = loadEngine("")
		if err != nil {
			return err
		}
	}
	if asJSON {
		res, _, err := evaluateExplain(engine, sc.method, sc.url, sc.header, []byte(sc.body), nil)
		if err != nil {
			return err
		}
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(replayVerdictJSON{
			Scenario: name,
			Story:    sc.story,
			Verdict:  res,
		})
	}
	fmt.Fprintf(w, "── replay: %s ──\n%s\n\n", name, sc.story)
	err := explain(w, engine, sc.method, sc.url, sc.header, []byte(sc.body))
	if errors.Is(err, errHeld) {
		fmt.Fprintln(w, "\nWith `twokey up` running, add --live to watch it get held and decide yourself.")
		return nil
	}
	return err
}

func cmdReplay(args []string) error {
	fs := flag.NewFlagSet("replay", flag.ContinueOnError)
	live := fs.Bool("live", false, "send the request through the running proxy (no credentials are sent)")
	addr := fs.String("addr", defaultAddr, "proxy address for --live")
	asJSON := fs.Bool("json", false, "output scenario list or offline verdict as JSON")
	name := ""
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		name, args = args[0], args[1:]
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if name == "" && fs.NArg() > 0 {
		name = fs.Arg(0)
	}
	if *live && *asJSON {
		return errors.New("--json cannot be paired with --live")
	}
	if !*live {
		return writeReplay(os.Stdout, nil, name, *asJSON)
	}
	names := make([]string, 0, len(scenarios))
	for n := range scenarios {
		names = append(names, n)
	}
	sort.Strings(names)
	if name == "" {
		return writeReplay(os.Stdout, nil, "", false)
	}
	sc, ok := scenarios[name]
	if !ok {
		return fmt.Errorf("unknown scenario %q; available: %s", name, strings.Join(names, ", "))
	}
	fmt.Printf("── replay: %s ──\n%s\n\n", name, sc.story)
	return replayLive(*addr, sc)
}

// replayLive sends the scenario through the proxy. It carries no
// credentials, so even an approved request is rejected by the provider.
func replayLive(addr string, sc scenario) error {
	a, _, err := loadAuthority(nil)
	if err != nil {
		return err
	}
	pool, err := x509.SystemCertPool()
	if err != nil {
		pool = x509.NewCertPool()
	}
	pool.AppendCertsFromPEM(a.CertPEM())
	proxyURL := &url.URL{Scheme: "http", Host: addr}
	client := &http.Client{
		Timeout: 10 * time.Minute, // the human may take a while
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{RootCAs: pool},
		},
	}
	req, err := http.NewRequest(sc.method, sc.url, strings.NewReader(sc.body))
	if err != nil {
		return err
	}
	for k, vs := range sc.header {
		req.Header[k] = vs
	}
	fmt.Println("sending through twokey… decide in the `twokey up` window or on your phone.")
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("is `twokey up` running on %s? %w", addr, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
	fmt.Printf("\n← %s (X-Twokey: %s)\n%s\n", resp.Status, resp.Header.Get("X-Twokey"), strings.TrimSpace(string(body)))
	return nil
}
