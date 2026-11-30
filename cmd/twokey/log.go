package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/tranhoangtu-it/twokey/internal/approval"
	"github.com/tranhoangtu-it/twokey/internal/audit"
)

type logOptions struct {
	n                int
	provider         string
	excludeProvider  string
	rule             string
	excludeRule      string
	resource         string
	excludeResource  string
	host             string
	excludeHost      string
	decision         string
	excludeDecision  string
	excludeDecisions map[string]bool
	method           string
	excludeMethod    string
	query            string
	denied           bool
	since            time.Duration
	json             bool
	stats            bool
	exitCode         bool
	reverse          bool
	now              time.Time
}

var errMatchingLogEntries = errors.New("matching audit entries found")

// maxAuditLine is the longest entry `twokey log` shows; longer ones (an
// agent can send a huge URL) are counted as skipped, not printed.
const maxAuditLine = 1 << 20

func normalizeDecisionFilter(raw string) (string, error) {
	d := strings.ToUpper(strings.TrimSpace(raw))
	switch d {
	case "", "APPROVED", "DENIED", "OBSERVED", "ALLOWLIST":
		return d, nil
	default:
		return "", fmt.Errorf("invalid --decision %q (want approved, denied, observed, or allowlist)", raw)
	}
}

func parseExcludeDecisions(raw string) (map[string]bool, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	out := make(map[string]bool)
	for _, part := range strings.Split(raw, ",") {
		trimmed := strings.TrimSpace(part)
		if trimmed == "" {
			continue
		}
		norm, err := normalizeDecisionFilter(trimmed)
		if err != nil {
			return nil, fmt.Errorf("invalid --exclude-decision value: %w", err)
		}
		out[norm] = true
	}
	return out, nil
}

func cmdLog(args []string) error {
	fs := flag.NewFlagSet("log", flag.ContinueOnError)
	var o logOptions
	fs.IntVar(&o.n, "n", 20, "show the last N entries")
	fs.StringVar(&o.provider, "provider", "", "only this provider (github, railway, postgres, …)")
	fs.StringVar(&o.excludeProvider, "exclude-provider", "", "comma-separated providers to exclude")
	fs.StringVar(&o.rule, "rule", "", "only entries matching this rule ID or '*' glob (e.g. github.repo.*, *.delete)")
	fs.StringVar(&o.excludeRule, "exclude-rule", "", "comma-separated rule IDs or '*' globs to exclude")
	fs.StringVar(&o.resource, "resource", "", "only entries matching this resource or '*' glob (e.g. acme/*, *prod*)")
	fs.StringVar(&o.excludeResource, "exclude-resource", "", "comma-separated resources or '*' globs to exclude")
	fs.StringVar(&o.host, "host", "", "only entries matching this request host or '*' glob (e.g. *.github.com)")
	fs.StringVar(&o.excludeHost, "exclude-host", "", "comma-separated request hosts or '*' globs to exclude")
	fs.StringVar(&o.decision, "decision", "", "only entries with this decision (approved|denied|observed|allowlist)")
	fs.StringVar(&o.excludeDecision, "exclude-decision", "", "comma-separated decisions to exclude (approved|denied|observed|allowlist)")
	fs.StringVar(&o.method, "method", "", "only entries with this HTTP method (e.g. DELETE, POST)")
	fs.StringVar(&o.excludeMethod, "exclude-method", "", "comma-separated HTTP/protocol methods or '*' globs to exclude")
	fs.StringVar(&o.query, "query", "", "search audit entry provider, rule, resource, host, method, decision, or URL by keyword")
	fs.StringVar(&o.query, "q", "", "shorthand for --query")
	fs.BoolVar(&o.denied, "denied", false, "only requests that were not approved")
	fs.DurationVar(&o.since, "since", 0, "only entries newer than this (e.g. 24h)")
	fs.BoolVar(&o.json, "json", false, "print raw JSON lines (or JSON object with --stats)")
	fs.BoolVar(&o.stats, "stats", false, "summarize held/decision counts and providers instead of listing entries")
	fs.BoolVar(&o.exitCode, "exit-code", false, "exit non-zero if any matching audit entries are found")
	fs.BoolVar(&o.reverse, "reverse", false, "show matching entries newest-first instead of chronological order")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if o.n < 0 {
		return fmt.Errorf("-n must be 0 (everything) or more, got %d", o.n)
	}
	if o.since < 0 {
		return fmt.Errorf("--since must be a positive duration such as 24h, got %s", o.since)
	}
	normDecision, err := normalizeDecisionFilter(o.decision)
	if err != nil {
		return err
	}
	o.decision = normDecision
	excludeDecisions, err := parseExcludeDecisions(o.excludeDecision)
	if err != nil {
		return err
	}
	o.excludeDecisions = excludeDecisions
	o.method = strings.ToUpper(strings.TrimSpace(o.method))
	home, err := homeDir()
	if err != nil {
		return err
	}
	o.now = time.Now()
	return runLogDir(os.Stdout, home, o)
}

func runLogDir(w io.Writer, home string, o logOptions) error {
	path := filepath.Join(home, "audit.jsonl")
	files := audit.Files(path) // rotated files first: oldest entries first
	if len(files) == 0 {
		if o.json {
			return newLogPrinter(w, o).finish()
		}
		fmt.Fprintln(w, "no audit log yet at", path, "— nothing has been held.")
		return nil
	}
	return printLogFiles(w, files, o)
}

// printLogFiles prints entries from several files (oldest first) as one log.
func printLogFiles(w io.Writer, paths []string, o logOptions) error {
	if o.excludeDecisions == nil && strings.TrimSpace(o.excludeDecision) != "" {
		parsed, err := parseExcludeDecisions(o.excludeDecision)
		if err != nil {
			return err
		}
		o.excludeDecisions = parsed
	}
	p := newLogPrinter(w, o)
	for _, path := range paths {
		f, err := os.Open(path)
		if errors.Is(err, os.ErrNotExist) {
			continue // rotated away while we were reading
		}
		if err != nil {
			return err
		}
		err = p.read(f)
		f.Close()
		if err != nil {
			return err
		}
	}
	return p.finish()
}

type logLine struct {
	raw   string
	entry audit.Entry
}

// printLog prints the entries of one audit stream.
func printLog(w io.Writer, r io.Reader, o logOptions) error {
	if o.excludeDecisions == nil && strings.TrimSpace(o.excludeDecision) != "" {
		parsed, err := parseExcludeDecisions(o.excludeDecision)
		if err != nil {
			return err
		}
		o.excludeDecisions = parsed
	}
	p := newLogPrinter(w, o)
	if err := p.read(r); err != nil {
		return err
	}
	return p.finish()
}

// logPrinter streams entries: with -n it keeps only the last n matching
// entries (a ring), so memory stays bounded however large the log is.
type logPrinter struct {
	w         io.Writer
	o         logOptions
	ring      []logLine
	next      int
	matched   int
	printed   int
	malformed int
	err       error // first error re-encoding an entry
	total     int
	approved  int
	denied    int
	observed  int
	allowlist int
	providers map[string]int
	rules     map[string]int
}

func newLogPrinter(w io.Writer, o logOptions) *logPrinter {
	return &logPrinter{
		w:         w,
		o:         o,
		providers: make(map[string]int),
		rules:     make(map[string]int),
	}
}

// read consumes one file. Lines longer than maxAuditLine are skipped
// without being held in memory.
func (p *logPrinter) read(r io.Reader) error {
	br := bufio.NewReaderSize(r, 64*1024)
	var line []byte
	tooLong := false
	for {
		chunk, err := br.ReadSlice('\n')
		if !tooLong {
			if len(line)+len(chunk) > maxAuditLine+1 {
				tooLong, line = true, line[:0]
			} else {
				line = append(line, chunk...)
			}
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue // the line goes on
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		p.line(line, tooLong)
		line, tooLong = line[:0], false
		if err != nil { // io.EOF; an unterminated last line was handled above
			return nil
		}
	}
}

func (p *logPrinter) line(b []byte, tooLong bool) {
	raw := strings.TrimSpace(string(b))
	if raw == "" && !tooLong {
		return
	}
	var e audit.Entry
	switch {
	case tooLong: // agent-sized URL: skip, don't flood the terminal
		p.malformed++
	case json.Unmarshal([]byte(raw), &e) != nil:
		p.malformed++
	case keepEntry(e, p.o):
		p.matched++
		if p.o.stats {
			p.recordStat(e)
			return
		}
		p.keep(logLine{raw, e})
	}
}

func (p *logPrinter) recordStat(e audit.Entry) {
	p.total++
	switch decisionLabel(e) {
	case "APPROVED":
		p.approved++
	case "DENIED":
		p.denied++
	case "OBSERVED":
		p.observed++
	case "ALLOWLIST":
		p.allowlist++
	}
	if len(e.Matches) == 0 {
		p.providers["uninspectable"]++
		return
	}
	seen := make(map[string]struct{}, len(e.Matches))
	seenRules := make(map[string]struct{}, len(e.Matches))
	for _, m := range e.Matches {
		prov := strings.ToLower(strings.TrimSpace(m.Provider))
		if prov == "" {
			prov = "unknown"
		}
		if _, ok := seen[prov]; !ok {
			seen[prov] = struct{}{}
			p.providers[prov]++
		}
		ruleID := strings.ToLower(strings.TrimSpace(m.RuleID))
		if ruleID != "" {
			if _, ok := seenRules[ruleID]; !ok {
				seenRules[ruleID] = struct{}{}
				p.rules[ruleID]++
			}
		}
	}
}

func (p *logPrinter) keep(l logLine) {
	if p.o.n <= 0 && !p.o.reverse { // everything chronologically: print as we go
		p.print(l)
		return
	}
	if p.o.n <= 0 || len(p.ring) < p.o.n {
		p.ring = append(p.ring, l)
		return
	}
	p.ring[p.next] = l
	p.next = (p.next + 1) % p.o.n
}

func (p *logPrinter) print(l logLine) {
	p.printed++
	if p.o.json {
		// Re-encode: encoding/json escapes control characters, so a
		// tampered log cannot send raw escape sequences to the terminal.
		out, err := json.Marshal(l.entry)
		if err != nil {
			if p.err == nil {
				p.err = err
			}
			return
		}
		fmt.Fprintln(p.w, string(out))
		return
	}
	fmt.Fprintln(p.w, formatEntry(l.entry))
}

func (p *logPrinter) finish() error {
	if p.o.stats {
		if err := p.finishStats(); err != nil {
			return err
		}
		if p.o.exitCode && p.matched > 0 {
			return errMatchingLogEntries
		}
		return nil
	}
	for i := range p.ring {
		idx := (p.next + i) % len(p.ring)
		if p.o.reverse {
			idx = (p.next + len(p.ring) - 1 - i) % len(p.ring)
		}
		p.print(p.ring[idx])
	}
	if !p.o.json {
		if p.printed == 0 {
			fmt.Fprintln(p.w, "no matching entries")
		}
		if p.malformed > 0 {
			fmt.Fprintf(p.w, "(skipped %d malformed line(s))\n", p.malformed)
		}
	}
	if p.err != nil {
		return p.err
	}
	if p.o.exitCode && p.matched > 0 {
		return errMatchingLogEntries
	}
	return nil
}

type logStatsReport struct {
	Total     int            `json:"total"`
	Approved  int            `json:"approved"`
	Denied    int            `json:"denied"`
	Observed  int            `json:"observed"`
	Allowlist int            `json:"allowlist"`
	Malformed int            `json:"malformed"`
	Providers map[string]int `json:"providers"`
	Rules     map[string]int `json:"rules,omitempty"`
}

func (p *logPrinter) finishStats() error {
	if p.o.json {
		out, err := json.Marshal(logStatsReport{
			Total:     p.total,
			Approved:  p.approved,
			Denied:    p.denied,
			Observed:  p.observed,
			Allowlist: p.allowlist,
			Malformed: p.malformed,
			Providers: p.providers,
			Rules:     p.rules,
		})
		if err != nil {
			return err
		}
		fmt.Fprintln(p.w, string(out))
		return nil
	}
	if p.total == 0 {
		fmt.Fprintln(p.w, "no matching entries")
		if p.malformed > 0 {
			fmt.Fprintf(p.w, "(skipped %d malformed line(s))\n", p.malformed)
		}
		return nil
	}
	fmt.Fprintf(
		p.w,
		"Total: %d  (approved: %d, denied: %d, observed: %d, allowlist: %d)\n",
		p.total, p.approved, p.denied, p.observed, p.allowlist,
	)
	if len(p.providers) > 0 {
		names := make([]string, 0, len(p.providers))
		for k := range p.providers {
			names = append(names, k)
		}
		sort.Strings(names)
		fmt.Fprintln(p.w, "Providers:")
		for _, name := range names {
			fmt.Fprintf(p.w, "  %-16s %d\n", approval.Clean(name), p.providers[name])
		}
	}
	if len(p.rules) > 0 {
		ruleNames := make([]string, 0, len(p.rules))
		for k := range p.rules {
			ruleNames = append(ruleNames, k)
		}
		sort.Strings(ruleNames)
		fmt.Fprintln(p.w, "Rules:")
		for _, name := range ruleNames {
			fmt.Fprintf(p.w, "  %-28s %d\n", approval.Clean(name), p.rules[name])
		}
	}
	if p.malformed > 0 {
		fmt.Fprintf(p.w, "(skipped %d malformed line(s))\n", p.malformed)
	}
	return nil
}

func keepEntry(e audit.Entry, o logOptions) bool {
	if o.denied && e.Approved {
		return false
	}
	if o.decision != "" && !strings.EqualFold(decisionLabel(e), strings.TrimSpace(o.decision)) {
		return false
	}
	if len(o.excludeDecisions) > 0 && o.excludeDecisions[strings.ToUpper(decisionLabel(e))] {
		return false
	}
	if o.method != "" && !strings.EqualFold(strings.TrimSpace(e.Method), o.method) {
		return false
	}
	if o.excludeMethod != "" && matchesAnyRuleGlob(o.excludeMethod, strings.TrimSpace(e.Method)) {
		return false
	}
	if o.since > 0 && e.Time.Before(o.now.Add(-o.since)) {
		return false
	}
	matchAny := func(pred func(i int) bool) bool {
		for i := range e.Matches {
			if pred(i) {
				return true
			}
		}
		return false
	}
	if o.provider != "" && !matchAny(func(i int) bool { return strings.EqualFold(e.Matches[i].Provider, o.provider) }) {
		return false
	}
	if o.excludeProvider != "" {
		excluded := parseExcludeProviderSet(o.excludeProvider)
		if len(excluded) > 0 && matchAny(func(i int) bool { return excluded[strings.ToLower(strings.TrimSpace(e.Matches[i].Provider))] }) {
			return false
		}
	}
	if o.rule != "" && !matchAny(func(i int) bool { return matchRuleFilter(o.rule, e.Matches[i].RuleID) }) {
		return false
	}
	if o.excludeRule != "" && matchAny(func(i int) bool {
		return matchesAnyRuleGlob(o.excludeRule, e.Matches[i].RuleID)
	}) {
		return false
	}
	if o.resource != "" && !matchAny(func(i int) bool { return matchRuleFilter(o.resource, e.Matches[i].Resource) }) {
		return false
	}
	if o.excludeResource != "" && matchAny(func(i int) bool {
		return matchesAnyRuleGlob(o.excludeResource, e.Matches[i].Resource)
	}) {
		return false
	}
	if o.host != "" && !matchRuleFilter(o.host, entryHost(e.URL)) {
		return false
	}
	if o.excludeHost != "" {
		if h := entryHost(e.URL); h != "" && matchesAnyRuleGlob(o.excludeHost, h) {
			return false
		}
	}
	if wantQ := strings.ToLower(strings.TrimSpace(o.query)); wantQ != "" && !entryMatchesQuery(e, wantQ) {
		return false
	}
	return true
}

func entryMatchesQuery(e audit.Entry, wantQ string) bool {
	fields := []string{
		e.Method,
		decisionLabel(e),
		e.URL,
		entryHost(e.URL),
		e.By,
		e.Reason,
		e.Uninspectable,
	}
	for _, f := range fields {
		if strings.Contains(strings.ToLower(f), wantQ) {
			return true
		}
	}
	for _, m := range e.Matches {
		if strings.Contains(strings.ToLower(m.Provider), wantQ) ||
			strings.Contains(strings.ToLower(m.RuleID), wantQ) ||
			strings.Contains(strings.ToLower(m.Operation), wantQ) ||
			strings.Contains(strings.ToLower(m.Resource), wantQ) {
			return true
		}
	}
	return false
}

func entryHost(rawURL string) string {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" || strings.ContainsAny(trimmed, " \t") {
		return ""
	}
	if !strings.Contains(trimmed, "://") {
		trimmed = "https://" + trimmed
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(u.Hostname())
}

func matchesAnyRuleGlob(csv, target string) bool {
	for _, rawPat := range strings.Split(csv, ",") {
		if pat := strings.TrimSpace(rawPat); pat != "" && matchRuleFilter(pat, target) {
			return true
		}
	}
	return false
}

// matchRuleFilter checks whether ruleID matches pattern (case-insensitive, '*' matches zero or more chars).
func matchRuleFilter(pattern, ruleID string) bool {
	pat := strings.ToLower(strings.TrimSpace(pattern))
	id := strings.ToLower(strings.TrimSpace(ruleID))
	if pat == "" || pat == "*" {
		return true
	}
	pi, si := 0, 0
	starIdx, matchIdx := -1, 0
	for si < len(id) {
		if pi < len(pat) && pat[pi] == id[si] {
			pi++
			si++
		} else if pi < len(pat) && pat[pi] == '*' {
			starIdx = pi
			matchIdx = si
			pi++
		} else if starIdx != -1 {
			pi = starIdx + 1
			matchIdx++
			si = matchIdx
		} else {
			return false
		}
	}
	for pi < len(pat) && pat[pi] == '*' {
		pi++
	}
	return pi == len(pat)
}

func decisionLabel(e audit.Entry) string {
	switch {
	case e.By == "observe":
		return "OBSERVED"
	case e.By == "allowlist":
		return "ALLOWLIST"
	case e.Approved:
		return "APPROVED"
	default:
		return "DENIED"
	}
}

func formatEntry(e audit.Entry) string {
	what := approval.Clean(e.Uninspectable)
	if len(e.Matches) > 0 {
		m := e.Matches[0]
		res := m.Resource
		if res == "" {
			res = "(unknown resource)"
		}
		what = approval.Clean(fmt.Sprintf("%s %s %s", m.Provider, m.Operation, res))
		if n := len(e.Matches) - 1; n > 0 {
			what += fmt.Sprintf(" (+%d more)", n)
		}
	}
	return fmt.Sprintf("%s  %-9s %s  [%s: %s]", e.Time.Local().Format("2006-01-02 15:04:05"), decisionLabel(e),
		what, approval.Clean(e.By), approval.Clean(e.Reason))
}
