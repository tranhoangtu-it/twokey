package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/tranhoangtu-it/twokey/internal/approval"
	"github.com/tranhoangtu-it/twokey/internal/ca"
	"github.com/tranhoangtu-it/twokey/internal/rules"
)

// allowTrustFile records which project allow files the human reviewed, by
// absolute path and SHA-256 of the content (like direnv's `allow`). The
// project directory is where the agent works and can write, so a
// ./.twokey-allow.yaml it wrote, or one that came with a cloned repo, must
// never pre-approve anything until a human trusts that exact content.
const allowTrustFile = "allow-trusted.json"

type trustStore struct {
	Files map[string]string `json:"files"` // absolute path -> sha256 hex
}

// allowLoad is the allow list to use and why a project file was skipped.
type allowLoad struct {
	allows  []rules.Allow
	path    string
	warning string // set when ./.twokey-allow.yaml exists but is not used
}

// loadProjectAllow returns the allow rules for this run. An explicit
// --allow FILE is the human naming the file, so it is used as is (and must
// exist). Otherwise ./.twokey-allow.yaml is used only if its current
// content was trusted with `twokey allow trust`.
func loadProjectAllow(home, explicit string) (allowLoad, error) {
	if explicit != "" {
		data, err := os.ReadFile(explicit)
		if err != nil {
			return allowLoad{}, fmt.Errorf("allow rules %s: %w", explicit, err)
		}
		allows, err := rules.ParseAllow(data)
		if err != nil {
			return allowLoad{}, fmt.Errorf("allow rules %s: %w", explicit, err)
		}
		if len(allows) == 0 {
			return allowLoad{}, fmt.Errorf("allow rules %s: no entries", explicit)
		}
		return allowLoad{allows: allows, path: explicit}, nil
	}
	data, err := os.ReadFile(defaultAllowFile)
	if errors.Is(err, os.ErrNotExist) {
		return allowLoad{}, nil
	}
	if err != nil {
		return allowLoad{}, fmt.Errorf("allow rules %s: %w", defaultAllowFile, err)
	}
	key, err := allowKey(defaultAllowFile)
	if err != nil {
		return allowLoad{}, err
	}
	store, err := readTrust(home)
	if err != nil {
		return allowLoad{path: key, warning: fmt.Sprintf("IGNORED %s: the trust list %s is unreadable (%v); fix or delete it, then run `twokey allow trust`",
			key, filepath.Join(home, allowTrustFile), err)}, nil
	}
	sum, ok := store.Files[key]
	switch {
	case !ok:
		return allowLoad{path: key, warning: fmt.Sprintf("IGNORED %s: not trusted yet (an agent can write files in this directory). Review it, then run `twokey allow trust`", key)}, nil
	case sum != digest(data):
		return allowLoad{path: key, warning: fmt.Sprintf("IGNORED %s: changed since you trusted it. Review it, then run `twokey allow trust`", key)}, nil
	}
	// Parse the bytes that were hashed, not a second read of the file.
	allows, err := rules.ParseAllow(data)
	if err != nil {
		return allowLoad{}, fmt.Errorf("allow rules %s: %w", key, err)
	}
	return allowLoad{allows: allows, path: key}, nil
}

// trustAllow records file's current content as reviewed. It refuses files
// that do not parse, and returns the entries so the human sees what they
// trusted.
func trustAllow(home, file string) (allowLoad, error) {
	if file == "" {
		file = defaultAllowFile
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return allowLoad{}, err
	}
	allows, err := rules.ParseAllow(data)
	if err != nil {
		return allowLoad{}, fmt.Errorf("%s: %w", file, err)
	}
	key, err := allowKey(file)
	if err != nil {
		return allowLoad{}, err
	}
	store, err := readTrust(home)
	if err != nil {
		store = trustStore{} // unreadable list: start over rather than block trusting
	}
	if store.Files == nil {
		store.Files = map[string]string{}
	}
	store.Files[key] = digest(data)
	if err := writeTrust(home, store); err != nil {
		return allowLoad{}, err
	}
	return allowLoad{allows: allows, path: key}, nil
}

// revokeAllow forgets file; it reports whether it was trusted.
func revokeAllow(home, file string) (bool, error) {
	if file == "" {
		file = defaultAllowFile
	}
	key, err := allowKey(file)
	if err != nil {
		return false, err
	}
	store, err := readTrust(home)
	if err != nil {
		return false, err
	}
	if _, ok := store.Files[key]; !ok {
		return false, nil
	}
	delete(store.Files, key)
	return true, writeTrust(home, store)
}

// allowKey is the canonical absolute path of an allow file.
func allowKey(file string) (string, error) {
	abs, err := filepath.Abs(file)
	if err != nil {
		return "", err
	}
	if real, err := filepath.EvalSymlinks(abs); err == nil {
		abs = real
	}
	return abs, nil
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func readTrust(home string) (trustStore, error) {
	data, err := os.ReadFile(filepath.Join(home, allowTrustFile))
	if errors.Is(err, os.ErrNotExist) {
		return trustStore{Files: map[string]string{}}, nil
	}
	if err != nil {
		return trustStore{}, err
	}
	var s trustStore
	if err := json.Unmarshal(data, &s); err != nil {
		return trustStore{}, err
	}
	if s.Files == nil {
		s.Files = map[string]string{}
	}
	return s, nil
}

// writeTrust replaces the trust list atomically, readable only by the user.
func writeTrust(home string, s trustStore) error {
	if err := os.MkdirAll(home, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(home, allowTrustFile+".*.tmp") // created 0600
	if err != nil {
		return err
	}
	name := tmp.Name()
	_, werr := tmp.Write(append(data, '\n'))
	if cerr := tmp.Close(); werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = ca.RestrictToUser(name) // Windows ignores 0600
	}
	if werr == nil {
		werr = os.Rename(name, filepath.Join(home, allowTrustFile))
	}
	if werr != nil {
		os.Remove(name)
	}
	return werr
}

func cmdAllow(args []string) error {
	const usage = "usage: twokey allow <trust|revoke> [FILE] | twokey allow list [--status trusted|modified|missing] [--exit-code] [--json] | twokey allow check [--json] [FILE]"
	if len(args) == 0 {
		return errors.New(usage)
	}
	home, err := homeDir()
	if err != nil {
		return err
	}
	if args[0] == "list" {
		fs := flag.NewFlagSet("allow list", flag.ContinueOnError)
		asJSON := fs.Bool("json", false, "output trusted allow files as JSON")
		status := fs.String("status", "", "filter trusted allow files by status (trusted|modified|missing)")
		exitCode := fs.Bool("exit-code", false, "exit non-zero if any trusted allow file is modified or missing")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() > 0 {
			return errors.New(usage)
		}
		return writeAllowListWithOptions(os.Stdout, home, allowListOptions{
			JSON:     *asJSON,
			Status:   *status,
			ExitCode: *exitCode,
		})
	}
	if args[0] == "check" {
		fs := flag.NewFlagSet("allow check", flag.ContinueOnError)
		asJSON := fs.Bool("json", false, "output allow trust status as JSON")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() > 1 {
			return errors.New(usage)
		}
		file := ""
		if fs.NArg() == 1 {
			file = fs.Arg(0)
		}
		return writeAllowCheck(os.Stdout, home, file, *asJSON)
	}
	if len(args) > 2 {
		return errors.New(usage)
	}
	file := ""
	if len(args) == 2 {
		file = args[1]
	}
	switch args[0] {
	case "trust":
		got, err := trustAllow(home, file)
		if err != nil {
			return err
		}
		fmt.Printf("trusted %s (%d entr%s) — it is used until its content changes:\n", approval.Clean(got.path), len(got.allows), plural(len(got.allows), "y", "ies"))
		printAllowEntries(got.allows)
		return nil
	case "revoke":
		ok, err := revokeAllow(home, file)
		if err != nil {
			return err
		}
		if !ok {
			fmt.Println("not trusted; nothing to revoke")
			return nil
		}
		fmt.Println("revoked: twokey ignores it until you trust it again")
		return nil
	default:
		return errors.New(usage)
	}
}

type trustedAllowEntry struct {
	Path   string `json:"path"`
	Status string `json:"status"` // "trusted", "modified", or "missing"
	Rules  int    `json:"rules"`
	SHA256 string `json:"sha256"`
}

func listTrustedAllowFiles(home string) ([]trustedAllowEntry, error) {
	store, err := readTrust(home)
	if err != nil {
		return nil, err
	}
	paths := make([]string, 0, len(store.Files))
	for p := range store.Files {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	out := make([]trustedAllowEntry, 0, len(paths))
	for _, p := range paths {
		expectedSum := store.Files[p]
		entry := trustedAllowEntry{
			Path:   p,
			SHA256: expectedSum,
		}
		data, rerr := os.ReadFile(p)
		if rerr != nil {
			entry.Status = "missing"
			out = append(out, entry)
			continue
		}
		if allows, perr := rules.ParseAllow(data); perr == nil {
			entry.Rules = len(allows)
		}
		if digest(data) == expectedSum {
			entry.Status = "trusted"
		} else {
			entry.Status = "modified"
		}
		out = append(out, entry)
	}
	return out, nil
}

type allowListOptions struct {
	JSON     bool
	Status   string
	ExitCode bool
}

var errAllowDrift = errors.New("allow trust drift detected")

func validateAllowListStatus(raw string) (string, error) {
	status := strings.ToLower(strings.TrimSpace(raw))
	switch status {
	case "", "trusted", "modified", "missing":
		return status, nil
	default:
		return "", fmt.Errorf("invalid --status %q: expected trusted|modified|missing", raw)
	}
}

func writeAllowList(w io.Writer, home string, asJSON bool) error {
	return writeAllowListWithOptions(w, home, allowListOptions{JSON: asJSON})
}

func writeAllowListWithOptions(w io.Writer, home string, opts allowListOptions) error {
	statusFilter, err := validateAllowListStatus(opts.Status)
	if err != nil {
		return err
	}
	allEntries, err := listTrustedAllowFiles(home)
	if err != nil {
		return err
	}
	hasDrift := false
	entries := make([]trustedAllowEntry, 0, len(allEntries))
	for _, e := range allEntries {
		if e.Status != "trusted" {
			hasDrift = true
		}
		if statusFilter == "" || e.Status == statusFilter {
			entries = append(entries, e)
		}
	}
	if opts.JSON {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		if err := enc.Encode(map[string]any{
			"trusted": entries,
		}); err != nil {
			return err
		}
	} else if len(entries) == 0 {
		if statusFilter != "" {
			fmt.Fprintf(w, "no allow files with status %s\n", statusFilter)
		} else {
			fmt.Fprintln(w, "no allow files trusted yet")
		}
	} else {
		for _, e := range entries {
			fmt.Fprintf(w, "%-10s %3d rule(s)  %s\n", e.Status, e.Rules, approval.Clean(e.Path))
		}
	}
	if opts.ExitCode && hasDrift {
		return fmt.Errorf("%w: one or more trusted allow files are modified or missing", errAllowDrift)
	}
	return nil
}

func checkAllowStatus(home, file string) (trustedAllowEntry, error) {
	if file == "" {
		file = defaultAllowFile
	}
	key, err := allowKey(file)
	if err != nil {
		return trustedAllowEntry{}, err
	}
	entry := trustedAllowEntry{Path: key}
	data, rerr := os.ReadFile(key)
	if rerr != nil {
		entry.Status = "missing"
		return entry, nil
	}
	entry.SHA256 = digest(data)
	allows, perr := rules.ParseAllow(data)
	if perr != nil {
		entry.Status = "invalid"
		return entry, nil
	}
	entry.Rules = len(allows)
	store, terr := readTrust(home)
	if terr != nil {
		return trustedAllowEntry{}, terr
	}
	expectedSum, ok := store.Files[key]
	switch {
	case !ok:
		entry.Status = "untrusted"
	case expectedSum != entry.SHA256:
		entry.Status = "modified"
	default:
		entry.Status = "trusted"
	}
	return entry, nil
}

func writeAllowCheck(w io.Writer, home, file string, asJSON bool) error {
	entry, err := checkAllowStatus(home, file)
	if err != nil {
		return err
	}
	if asJSON {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		if err := enc.Encode(struct {
			Path    string `json:"path"`
			Status  string `json:"status"`
			Trusted bool   `json:"trusted"`
			Rules   int    `json:"rules"`
			SHA256  string `json:"sha256"`
		}{
			Path:    entry.Path,
			Status:  entry.Status,
			Trusted: entry.Status == "trusted",
			Rules:   entry.Rules,
			SHA256:  entry.SHA256,
		}); err != nil {
			return err
		}
	} else {
		fmt.Fprintf(w, "%s (%d rule(s))  %s\n", entry.Status, entry.Rules, approval.Clean(entry.Path))
	}
	if entry.Status != "trusted" {
		return fmt.Errorf("allow file %s is %s", approval.Clean(entry.Path), entry.Status)
	}
	return nil
}

func printAllowEntries(allows []rules.Allow) {
	sorted := append([]rules.Allow(nil), allows...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Rule < sorted[j].Rule })
	for _, a := range sorted {
		line := fmt.Sprintf("  %-28s resource %q", approval.Clean(a.Rule), approval.Clean(a.Resource))
		if a.Reason != "" {
			line += "  (" + approval.Clean(a.Reason) + ")"
		}
		fmt.Println(line)
	}
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
