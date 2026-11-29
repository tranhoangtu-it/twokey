package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const userPack = `provider: acme
rules:
  - id: acme.db.delete
    hosts: ["api.acme.test"]
    methods: [DELETE]
    path: /v1/dbs/{db}
    resource: "{db}"
    severity: critical
`

const userFixture = `# source: https://docs.acme.test/api#delete-db
# resource: prod
DELETE https://api.acme.test/v1/dbs/prod
###
GET https://api.acme.test/v1/dbs/prod
`

func writeUserRules(t *testing.T, fixture string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "acme.yaml"), []byte(userPack), 0o600); err != nil {
		t.Fatal(err)
	}
	if fixture != "" {
		if err := os.WriteFile(filepath.Join(dir, "acme.db.delete.http"), []byte(fixture), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestRulesTestPassesWithGoodFixture(t *testing.T) {
	dir := writeUserRules(t, userFixture)
	var out bytes.Buffer
	if err := rulesTest(&out, dir, dir); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "1/1") {
		t.Fatalf("output: %s", out.String())
	}
}

func TestRulesTestFailsOnMissingOrWrongFixture(t *testing.T) {
	var out bytes.Buffer
	if err := rulesTest(&out, writeUserRules(t, ""), ""); err == nil {
		t.Fatal("missing fixture passed")
	}
	wrong := strings.Replace(userFixture, "/v1/dbs/prod\n###", "/v2/dbs/prod\n###", 1)
	out.Reset()
	if err := rulesTest(&out, writeUserRules(t, wrong), ""); err == nil || !strings.Contains(out.String(), "acme.db.delete") {
		t.Fatalf("wrong fixture passed: %v\n%s", err, out.String())
	}
}

func TestRulesTestJSONOutput(t *testing.T) {
	var okBuf bytes.Buffer
	if err := rulesTestWithFormat(&okBuf, writeUserRules(t, userFixture), "", true); err != nil {
		t.Fatalf("expected JSON pass, got %v\n%s", err, okBuf.String())
	}
	var passReport rulesTestJSONReport
	if err := json.Unmarshal(okBuf.Bytes(), &passReport); err != nil {
		t.Fatalf("invalid pass json: %v\n%s", err, okBuf.String())
	}
	if !passReport.OK || passReport.Passed != 1 || passReport.Total != 1 || len(passReport.Failures) != 0 {
		t.Fatalf("unexpected pass report: %+v", passReport)
	}

	var failBuf bytes.Buffer
	if err := rulesTestWithFormat(&failBuf, writeUserRules(t, ""), "", true); err == nil {
		t.Fatal("expected error when fixture is missing in JSON mode")
	}
	var failReport rulesTestJSONReport
	if err := json.Unmarshal(failBuf.Bytes(), &failReport); err != nil {
		t.Fatalf("invalid fail json: %v\n%s", err, failBuf.String())
	}
	if failReport.OK || failReport.Passed != 0 || failReport.Total != 1 || len(failReport.Failures) != 1 || failReport.Failures[0].Rule != "acme.db.delete" {
		t.Fatalf("unexpected fail report: %+v", failReport)
	}
}
