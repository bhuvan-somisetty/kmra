package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
)

// run executes the CLI with fresh flag values and returns its stdout and error.
func run(t *testing.T, args ...string) (string, error) {
	t.Helper()
	outputFormat, outputFile, failOn, baselinePath, failScore, onlyRules, rulesOutput = "terminal", "", "", "", 0, nil, "table"
	var buf bytes.Buffer
	RootCmd.SetOut(&buf)
	RootCmd.SetArgs(args)
	err := RootCmd.Execute()
	return buf.String(), err
}

func TestScanWritesJSONReport(t *testing.T) {
	out := filepath.Join(t.TempDir(), "r.json")
	if _, err := run(t, "scan", "-p", "../../examples/manifests", "-o", "json", "-f", out); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var rep domain.Report
	if err := json.Unmarshal(data, &rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.Violations) == 0 || rep.ToolVersion == "" || rep.Summary.SuppressedCount == 0 {
		t.Fatalf("unexpected report: %d findings, version %q, %d suppressed", len(rep.Violations), rep.ToolVersion, rep.Summary.SuppressedCount)
	}
}

func TestScanFailOn(t *testing.T) {
	out := filepath.Join(t.TempDir(), "r.json")
	_, err := run(t, "scan", "-p", "../../examples/manifests/vulnerable-pod.yaml", "-o", "json", "-f", out, "--fail-on", "critical")
	if err == nil || !strings.Contains(err.Error(), "--fail-on CRITICAL") {
		t.Fatalf("expected --fail-on error, got %v", err)
	}
	if _, err := run(t, "scan", "-p", "../../examples/manifests", "-o", "pdf"); err == nil {
		t.Fatal("expected unknown format error")
	}
}

func TestExplainAndRulesJSON(t *testing.T) {
	out, err := run(t, "explain", "ks-016")
	if err != nil || !strings.Contains(out, "KS-016") || !strings.Contains(out, "secretKeyRef") {
		t.Fatalf("explain: %v\n%s", err, out)
	}
	if _, err := run(t, "explain", "KS-999"); err == nil {
		t.Fatal("expected error for unknown rule")
	}
	out, err = run(t, "rules", "-o", "json")
	if err != nil {
		t.Fatal(err)
	}
	var list []map[string]string
	if err := json.Unmarshal([]byte(out), &list); err != nil || len(list) < 27 {
		t.Fatalf("rules json: %v, %d rules", err, len(list))
	}
}
