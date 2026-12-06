package engine

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
)

func TestBaseline(t *testing.T) {
	old := domain.Report{Violations: []domain.Violation{{RuleID: "KS-001", Fingerprint: "aaa"}}}
	data, _ := json.Marshal(old)
	path := filepath.Join(t.TempDir(), "baseline.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	seen, err := LoadBaseline(path)
	if err != nil || !seen["aaa"] {
		t.Fatalf("LoadBaseline: %v %v", seen, err)
	}
	rep := &domain.Report{Violations: []domain.Violation{{Fingerprint: "aaa"}, {Fingerprint: "bbb"}}}
	if n := FilterBaseline(rep, seen); n != 1 || len(rep.Violations) != 1 || rep.Violations[0].Fingerprint != "bbb" {
		t.Fatalf("FilterBaseline dropped %d, left %+v", n, rep.Violations)
	}
	if _, err := LoadBaseline(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Fatal("expected error for missing baseline")
	}
}
