package engine

import (
	"testing"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
)

func TestSortViolations(t *testing.T) {
	v := []domain.Violation{
		{RuleID: "KS-003", Severity: domain.SeverityMedium, FilePath: "a.yaml", Line: 1},
		{RuleID: "KS-002", Severity: domain.SeverityCritical, FilePath: "b.yaml", Line: 9},
		{RuleID: "KS-001", Severity: domain.SeverityCritical, FilePath: "b.yaml", Line: 2},
		{RuleID: "KS-008", Severity: domain.SeverityLow, FilePath: "a.yaml", Line: 1},
	}
	SortViolations(v)
	want := []string{"KS-001", "KS-002", "KS-003", "KS-008"}
	for i, id := range want {
		if v[i].RuleID != id {
			t.Fatalf("position %d: got %s, want %s", i, v[i].RuleID, id)
		}
	}
}
