package engine

import (
	"testing"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
)

func TestCalculateScore(t *testing.T) {
	crit := domain.Violation{RuleID: "KS-001", Severity: domain.SeverityCritical}
	if s, g := CalculateScore(nil, 0, nil); s != 100 || g != "A+" {
		t.Fatalf("empty scan: %d %s", s, g)
	}
	if s, _ := CalculateScore([]domain.Violation{crit}, 1, nil); s != 75 {
		t.Fatalf("one critical on one resource: %d", s)
	}
	if s, _ := CalculateScore([]domain.Violation{crit}, 5, nil); s != 95 {
		t.Fatalf("one critical over five resources: %d", s)
	}
	many := make([]domain.Violation, 10)
	for i := range many {
		many[i] = crit
	}
	if s, g := CalculateScore(many, 1, nil); s != 0 || g != "F" {
		t.Fatalf("score must floor at 0: %d %s", s, g)
	}
	cfg := &domain.Config{CustomWeights: map[string]int{"KS-001": 1}}
	if s, _ := CalculateScore([]domain.Violation{crit}, 1, cfg); s != 99 {
		t.Fatalf("custom weight ignored: %d", s)
	}
}
