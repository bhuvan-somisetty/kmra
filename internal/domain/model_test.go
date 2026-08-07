package domain

import (
	"testing"
)

func TestSeverity_Weight(t *testing.T) {
	tests := []struct {
		sev  Severity
		want int
	}{
		{SeverityCritical, 25},
		{SeverityHigh, 15},
		{SeverityMedium, 8},
		{SeverityLow, 3},
		{Severity("UNKNOWN"), 5},
	}

	for _, tt := range tests {
		if got := tt.sev.Weight(); got != tt.want {
			t.Errorf("Severity(%s).Weight() = %d, want %d", tt.sev, got, tt.want)
		}
	}
}

func TestConfig_HelperMethods(t *testing.T) {
	cfg := &Config{
		IgnoredRules:       []string{"KS-001"},
		ExcludedNamespaces: []string{"kube-system"},
		ExcludedFiles:      []string{"*.tmp.yaml"},
	}

	if !cfg.IsRuleIgnored("KS-001") {
		t.Errorf("expected KS-001 to be ignored")
	}
	if cfg.IsRuleIgnored("KS-002") {
		t.Errorf("expected KS-002 not to be ignored")
	}

	if !cfg.IsNamespaceExcluded("kube-system") {
		t.Errorf("expected kube-system namespace to be excluded")
	}
	if cfg.IsNamespaceExcluded("default") {
		t.Errorf("expected default namespace not to be excluded")
	}

	if !cfg.IsPathExcluded("test.tmp.yaml") {
		t.Errorf("expected test.tmp.yaml to be excluded")
	}
	if cfg.IsPathExcluded("deployment.yaml") {
		t.Errorf("expected deployment.yaml not to be excluded")
	}
}
