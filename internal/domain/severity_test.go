package domain

import "testing"

func TestParseSeverity(t *testing.T) {
	cases := map[string]Severity{"high": SeverityHigh, " Critical ": SeverityCritical, "LOW": SeverityLow, "medium": SeverityMedium}
	for in, want := range cases {
		got, err := ParseSeverity(in)
		if err != nil || got != want {
			t.Errorf("ParseSeverity(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := ParseSeverity("urgent"); err == nil {
		t.Error("expected error for unknown severity")
	}
}

func TestSeverityRankOrder(t *testing.T) {
	if !(SeverityCritical.Rank() > SeverityHigh.Rank() && SeverityHigh.Rank() > SeverityMedium.Rank() && SeverityMedium.Rank() > SeverityLow.Rank()) {
		t.Fatal("severity ranks are not ordered")
	}
	if Severity("x").Rank() != 0 {
		t.Fatal("unknown severity should rank 0")
	}
}

func TestIsRuleSelected(t *testing.T) {
	var nilCfg *Config
	if !nilCfg.IsRuleSelected("KS-001") {
		t.Error("nil config should select all rules")
	}
	cfg := &Config{OnlyRules: []string{"ks-001"}}
	if !cfg.IsRuleSelected("KS-001") || cfg.IsRuleSelected("KS-002") {
		t.Error("onlyRules filtering is wrong")
	}
}
