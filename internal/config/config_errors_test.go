package config

import (
	"os"
	"path/filepath"
	"testing"
)

func writeCfg(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), ".kmra.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadConfig_Errors(t *testing.T) {
	if _, err := LoadConfig(writeCfg(t, "ignoredRules: [unterminated")); err == nil {
		t.Error("expected parse error")
	}
	if _, err := LoadConfig(writeCfg(t, "severityThreshold: urgent")); err == nil {
		t.Error("expected severity error")
	}
	if _, err := LoadConfig(filepath.Join(t.TempDir(), "nope.yaml")); err == nil {
		t.Error("expected error for an explicit missing file")
	}
}

func TestLoadConfig_OnlyRulesAndNamespaces(t *testing.T) {
	t.Setenv("KMRA_EXCLUDED_NAMESPACES", "infra, monitoring")
	cfg, err := LoadConfig(writeCfg(t, "onlyRules: [KS-001]\nseverityThreshold: high\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.OnlyRules) != 1 || cfg.SeverityThreshold != "HIGH" {
		t.Errorf("got onlyRules=%v threshold=%s", cfg.OnlyRules, cfg.SeverityThreshold)
	}
	if len(cfg.ExcludedNamespaces) != 2 || cfg.ExcludedNamespaces[1] != "monitoring" {
		t.Errorf("namespaces = %v", cfg.ExcludedNamespaces)
	}
}
