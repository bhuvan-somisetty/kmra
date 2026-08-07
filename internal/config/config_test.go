package config

import (
	"os"
	"testing"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
)

func TestLoadConfig_Defaults(t *testing.T) {
	cfg, err := LoadConfig("")
	if err != nil {
		t.Fatalf("unexpected error loading config: %v", err)
	}

	if cfg.Workers != 4 {
		t.Errorf("expected default 4 workers, got %d", cfg.Workers)
	}

	if cfg.SeverityThreshold != domain.SeverityLow {
		t.Errorf("expected default LOW threshold, got %s", cfg.SeverityThreshold)
	}
}

func TestLoadConfig_EnvOverrides(t *testing.T) {
	_ = os.Setenv("KMRA_WORKERS", "16")
	_ = os.Setenv("KMRA_SEVERITY_THRESHOLD", "HIGH")
	defer func() {
		_ = os.Unsetenv("KMRA_WORKERS")
		_ = os.Unsetenv("KMRA_SEVERITY_THRESHOLD")
	}()

	cfg, err := LoadConfig("")
	if err != nil {
		t.Fatalf("unexpected error loading config: %v", err)
	}

	if cfg.Workers != 16 {
		t.Errorf("expected 16 workers from env, got %d", cfg.Workers)
	}

	if cfg.SeverityThreshold != domain.SeverityHigh {
		t.Errorf("expected HIGH threshold from env, got %s", cfg.SeverityThreshold)
	}
}
