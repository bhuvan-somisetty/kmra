package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
	"gopkg.in/yaml.v3"
)

// DefaultConfig returns reasonable default settings for kmra.
func DefaultConfig() *domain.Config {
	return &domain.Config{
		IgnoredRules:       []string{},
		ExcludedNamespaces: []string{"kube-system", "kube-public"},
		ExcludedFiles:      []string{},
		SeverityThreshold:  domain.SeverityLow,
		Workers:            4,
		CustomWeights:      map[string]int{},
	}
}

// LoadConfig attempts to load a configuration from file and merge with environment variables.
func LoadConfig(path string) (*domain.Config, error) {
	cfg := DefaultConfig()

	targetPath := path
	if targetPath == "" {
		if _, err := os.Stat(".kmra.yaml"); err == nil {
			targetPath = ".kmra.yaml"
		}
	}

	if targetPath != "" {
		data, err := os.ReadFile(targetPath)
		if err != nil && path != "" {
			return nil, fmt.Errorf("reading config %s: %w", targetPath, err)
		}
		if err == nil {
			var fileCfg domain.Config
			if err := yaml.Unmarshal(data, &fileCfg); err != nil {
				return nil, fmt.Errorf("parsing config %s: %w", targetPath, err)
			} else {
				if len(fileCfg.IgnoredRules) > 0 {
					cfg.IgnoredRules = fileCfg.IgnoredRules
				}
				if len(fileCfg.ExcludedNamespaces) > 0 {
					cfg.ExcludedNamespaces = fileCfg.ExcludedNamespaces
				}
				if len(fileCfg.ExcludedFiles) > 0 {
					cfg.ExcludedFiles = fileCfg.ExcludedFiles
				}
				if fileCfg.SeverityThreshold != "" {
					cfg.SeverityThreshold = fileCfg.SeverityThreshold
				}
				if fileCfg.Workers > 0 {
					cfg.Workers = fileCfg.Workers
				}
				if len(fileCfg.OnlyRules) > 0 {
					cfg.OnlyRules = fileCfg.OnlyRules
				}
				if fileCfg.CustomWeights != nil {
					cfg.CustomWeights = fileCfg.CustomWeights
				}
			}
		}
	}

	// Environment variable overrides
	if workersStr := os.Getenv("KMRA_WORKERS"); workersStr != "" {
		if w, err := strconv.Atoi(workersStr); err == nil && w > 0 {
			cfg.Workers = w
		}
	}

	if sevStr := os.Getenv("KMRA_SEVERITY_THRESHOLD"); sevStr != "" {
		cfg.SeverityThreshold = domain.Severity(strings.ToUpper(sevStr))
	}

	if ignoredStr := os.Getenv("KMRA_IGNORED_RULES"); ignoredStr != "" {
		rules := strings.Split(ignoredStr, ",")
		for _, r := range rules {
			r = strings.TrimSpace(r)
			if r != "" {
				cfg.IgnoredRules = append(cfg.IgnoredRules, r)
			}
		}
	}

	if cfg.SeverityThreshold != "" {
		sev, err := domain.ParseSeverity(string(cfg.SeverityThreshold))
		if err != nil {
			return nil, fmt.Errorf("severityThreshold: %w", err)
		}
		cfg.SeverityThreshold = sev
	}

	if nsStr := os.Getenv("KMRA_EXCLUDED_NAMESPACES"); nsStr != "" {
		cfg.ExcludedNamespaces = nil
		for _, ns := range strings.Split(nsStr, ",") {
			if ns = strings.TrimSpace(ns); ns != "" {
				cfg.ExcludedNamespaces = append(cfg.ExcludedNamespaces, ns)
			}
		}
	}

	return cfg, nil
}
