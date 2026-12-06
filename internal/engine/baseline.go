package engine

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
)

// LoadBaseline reads a previous JSON report and returns the fingerprints it contains.
func LoadBaseline(path string) (map[string]bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading baseline %s: %w", path, err)
	}
	var prev domain.Report
	if err := json.Unmarshal(data, &prev); err != nil {
		return nil, fmt.Errorf("baseline %s is not a kmra JSON report: %w", path, err)
	}
	seen := make(map[string]bool, len(prev.Violations))
	for _, v := range prev.Violations {
		if v.Fingerprint != "" {
			seen[v.Fingerprint] = true
		}
	}
	return seen, nil
}

// FilterBaseline drops findings already present in the baseline and returns how many were dropped.
func FilterBaseline(report *domain.Report, baseline map[string]bool) int {
	if len(baseline) == 0 {
		return 0
	}
	kept := report.Violations[:0]
	for _, v := range report.Violations {
		if !baseline[v.Fingerprint] {
			kept = append(kept, v)
		}
	}
	dropped := len(report.Violations) - len(kept)
	report.Violations = kept
	return dropped
}
