package reporter

import (
	"bytes"
	"testing"
	"time"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
)

func TestReporters_Render(t *testing.T) {
	sampleReport := &domain.Report{
		Title:      "Test Report",
		Timestamp:  time.Now(),
		DurationMs: 10,
		Target:     "test-target",
		Summary: domain.ScanSummary{
			TotalResources:  domain.ScanSummary{}.TotalResources,
			TotalViolations: 1,
			CriticalCount:   1,
			SecurityScore:   75,
			Grade:           "B",
		},
		Violations: []domain.Violation{
			{
				RuleID:       "KS-001",
				RuleName:     "Privileged Container",
				Severity:     domain.SeverityCritical,
				Category:     domain.CategoryWorkloadSecurity,
				Message:      "Container is privileged",
				ResourceName: "pod-1",
				Kind:         "Pod",
			},
		},
	}

	formats := []string{"terminal", "json", "html", "sarif"}

	for _, fmtName := range formats {
		t.Run("Format_"+fmtName, func(t *testing.T) {
			rep := GetReporter(fmtName)
			var buf bytes.Buffer
			err := rep.Render(sampleReport, &buf)
			if err != nil {
				t.Fatalf("unexpected error rendering %s format: %v", fmtName, err)
			}
			if buf.Len() == 0 {
				t.Errorf("rendered %s output is empty", fmtName)
			}
		})
	}
}
