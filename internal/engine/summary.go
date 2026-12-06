package engine

import "github.com/bhuvan-somisetty/kmra/internal/domain"

// RecountSummary refreshes severity counts, score and grade after violations were filtered
// (for example by a baseline or --fail-on view), keeping resource counts as they were.
func RecountSummary(report *domain.Report, cfg *domain.Config) {
	s := &report.Summary
	s.TotalViolations = len(report.Violations)
	s.CriticalCount, s.HighCount, s.MediumCount, s.LowCount = 0, 0, 0, 0
	for _, v := range report.Violations {
		switch v.Severity {
		case domain.SeverityCritical:
			s.CriticalCount++
		case domain.SeverityHigh:
			s.HighCount++
		case domain.SeverityMedium:
			s.MediumCount++
		case domain.SeverityLow:
			s.LowCount++
		}
	}
	s.SecurityScore, s.Grade = CalculateScore(report.Violations, s.TotalResources.Total, cfg)
}
