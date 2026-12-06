package engine

import (
	"sort"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
)

// SortViolations orders findings by severity (most severe first), then file, line,
// resource and rule ID, so reports are identical across runs regardless of worker scheduling.
func SortViolations(v []domain.Violation) {
	sort.SliceStable(v, func(i, j int) bool {
		a, b := v[i], v[j]
		if a.Severity.Rank() != b.Severity.Rank() {
			return a.Severity.Rank() > b.Severity.Rank()
		}
		if a.FilePath != b.FilePath {
			return a.FilePath < b.FilePath
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		if a.ResourceName != b.ResourceName {
			return a.ResourceName < b.ResourceName
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		return a.Message < b.Message
	})
}
