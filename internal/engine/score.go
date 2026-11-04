package engine

import (
	"github.com/bhuvan-somisetty/kmra/internal/domain"
)

// CalculateScore computes a 0-100 overall security rating based on detected violations and resource count.
func CalculateScore(violations []domain.Violation, totalResources int, cfg *domain.Config) (int, string) {
	if totalResources == 0 {
		return 100, "A+"
	}

	totalDeduction := 0
	for _, v := range violations {
		weight := v.Severity.Weight()
		if cfg != nil && cfg.CustomWeights != nil {
			if custom, exists := cfg.CustomWeights[v.RuleID]; exists {
				weight = custom
			}
		}
		totalDeduction += weight
	}

	score := 100 - totalDeduction
	if score < 0 {
		score = 0
	}

	var grade string
	switch {
	case score >= 95:
		grade = "A+"
	case score >= 85:
		grade = "A"
	case score >= 75:
		grade = "B"
	case score >= 60:
		grade = "C"
	case score >= 40:
		grade = "D"
	default:
		grade = "F"
	}

	return score, grade
}
