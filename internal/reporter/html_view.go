package reporter

import (
	"sort"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
)

// htmlView is the data the HTML template renders: the report plus pre-computed chart values.
type htmlView struct {
	*domain.Report
	Severities []barRow
	Categories []barRow
	Rules      int
	GaugeDash  float64
	ScoreTone  string
}

type barRow struct {
	Name  string
	Class string
	Count int
	Pct   float64
}

// gaugeLength is the circumference of the score ring (r = 52).
const gaugeLength = 326.73

func newHTMLView(report *domain.Report) htmlView {
	s := report.Summary
	total := s.TotalViolations
	pct := func(n int) float64 {
		if total == 0 {
			return 0
		}
		return float64(n) * 100 / float64(total)
	}

	v := htmlView{Report: report}
	v.Severities = []barRow{
		{"Critical", "critical", s.CriticalCount, pct(s.CriticalCount)},
		{"High", "high", s.HighCount, pct(s.HighCount)},
		{"Medium", "medium", s.MediumCount, pct(s.MediumCount)},
		{"Low", "low", s.LowCount, pct(s.LowCount)},
	}

	cats := map[string]int{}
	ruleSet := map[string]bool{}
	for _, viol := range report.Violations {
		cats[string(viol.Category)]++
		ruleSet[viol.RuleID] = true
	}
	for name, n := range cats {
		v.Categories = append(v.Categories, barRow{Name: name, Count: n, Pct: pct(n)})
	}
	sort.Slice(v.Categories, func(i, j int) bool {
		if v.Categories[i].Count != v.Categories[j].Count {
			return v.Categories[i].Count > v.Categories[j].Count
		}
		return v.Categories[i].Name < v.Categories[j].Name
	})
	v.Rules = len(ruleSet)

	v.GaugeDash = gaugeLength * (1 - float64(s.SecurityScore)/100)
	switch {
	case s.SecurityScore >= 85:
		v.ScoreTone = "good"
	case s.SecurityScore >= 60:
		v.ScoreTone = "fair"
	default:
		v.ScoreTone = "poor"
	}
	return v
}
