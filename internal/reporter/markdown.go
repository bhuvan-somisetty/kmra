package reporter

import (
	"fmt"
	"io"
	"strings"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
)

// MarkdownReporter renders a GitHub-flavoured Markdown summary, sized for PR comments and job summaries.
type MarkdownReporter struct{}

func (mr *MarkdownReporter) Render(report *domain.Report, w io.Writer) error {
	s := report.Summary
	var b strings.Builder
	fmt.Fprintf(&b, "## kmra security report: `%s`\n\n", report.Target)
	fmt.Fprintf(&b, "**Score %d/100 (grade %s)** across %d resources, %d findings", s.SecurityScore, s.Grade, s.TotalResources.Total, s.TotalViolations)
	if s.SuppressedCount > 0 {
		fmt.Fprintf(&b, ", %d suppressed", s.SuppressedCount)
	}
	b.WriteString(".\n\n")
	fmt.Fprintf(&b, "| Critical | High | Medium | Low |\n|---:|---:|---:|---:|\n| %d | %d | %d | %d |\n\n", s.CriticalCount, s.HighCount, s.MediumCount, s.LowCount)
	if len(report.Violations) == 0 {
		b.WriteString("No findings. :white_check_mark:\n")
		_, err := io.WriteString(w, b.String())
		return err
	}
	b.WriteString("| Severity | Rule | Resource | Location | Finding |\n|---|---|---|---|---|\n")
	for _, v := range report.Violations {
		loc := v.FilePath
		if v.Line > 0 {
			loc = fmt.Sprintf("%s:%d", v.FilePath, v.Line)
		}
		fmt.Fprintf(&b, "| %s | %s | %s/%s | `%s` | %s |\n", v.Severity, v.RuleID, v.Kind, v.ResourceName, loc, mdEscape(v.Message))
	}
	b.WriteString("\n<details><summary>How to fix</summary>\n\n")
	seen := map[string]bool{}
	for _, v := range report.Violations {
		if !seen[v.RuleID] {
			seen[v.RuleID] = true
			fmt.Fprintf(&b, "- **%s %s**: %s\n", v.RuleID, v.RuleName, v.Remediation)
		}
	}
	b.WriteString("\n</details>\n")
	_, err := io.WriteString(w, b.String())
	return err
}

// mdEscape keeps pipes and newlines from breaking table rows.
func mdEscape(s string) string {
	return strings.NewReplacer("|", "\\|", "\n", " ").Replace(s)
}
