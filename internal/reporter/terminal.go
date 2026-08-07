package reporter

import (
	"fmt"
	"io"
	"strconv"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
	"github.com/fatih/color"
	"github.com/olekukonko/tablewriter"
)

// TerminalReporter renders a colored ANSI terminal summary report with tables.
type TerminalReporter struct{}

func (tr *TerminalReporter) Render(report *domain.Report, w io.Writer) error {
	red := color.New(color.FgRed, color.Bold).SprintfFunc()
	yellow := color.New(color.FgYellow, color.Bold).SprintfFunc()
	cyan := color.New(color.FgCyan, color.Bold).SprintfFunc()
	green := color.New(color.FgGreen, color.Bold).SprintfFunc()
	bold := color.New(color.Bold).SprintfFunc()

	fmt.Fprintln(w, "")
	fmt.Fprintf(w, "%s %s\n", bold("🛡️  KubeManifest Risk Analyzer (kmra) - Scan Report for"), cyan(report.Target))
	fmt.Fprintf(w, "Scan Duration: %d ms | Timestamp: %s\n\n", report.DurationMs, report.Timestamp.Format("2006-01-02 15:04:05"))

	// Summary Cards Table
	summaryTable := tablewriter.NewWriter(w)
	summaryTable.SetHeader([]string{"Metric", "Value"})
	summaryTable.SetAutoWrapText(false)
	summaryTable.SetHeaderColor(
		tablewriter.Colors{tablewriter.Bold, tablewriter.FgCyanColor},
		tablewriter.Colors{tablewriter.Bold, tablewriter.FgCyanColor},
	)

	scoreColor := green
	if report.Summary.SecurityScore < 60 {
		scoreColor = red
	} else if report.Summary.SecurityScore < 85 {
		scoreColor = yellow
	}

	summaryTable.Append([]string{"Scanned Resources", strconv.Itoa(report.Summary.TotalResources.Total)})
	summaryTable.Append([]string{"Total Violations", strconv.Itoa(report.Summary.TotalViolations)})
	summaryTable.Append([]string{"Critical Risks", red(strconv.Itoa(report.Summary.CriticalCount))})
	summaryTable.Append([]string{"High Risks", yellow(strconv.Itoa(report.Summary.HighCount))})
	summaryTable.Append([]string{"Medium Risks", cyan(strconv.Itoa(report.Summary.MediumCount))})
	summaryTable.Append([]string{"Low Risks", strconv.Itoa(report.Summary.LowCount)})
	summaryTable.Append([]string{"Security Score (0-100)", scoreColor(fmt.Sprintf("%d / 100 (%s)", report.Summary.SecurityScore, report.Summary.Grade))})

	summaryTable.Render()
	fmt.Fprintln(w, "")

	if len(report.Violations) == 0 {
		fmt.Fprintln(w, green("✨ Great job! No security risks or policy violations were detected."))
		fmt.Fprintln(w, "")
		return nil
	}

	// Detailed Violations Table
	fmt.Fprintln(w, bold("📋 Detailed Security Risks & Violations:"))
	vTable := tablewriter.NewWriter(w)
	vTable.SetHeader([]string{"Rule ID", "Severity", "Resource", "Kind", "Category", "Message"})
	vTable.SetAutoWrapText(true)
	vTable.SetColWidth(40)
	vTable.SetHeaderColor(
		tablewriter.Colors{tablewriter.Bold, tablewriter.FgWhiteColor},
		tablewriter.Colors{tablewriter.Bold, tablewriter.FgWhiteColor},
		tablewriter.Colors{tablewriter.Bold, tablewriter.FgWhiteColor},
		tablewriter.Colors{tablewriter.Bold, tablewriter.FgWhiteColor},
		tablewriter.Colors{tablewriter.Bold, tablewriter.FgWhiteColor},
		tablewriter.Colors{tablewriter.Bold, tablewriter.FgWhiteColor},
	)

	for _, v := range report.Violations {
		sevStr := string(v.Severity)
		switch v.Severity {
		case domain.SeverityCritical:
			sevStr = red(sevStr)
		case domain.SeverityHigh:
			sevStr = yellow(sevStr)
		case domain.SeverityMedium:
			sevStr = cyan(sevStr)
		}

		vTable.Append([]string{
			v.RuleID,
			sevStr,
			v.ResourceName,
			v.Kind,
			string(v.Category),
			v.Message,
		})
	}

	vTable.Render()
	fmt.Fprintln(w, "")
	return nil
}
