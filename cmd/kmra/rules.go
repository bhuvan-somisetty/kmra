package main

import (
	"fmt"
	"os"

	"github.com/bhuvan-somisetty/kmra/internal/rules"
	"github.com/fatih/color"
	"github.com/olekukonko/tablewriter"
	"github.com/spf13/cobra"
)

var rulesCmd = &cobra.Command{
	Use:   "rules",
	Short: "List all registered security inspection rules and metadata",
	Run: func(cmd *cobra.Command, args []string) {
		reg := rules.NewDefaultRegistry()
		allRules := reg.All()

		cyan := color.New(color.FgCyan, color.Bold).SprintfFunc()
		bold := color.New(color.Bold).SprintfFunc()

		fmt.Println("")
		fmt.Printf("%s (%d Total Registered Rules)\n\n", bold("🛡️  kmra Security Rules Registry"), len(allRules))

		table := tablewriter.NewWriter(os.Stdout)
		table.SetHeader([]string{"Rule ID", "Severity", "Category", "Rule Name", "CIS Benchmark"})
		table.SetAutoWrapText(true)
		table.SetColWidth(35)
		table.SetHeaderColor(
			tablewriter.Colors{tablewriter.Bold, tablewriter.FgCyanColor},
			tablewriter.Colors{tablewriter.Bold, tablewriter.FgCyanColor},
			tablewriter.Colors{tablewriter.Bold, tablewriter.FgCyanColor},
			tablewriter.Colors{tablewriter.Bold, tablewriter.FgCyanColor},
			tablewriter.Colors{tablewriter.Bold, tablewriter.FgCyanColor},
		)

		for _, r := range allRules {
			table.Append([]string{
				r.ID(),
				string(r.Severity()),
				string(r.Category()),
				r.Name(),
				r.CISBenchmark(),
			})
		}

		table.Render()
		fmt.Println("")
		fmt.Println("Run 'kmra scan --help' to see how to filter or ignore rules using configuration files.")
		fmt.Printf("Doc reference: %s\n\n", cyan("https://github.com/bhuvan-somisetty/kmra/blob/main/docs/rule_writing_guide.md"))
	},
}

func init() {
	RootCmd.AddCommand(rulesCmd)
}
