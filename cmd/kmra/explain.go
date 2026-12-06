package main

import (
	"fmt"
	"strings"

	"github.com/bhuvan-somisetty/kmra/internal/rules"
	"github.com/fatih/color"
	"github.com/spf13/cobra"
)

var explainCmd = &cobra.Command{
	Use:     "explain <rule-id>",
	Short:   "Show what a rule checks, why it matters and how to fix it",
	Example: "  kmra explain KS-016",
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		r, ok := rules.NewDefaultRegistry().Get(strings.ToUpper(strings.TrimSpace(args[0])))
		if !ok {
			return fmt.Errorf("unknown rule %q, run 'kmra rules' to list them", args[0])
		}
		bold := color.New(color.Bold).SprintFunc()
		out := cmd.OutOrStdout()
		fmt.Fprintf(out, "\n%s  %s\n", bold(r.ID()), bold(r.Name()))
		fmt.Fprintf(out, "Severity:  %s\nCategory:  %s\nBenchmark: %s\n\n", r.Severity(), r.Category(), r.CISBenchmark())
		fmt.Fprintf(out, "%s\n  %s\n\n", bold("Why it matters"), r.Description())
		fmt.Fprintf(out, "%s\n  %s\n\n", bold("How to fix"), r.Remediation())
		fmt.Fprintf(out, "%s\n  %s\n  %s\n\n", bold("References"), r.Reference(), r.K8sDocURL())
		fmt.Fprintf(out, "%s\n  metadata:\n    annotations:\n      kmra.io/ignore: \"%s\"\n\n", bold("Accept the risk on one resource"), r.ID())
		return nil
	},
}

func init() {
	RootCmd.AddCommand(explainCmd)
}
