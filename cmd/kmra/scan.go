package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"strings"

	"github.com/bhuvan-somisetty/kmra/internal/config"
	"github.com/bhuvan-somisetty/kmra/internal/domain"
	"github.com/bhuvan-somisetty/kmra/internal/engine"
	"github.com/bhuvan-somisetty/kmra/internal/parser"
	"github.com/bhuvan-somisetty/kmra/internal/provider"
	"github.com/bhuvan-somisetty/kmra/internal/reporter"
	"github.com/bhuvan-somisetty/kmra/internal/rules"
	"github.com/spf13/cobra"
)

var (
	targetPath    string
	outputFormat  string
	outputFile    string
	sevThreshold  string
	workerCount   int
	failScore     int
	kubeConfig    string
	kubeContext   string
	kubeNamespace string
	failOn        string
	onlyRules     []string
	baselinePath  string
)

var scanCmd = &cobra.Command{
	Use:   "scan",
	Short: "Scan Kubernetes manifests or directories for security risks",
	RunE:  runFileScan,
}

var scanClusterCmd = &cobra.Command{
	Use:   "cluster",
	Short: "Scan a live Kubernetes cluster using client-go",
	RunE:  runClusterScan,
}

var scanHelmCmd = &cobra.Command{
	Use:   "helm [chart-path]",
	Short: "Render and scan a Helm chart",
	Args:  cobra.ExactArgs(1),
	RunE:  runHelmScan,
}

var scanKustomizeCmd = &cobra.Command{
	Use:   "kustomize [overlay-path]",
	Short: "Render and scan a Kustomize overlay",
	Args:  cobra.ExactArgs(1),
	RunE:  runKustomizeScan,
}

func init() {
	scanCmd.Flags().StringVarP(&targetPath, "path", "p", ".", "Path to YAML manifest file or directory ('-' reads stdin)")
	scanCmd.PersistentFlags().StringVarP(&outputFormat, "output", "o", "terminal", "Output format: terminal, json, html, sarif, markdown, junit, csv")
	scanCmd.PersistentFlags().StringVarP(&outputFile, "file", "f", "", "Write report output to specified file path instead of stdout")
	scanCmd.PersistentFlags().StringVarP(&sevThreshold, "severity", "s", "LOW", "Minimum severity threshold: CRITICAL, HIGH, MEDIUM, LOW")
	scanCmd.PersistentFlags().IntVarP(&workerCount, "workers", "w", 4, "Number of concurrent scanning goroutines")
	scanCmd.PersistentFlags().IntVar(&failScore, "fail-score", 0, "Exit with code 1 if security score falls below this threshold")

	scanCmd.PersistentFlags().StringSliceVar(&onlyRules, "only", nil, "Run only these rule IDs, e.g. --only KS-001,KS-020")
	scanCmd.PersistentFlags().StringVar(&baselinePath, "baseline", "", "JSON report from an earlier scan; findings already in it are hidden")
	scanCmd.PersistentFlags().StringVar(&failOn, "fail-on", "", "Exit with code 1 if any finding is at or above this severity")

	scanClusterCmd.Flags().StringVar(&kubeConfig, "kubeconfig", "", "Path to kubeconfig file")
	scanClusterCmd.Flags().StringVar(&kubeContext, "context", "", "Kubernetes context name")
	scanClusterCmd.Flags().StringVarP(&kubeNamespace, "namespace", "n", "", "Kubernetes namespace filter")

	scanCmd.AddCommand(scanClusterCmd)
	scanCmd.AddCommand(scanHelmCmd)
	scanCmd.AddCommand(scanKustomizeCmd)

	RootCmd.AddCommand(scanCmd)
}

func runFileScan(cmd *cobra.Command, args []string) error {
	cfg, err := config.LoadConfig(cfgFile)
	if err != nil {
		return err
	}

	if err := applyFlagOverrides(cmd, cfg); err != nil {
		return err
	}

	var resources []domain.Resource
	var scannedFiles []string
	if targetPath == "-" {
		resources, err = parser.NewParser().ParseReader(os.Stdin, "stdin")
		scannedFiles = []string{"stdin"}
	} else {
		resources, scannedFiles, err = provider.NewFileProvider().CollectManifests(targetPath, cfg)
	}
	if err != nil {
		return err
	}

	if len(resources) == 0 {
		fmt.Printf("No Kubernetes YAML manifests found in target path '%s'\n", targetPath)
		return nil
	}

	return executeEngineScan(targetPath, resources, scannedFiles, cfg)
}

func runClusterScan(cmd *cobra.Command, args []string) error {
	cfg, err := config.LoadConfig(cfgFile)
	if err != nil {
		return err
	}

	if err := applyFlagOverrides(cmd, cfg); err != nil {
		return err
	}

	clusterProv := provider.NewClusterProvider()
	resources, err := clusterProv.FetchClusterResources(context.Background(), kubeConfig, kubeContext, kubeNamespace)
	if err != nil {
		return err
	}

	targetName := "live-cluster"
	if kubeContext != "" {
		targetName = fmt.Sprintf("cluster:%s", kubeContext)
	}

	return executeEngineScan(targetName, resources, []string{targetName}, cfg)
}

func runHelmScan(cmd *cobra.Command, args []string) error {
	cfg, err := config.LoadConfig(cfgFile)
	if err != nil {
		return err
	}

	if err := applyFlagOverrides(cmd, cfg); err != nil {
		return err
	}

	chartPath := args[0]
	helmProv := provider.NewHelmProvider()
	resources, err := helmProv.RenderAndParse(chartPath)
	if err != nil {
		return err
	}

	return executeEngineScan(fmt.Sprintf("helm://%s", chartPath), resources, []string{chartPath}, cfg)
}

func runKustomizeScan(cmd *cobra.Command, args []string) error {
	cfg, err := config.LoadConfig(cfgFile)
	if err != nil {
		return err
	}

	if err := applyFlagOverrides(cmd, cfg); err != nil {
		return err
	}

	overlayPath := args[0]
	kustProv := provider.NewKustomizeProvider()
	resources, err := kustProv.RenderAndParse(overlayPath)
	if err != nil {
		return err
	}

	return executeEngineScan(fmt.Sprintf("kustomize://%s", overlayPath), resources, []string{overlayPath}, cfg)
}

// applyFlagOverrides lets explicitly passed CLI flags win over .kmra.yaml, and validates them.
func applyFlagOverrides(cmd *cobra.Command, cfg *domain.Config) error {
	if cmd.Flags().Changed("workers") && workerCount > 0 {
		cfg.Workers = workerCount
	}
	if cmd.Flags().Changed("severity") {
		sev, err := domain.ParseSeverity(sevThreshold)
		if err != nil {
			return err
		}
		cfg.SeverityThreshold = sev
	}
	if len(onlyRules) > 0 {
		cfg.OnlyRules = onlyRules
	}
	if !reporter.IsFormat(outputFormat) {
		return fmt.Errorf("unknown output format %q (want one of %s)", outputFormat, strings.Join(reporter.Formats, ", "))
	}
	if failOn != "" {
		threshold, err := domain.ParseSeverity(failOn)
		if err != nil {
			return fmt.Errorf("--fail-on: %w", err)
		}
		for _, v := range report.Violations {
			if v.Severity.Rank() >= threshold.Rank() {
				return fmt.Errorf("found %s finding %s on %s/%s (--fail-on %s)", v.Severity, v.RuleID, v.Kind, v.ResourceName, threshold)
			}
		}
	}

	return nil
}

func executeEngineScan(target string, resources []domain.Resource, scannedFiles []string, cfg *domain.Config) error {
	reg := rules.NewDefaultRegistry()
	eng := engine.NewEngine(reg)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	report, err := eng.ScanResources(ctx, target, resources, scannedFiles, cfg)
	if err != nil {
		return fmt.Errorf("scan failed: %w", err)
	}

	report.ToolVersion = Version

	if baselinePath != "" {
		seen, err := engine.LoadBaseline(baselinePath)
		if err != nil {
			return err
		}
		engine.FilterBaseline(report, seen)
		engine.RecountSummary(report, cfg)
	}

	outWriter := os.Stdout
	if outputFile != "" {
		f, err := os.Create(outputFile)
		if err != nil {
			return fmt.Errorf("failed creating output report file: %w", err)
		}
		defer f.Close()
		outWriter = f
	}

	rep := reporter.GetReporter(outputFormat)
	if err := rep.Render(report, outWriter); err != nil {
		return fmt.Errorf("failed rendering report: %w", err)
	}

	if failScore > 0 && report.Summary.SecurityScore < failScore {
		return fmt.Errorf("security score %d is below --fail-score %d", report.Summary.SecurityScore, failScore)
	}

	return nil
}
