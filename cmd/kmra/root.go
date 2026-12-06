package main

import (
	"github.com/spf13/cobra"
)

var (
	cfgFile string
	verbose bool
)

// RootCmd represents the base command when called without any subcommands.
var RootCmd = &cobra.Command{
	Use:   "kmra",
	Short: "KubeManifest Risk Analyzer (kmra) - Kubernetes Manifest & Cluster Security Scanner",
	Long: `kmra is a high-performance, concurrent Kubernetes security risk analyzer designed to detect 
security misconfigurations, privilege escalations, and best-practice violations in K8s YAML manifests, 
live clusters, Helm charts, and Kustomize overlays.`,
	SilenceUsage: true,
}

// Execute adds all child commands to the root command and sets flags appropriately.
func Execute() error {
	return RootCmd.Execute()
}

func init() {
	RootCmd.PersistentFlags().StringVarP(&cfgFile, "config", "c", "", "config file (default is .kmra.yaml)")
	RootCmd.PersistentFlags().BoolVarP(&verbose, "verbose", "v", false, "enable verbose logging output")
}
