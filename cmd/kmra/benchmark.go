package main

import (
	"context"
	"fmt"
	"time"

	"github.com/bhuvan-somisetty/kmra/internal/config"
	"github.com/bhuvan-somisetty/kmra/internal/domain"
	"github.com/bhuvan-somisetty/kmra/internal/engine"
	"github.com/bhuvan-somisetty/kmra/internal/rules"
	"github.com/spf13/cobra"
)

var benchmarkCount int

var benchmarkCmd = &cobra.Command{
	Use:   "benchmark",
	Short: "Run performance benchmark test scanning synthetic Kubernetes manifests",
	RunE: func(cmd *cobra.Command, args []string) error {
		if benchmarkCount <= 0 {
			benchmarkCount = 1000
		}

		fmt.Printf("⚡ Running kmra benchmark with %d synthetic manifests...\n", benchmarkCount)

		resources := make([]domain.Resource, benchmarkCount)
		for i := 0; i < benchmarkCount; i++ {
			resources[i] = domain.Resource{
				Name:      fmt.Sprintf("bench-pod-%d", i),
				Kind:      "Pod",
				Namespace: "default",
				PodSpec: map[string]interface{}{
					"containers": []interface{}{
						map[string]interface{}{
							"name":  "app",
							"image": "nginx:latest",
							"securityContext": map[string]interface{}{
								"privileged": (i%5 == 0),
							},
						},
					},
				},
			}
		}

		eng := engine.NewEngine(rules.NewDefaultRegistry())
		cfg := config.DefaultConfig()
		cfg.Workers = 8

		start := time.Now()
		report, err := eng.ScanResources(context.Background(), "benchmark", resources, nil, cfg)
		if err != nil {
			return err
		}
		duration := time.Since(start)

		throughput := float64(benchmarkCount) / duration.Seconds()

		fmt.Printf("✅ Benchmark Completed!\n")
		fmt.Printf("   Total Scanned:     %d manifests\n", benchmarkCount)
		fmt.Printf("   Total Duration:    %v\n", duration)
		fmt.Printf("   Throughput:        %.2f manifests/sec\n", throughput)
		fmt.Printf("   Violations Found:  %d\n", report.Summary.TotalViolations)
		fmt.Printf("   Worker Goroutines: %d\n", cfg.Workers)

		return nil
	},
}

func init() {
	benchmarkCmd.Flags().IntVarP(&benchmarkCount, "count", "n", 1000, "Number of synthetic manifests to generate and scan")
	RootCmd.AddCommand(benchmarkCmd)
}
