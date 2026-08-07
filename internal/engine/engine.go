package engine

import (
	"context"
	"sync"
	"time"

	"github.com/bhuvan-somisetty/kmra/internal/config"
	"github.com/bhuvan-somisetty/kmra/internal/domain"
	"github.com/bhuvan-somisetty/kmra/internal/rules"
)

// Engine orchestrates concurrent rule evaluation across parsed Kubernetes resources.
type Engine struct {
	registry *rules.Registry
}

// NewEngine constructs a new scanner Engine with default registered security rules.
func NewEngine(registry *rules.Registry) *Engine {
	if registry == nil {
		registry = rules.NewDefaultRegistry()
	}
	return &Engine{
		registry: registry,
	}
}

// ScanResources concurrently evaluates rules on resources using a worker pool pattern.
func (e *Engine) ScanResources(ctx context.Context, targetName string, resources []domain.Resource, scannedFiles []string, cfg *domain.Config) (*domain.Report, error) {
	startTime := time.Now()

	if cfg == nil {
		cfg = config.DefaultConfig()
	}

	activeRules := e.registry.FilteredRules(cfg)
	workerCount := cfg.Workers
	if workerCount <= 0 {
		workerCount = 4
	}

	resChan := make(chan domain.Resource, len(resources))
	violationChan := make(chan domain.Violation, len(resources)*len(activeRules))

	var wg sync.WaitGroup

	// Worker pool launch
	for i := 0; i < workerCount; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case res, ok := <-resChan:
					if !ok {
						return
					}

					// Skip excluded namespaces
					if cfg.IsNamespaceExcluded(res.Namespace) {
						continue
					}

					for _, rule := range activeRules {
						select {
						case <-ctx.Done():
							return
						default:
							violations, err := rule.Evaluate(ctx, res)
							if err != nil {
								continue
							}
							for _, v := range violations {
								violationChan <- v
							}
						}
					}
				}
			}
		}()
	}

	// Feed resources into input channel
	for _, res := range resources {
		resChan <- res
	}
	close(resChan)

	// Wait for workers to finish in separate goroutine and close violationChan
	go func() {
		wg.Wait()
		close(violationChan)
	}()

	// Collect violations
	var collectedViolations []domain.Violation
	for v := range violationChan {
		collectedViolations = append(collectedViolations, v)
	}

	// Calculate summary metrics
	summary := e.summarize(resources, collectedViolations, cfg)
	duration := time.Since(startTime).Milliseconds()

	report := &domain.Report{
		Title:        "KubeManifest Risk Analyzer Security Report",
		Timestamp:    startTime,
		DurationMs:   duration,
		Target:       targetName,
		Summary:      summary,
		Violations:   collectedViolations,
		ScannedFiles: scannedFiles,
	}

	return report, nil
}

func (e *Engine) summarize(resources []domain.Resource, violations []domain.Violation, cfg *domain.Config) domain.ScanSummary {
	var summary domain.ScanSummary
	summary.TotalResources.Total = len(resources)

	for _, res := range resources {
		switch res.Kind {
		case "Pod":
			summary.TotalResources.Pods++
		case "Deployment":
			summary.TotalResources.Deployments++
		case "StatefulSet":
			summary.TotalResources.StatefulSets++
		case "DaemonSet":
			summary.TotalResources.DaemonSets++
		case "Job":
			summary.TotalResources.Jobs++
		case "CronJob":
			summary.TotalResources.CronJobs++
		default:
			summary.TotalResources.Others++
		}
	}

	summary.TotalViolations = len(violations)
	for _, v := range violations {
		switch v.Severity {
		case domain.SeverityCritical:
			summary.CriticalCount++
		case domain.SeverityHigh:
			summary.HighCount++
		case domain.SeverityMedium:
			summary.MediumCount++
		case domain.SeverityLow:
			summary.LowCount++
		}
	}

	score, grade := CalculateScore(violations, len(resources), cfg)
	summary.SecurityScore = score
	summary.Grade = grade

	return summary
}
