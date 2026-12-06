package engine

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bhuvan-somisetty/kmra/internal/config"
	"github.com/bhuvan-somisetty/kmra/internal/domain"
	"github.com/bhuvan-somisetty/kmra/internal/rules"
)

// Engine orchestrates concurrent rule evaluation across parsed Kubernetes resources.
// It uses a bounded worker pool to decouple resource distribution from rule execution,
// preventing resource exhaustion when scanning large manifest trees.
type Engine struct {
	registry *rules.Registry
}

// NewEngine constructs a new scanner Engine with registered security rules.
func NewEngine(registry *rules.Registry) *Engine {
	if registry == nil {
		registry = rules.NewDefaultRegistry()
	}
	return &Engine{
		registry: registry,
	}
}

// ScanResources concurrently evaluates active rules against resources using a bounded worker pool.
// It accepts a context.Context to allow early cancellation on OS signals or user timeouts,
// ensuring worker goroutines terminate cleanly without leaking memory or goroutines.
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

	// Buffer channel capacity equal to resource count so producers never block on enqueue.
	resChan := make(chan domain.Resource, len(resources))
	violationChan := make(chan domain.Violation, len(resources)*len(activeRules))

	var wg sync.WaitGroup
	var suppressed int64

	// Launch fixed worker pool. Workers listen on resChan and ctx.Done() simultaneously
	// to ensure immediate exit if context cancellation is triggered upstream.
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

					// Skip namespaces explicitly excluded in .kmra.yaml (e.g. system system namespaces)
					if cfg.IsNamespaceExcluded(res.Namespace) {
						continue
					}

					for _, rule := range activeRules {
						select {
						case <-ctx.Done():
							return
						default:
							if IsSuppressed(res, rule.ID()) {
								atomic.AddInt64(&suppressed, 1)
								continue
							}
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

	// Enqueue resources into channel and close immediately so workers know work distribution is complete.
	for _, res := range resources {
		resChan <- res
	}
	close(resChan)

	// Wait for workers in a separate goroutine and close violationChan when done
	// to prevent blocking the main collector loop.
	go func() {
		wg.Wait()
		close(violationChan)
	}()

	var collectedViolations []domain.Violation
	for v := range violationChan {
		collectedViolations = append(collectedViolations, v)
	}

	SortViolations(collectedViolations)

	summary := e.summarize(resources, collectedViolations, cfg)
	summary.SuppressedCount = int(atomic.LoadInt64(&suppressed))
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
