package rules

import (
	"context"
	"fmt"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
)

// MissingProbesRule detects containers without liveness or readiness probes configured.
type MissingProbesRule struct{}

func (r *MissingProbesRule) ID() string           { return "KS-007" }
func (r *MissingProbesRule) Name() string         { return "Missing Health Probes" }
func (r *MissingProbesRule) Description() string  { return "Containers lacking liveness and readiness probes cannot automatically heal or stop serving bad traffic." }
func (r *MissingProbesRule) Severity() domain.Severity { return domain.SeverityMedium }
func (r *MissingProbesRule) Category() domain.Category { return domain.CategoryResourceManagement }
func (r *MissingProbesRule) Remediation() string {
	return "Define both `livenessProbe` and `readinessProbe` in the container spec."
}
func (r *MissingProbesRule) Reference() string { return "https://kubernetes.io/docs/tasks/configure-pod-container/configure-liveness-readiness-startup-probes/" }
func (r *MissingProbesRule) K8sDocURL() string { return "https://kubernetes.io/docs/concepts/workloads/pods/pod-lifecycle/#container-probes" }
func (r *MissingProbesRule) CISBenchmark() string { return "N/A - K8s Resilience Best Practice" }

func (r *MissingProbesRule) Evaluate(ctx context.Context, res domain.Resource) ([]domain.Violation, error) {
	var violations []domain.Violation
	if len(res.PodSpec) == 0 {
		return violations, nil
	}

	// Jobs and CronJobs don't usually need continuous probes
	if res.Kind == "Job" || res.Kind == "CronJob" {
		return violations, nil
	}

	containers := extractContainers(res.PodSpec)
	for _, c := range containers {
		cName, _ := c["name"].(string)

		_, hasLiveness := c["livenessProbe"].(map[string]interface{})
		_, hasReadiness := c["readinessProbe"].(map[string]interface{})

		if !hasLiveness {
			msg := fmt.Sprintf("Container '%s' does not have a livenessProbe configured.", cName)
			violations = append(violations, NewViolation(r, res, msg))
		}
		if !hasReadiness {
			msg := fmt.Sprintf("Container '%s' does not have a readinessProbe configured.", cName)
			violations = append(violations, NewViolation(r, res, msg))
		}
	}

	return violations, nil
}
