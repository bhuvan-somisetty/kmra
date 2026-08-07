package rules

import (
	"context"
	"fmt"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
)

// RunAsRootRule detects containers configured to run as root user (UID 0 or runAsNonRoot missing/false).
type RunAsRootRule struct{}

func (r *RunAsRootRule) ID() string           { return "KS-002" }
func (r *RunAsRootRule) Name() string         { return "Container Running as Root" }
func (r *RunAsRootRule) Description() string  { return "Containers should run with non-root user privileges to restrict potential breakout impact." }
func (r *RunAsRootRule) Severity() domain.Severity { return domain.SeverityHigh }
func (r *RunAsRootRule) Category() domain.Category { return domain.CategoryWorkloadSecurity }
func (r *RunAsRootRule) Remediation() string {
	return "Set `securityContext.runAsNonRoot: true` and specify a non-zero UID in `runAsUser`."
}
func (r *RunAsRootRule) Reference() string { return "https://kubernetes.io/docs/concepts/security/pod-security-standards/#restricted" }
func (r *RunAsRootRule) K8sDocURL() string { return "https://kubernetes.io/docs/tasks/configure-pod-container/security-context/" }
func (r *RunAsRootRule) CISBenchmark() string { return "CIS Kubernetes Benchmark v1.23 - 5.2.6" }

func (r *RunAsRootRule) Evaluate(ctx context.Context, res domain.Resource) ([]domain.Violation, error) {
	var violations []domain.Violation
	if len(res.PodSpec) == 0 {
		return violations, nil
	}

	podSecCtx, _ := res.PodSpec["securityContext"].(map[string]interface{})

	podRunAsNonRoot := false
	if podSecCtx != nil {
		if val, ok := podSecCtx["runAsNonRoot"].(bool); ok && val {
			podRunAsNonRoot = true
		}
	}

	containers := extractContainers(res.PodSpec)
	for _, c := range containers {
		cSecCtx, _ := c["securityContext"].(map[string]interface{})

		cRunAsNonRoot := podRunAsNonRoot
		if cSecCtx != nil {
			if val, ok := cSecCtx["runAsNonRoot"].(bool); ok {
				cRunAsNonRoot = val
			}
			if runAsUser, ok := cSecCtx["runAsUser"].(int); ok && runAsUser == 0 {
				msg := fmt.Sprintf("Container '%s' explicitly sets runAsUser to 0 (root).", c["name"])
				violations = append(violations, NewViolation(r, res, msg))
				continue
			}
		}

		if !cRunAsNonRoot {
			msg := fmt.Sprintf("Container '%s' does not enforce runAsNonRoot: true.", c["name"])
			violations = append(violations, NewViolation(r, res, msg))
		}
	}

	return violations, nil
}
