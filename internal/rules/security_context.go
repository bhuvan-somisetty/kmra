package rules

import (
	"context"
	"fmt"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
)

// MissingSecurityContextRule detects workloads lacking top-level or container-level securityContext configurations.
type MissingSecurityContextRule struct{}

func (r *MissingSecurityContextRule) ID() string           { return "KS-011" }
func (r *MissingSecurityContextRule) Name() string         { return "Missing Security Context Definition" }
func (r *MissingSecurityContextRule) Description() string  { return "Omitting securityContext definitions defaults workloads to unconstrained cluster defaults." }
func (r *MissingSecurityContextRule) Severity() domain.Severity { return domain.SeverityMedium }
func (r *MissingSecurityContextRule) Category() domain.Category { return domain.CategoryWorkloadSecurity }
func (r *MissingSecurityContextRule) Remediation() string {
	return "Define explicit `securityContext` settings at both the pod and container specifications."
}
func (r *MissingSecurityContextRule) Reference() string { return "https://kubernetes.io/docs/tasks/configure-pod-container/security-context/" }
func (r *MissingSecurityContextRule) K8sDocURL() string { return "https://kubernetes.io/docs/concepts/security/pod-security-standards/" }
func (r *MissingSecurityContextRule) CISBenchmark() string { return "CIS Kubernetes Benchmark v1.23 - 5.2.4" }

func (r *MissingSecurityContextRule) Evaluate(ctx context.Context, res domain.Resource) ([]domain.Violation, error) {
	var violations []domain.Violation
	if len(res.PodSpec) == 0 {
		return violations, nil
	}

	podSecCtx, _ := res.PodSpec["securityContext"].(map[string]interface{})
	if podSecCtx == nil || len(podSecCtx) == 0 {
		msg := "Pod specification does not define a top-level securityContext."
		violations = append(violations, NewViolation(r, res, msg))
	}

	containers := extractContainers(res.PodSpec)
	for _, c := range containers {
		secCtx, _ := c["securityContext"].(map[string]interface{})
		if secCtx == nil || len(secCtx) == 0 {
			msg := fmt.Sprintf("Container '%s' does not define a container-level securityContext.", c["name"])
			violations = append(violations, NewViolation(r, res, msg))
		}
	}

	return violations, nil
}
