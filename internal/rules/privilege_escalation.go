package rules

import (
	"context"
	"fmt"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
)

// PrivilegeEscalationRule detects containers allowing privilege escalation.
type PrivilegeEscalationRule struct{}

func (r *PrivilegeEscalationRule) ID() string           { return "KS-010" }
func (r *PrivilegeEscalationRule) Name() string         { return "Allow Privilege Escalation Enabled" }
func (r *PrivilegeEscalationRule) Description() string  { return "Allowing privilege escalation permits child processes to gain more privileges than their parent process." }
func (r *PrivilegeEscalationRule) Severity() domain.Severity { return domain.SeverityHigh }
func (r *PrivilegeEscalationRule) Category() domain.Category { return domain.CategoryWorkloadSecurity }
func (r *PrivilegeEscalationRule) Remediation() string {
	return "Set `securityContext.allowPrivilegeEscalation: false` on all container security contexts."
}
func (r *PrivilegeEscalationRule) Reference() string { return "https://kubernetes.io/docs/concepts/security/pod-security-standards/#restricted" }
func (r *PrivilegeEscalationRule) K8sDocURL() string { return "https://kubernetes.io/docs/tasks/configure-pod-container/security-context/" }
func (r *PrivilegeEscalationRule) CISBenchmark() string { return "CIS Kubernetes Benchmark v1.23 - 5.2.5" }

func (r *PrivilegeEscalationRule) Evaluate(ctx context.Context, res domain.Resource) ([]domain.Violation, error) {
	var violations []domain.Violation
	if len(res.PodSpec) == 0 {
		return violations, nil
	}

	containers := extractContainers(res.PodSpec)
	for _, c := range containers {
		secCtx, _ := c["securityContext"].(map[string]interface{})
		if secCtx == nil {
			msg := fmt.Sprintf("Container '%s' does not explicitly set allowPrivilegeEscalation: false.", c["name"])
			violations = append(violations, NewViolation(r, res, msg))
			continue
		}

		if val, ok := secCtx["allowPrivilegeEscalation"].(bool); !ok || val {
			msg := fmt.Sprintf("Container '%s' allows privilege escalation.", c["name"])
			violations = append(violations, NewViolation(r, res, msg))
		}
	}

	return violations, nil
}
