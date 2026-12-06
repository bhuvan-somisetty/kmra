package rules

import (
	"context"
	"fmt"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
)

// UnmaskedProcMountRule procMount: Unmasked exposes host kernel interfaces under /proc that are normally hidden from containers.
type UnmaskedProcMountRule struct{}

func (r *UnmaskedProcMountRule) ID() string   { return "KS-022" }
func (r *UnmaskedProcMountRule) Name() string { return "Unmasked /proc Mount" }
func (r *UnmaskedProcMountRule) Description() string {
	return "procMount: Unmasked exposes host kernel interfaces under /proc that are normally hidden from containers."
}
func (r *UnmaskedProcMountRule) Severity() domain.Severity { return domain.SeverityHigh }
func (r *UnmaskedProcMountRule) Category() domain.Category { return domain.CategoryWorkloadSecurity }
func (r *UnmaskedProcMountRule) Remediation() string {
	return "Remove `securityContext.procMount` or set it to `Default`."
}
func (r *UnmaskedProcMountRule) Reference() string {
	return "https://kubernetes.io/docs/concepts/security/pod-security-standards/#baseline"
}
func (r *UnmaskedProcMountRule) K8sDocURL() string {
	return "https://kubernetes.io/docs/tasks/configure-pod-container/security-context/"
}
func (r *UnmaskedProcMountRule) CISBenchmark() string {
	return "N/A - Pod Security Standards (Baseline)"
}

func (r *UnmaskedProcMountRule) Evaluate(ctx context.Context, res domain.Resource) ([]domain.Violation, error) {
	var out []domain.Violation

	for _, c := range extractContainers(res.PodSpec) {
		if pm, _ := asMap(c["securityContext"])["procMount"].(string); pm == "Unmasked" {
			out = append(out, NewViolation(r, res, fmt.Sprintf("Container '%s' uses an Unmasked /proc mount.", containerName(c))))
		}
	}
	return out, nil
}
