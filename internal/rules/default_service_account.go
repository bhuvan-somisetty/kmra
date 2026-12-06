package rules

import (
	"context"
	"fmt"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
)

// DefaultServiceAccountRule pods that share the namespace's default service account inherit every permission granted to it.
type DefaultServiceAccountRule struct{}

func (r *DefaultServiceAccountRule) ID() string   { return "KS-019" }
func (r *DefaultServiceAccountRule) Name() string { return "Default Service Account Used" }
func (r *DefaultServiceAccountRule) Description() string {
	return "Pods that share the namespace's default service account inherit every permission granted to it."
}
func (r *DefaultServiceAccountRule) Severity() domain.Severity { return domain.SeverityLow }
func (r *DefaultServiceAccountRule) Category() domain.Category { return domain.CategoryAccessControl }
func (r *DefaultServiceAccountRule) Remediation() string {
	return "Create a dedicated ServiceAccount per workload and set `serviceAccountName`."
}
func (r *DefaultServiceAccountRule) Reference() string {
	return "https://kubernetes.io/docs/concepts/security/rbac-good-practices/"
}
func (r *DefaultServiceAccountRule) K8sDocURL() string {
	return "https://kubernetes.io/docs/concepts/security/service-accounts/"
}
func (r *DefaultServiceAccountRule) CISBenchmark() string {
	return "CIS Kubernetes Benchmark v1.8 - 5.1.5"
}

func (r *DefaultServiceAccountRule) Evaluate(ctx context.Context, res domain.Resource) ([]domain.Violation, error) {
	var out []domain.Violation

	if len(res.PodSpec) == 0 {
		return out, nil
	}
	sa, _ := res.PodSpec["serviceAccountName"].(string)
	if sa == "" {
		sa, _ = res.PodSpec["serviceAccount"].(string)
	}
	if sa == "" || sa == "default" {
		out = append(out, NewViolation(r, res, fmt.Sprintf("%s '%s' runs under the default service account.", res.Kind, res.Name)))
	}
	return out, nil
}
