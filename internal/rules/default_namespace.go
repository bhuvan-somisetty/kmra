package rules

import (
	"context"
	"fmt"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
)

// DefaultNamespaceRule workloads in the default namespace share one policy boundary, which makes RBAC, NetworkPolicy and quota isolation harder.
type DefaultNamespaceRule struct{}

func (r *DefaultNamespaceRule) ID() string   { return "KS-014" }
func (r *DefaultNamespaceRule) Name() string { return "Workload In Default Namespace" }
func (r *DefaultNamespaceRule) Description() string {
	return "Workloads in the default namespace share one policy boundary, which makes RBAC, NetworkPolicy and quota isolation harder."
}
func (r *DefaultNamespaceRule) Severity() domain.Severity { return domain.SeverityLow }
func (r *DefaultNamespaceRule) Category() domain.Category { return domain.CategoryResourceManagement }
func (r *DefaultNamespaceRule) Remediation() string {
	return "Set `metadata.namespace` to a dedicated namespace for the application."
}
func (r *DefaultNamespaceRule) Reference() string {
	return "https://kubernetes.io/docs/concepts/overview/working-with-objects/namespaces/"
}
func (r *DefaultNamespaceRule) K8sDocURL() string {
	return "https://kubernetes.io/docs/concepts/overview/working-with-objects/namespaces/"
}
func (r *DefaultNamespaceRule) CISBenchmark() string { return "CIS Kubernetes Benchmark v1.8 - 5.7.4" }

func (r *DefaultNamespaceRule) Evaluate(ctx context.Context, res domain.Resource) ([]domain.Violation, error) {
	var out []domain.Violation

	if len(res.PodSpec) == 0 || res.Namespace != "default" {
		return out, nil
	}
	out = append(out, NewViolation(r, res, fmt.Sprintf("%s '%s' runs in the default namespace (no metadata.namespace set).", res.Kind, res.Name)))
	return out, nil
}
