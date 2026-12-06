package rules

import (
	"context"
	"fmt"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
)

// ShareProcessNamespaceRule with shareProcessNamespace every container in the pod can see and signal the others' processes and read their /proc entries.
type ShareProcessNamespaceRule struct{}

func (r *ShareProcessNamespaceRule) ID() string   { return "KS-025" }
func (r *ShareProcessNamespaceRule) Name() string { return "Shared Process Namespace" }
func (r *ShareProcessNamespaceRule) Description() string {
	return "With shareProcessNamespace every container in the pod can see and signal the others' processes and read their /proc entries."
}
func (r *ShareProcessNamespaceRule) Severity() domain.Severity { return domain.SeverityMedium }
func (r *ShareProcessNamespaceRule) Category() domain.Category {
	return domain.CategoryWorkloadSecurity
}
func (r *ShareProcessNamespaceRule) Remediation() string {
	return "Remove `shareProcessNamespace: true` unless a debugging sidecar strictly needs it."
}
func (r *ShareProcessNamespaceRule) Reference() string {
	return "https://kubernetes.io/docs/tasks/configure-pod-container/share-process-namespace/"
}
func (r *ShareProcessNamespaceRule) K8sDocURL() string {
	return "https://kubernetes.io/docs/tasks/configure-pod-container/share-process-namespace/"
}
func (r *ShareProcessNamespaceRule) CISBenchmark() string {
	return "N/A - Kubernetes workload hardening guidance"
}

func (r *ShareProcessNamespaceRule) Evaluate(ctx context.Context, res domain.Resource) ([]domain.Violation, error) {
	var out []domain.Violation

	if v, _ := res.PodSpec["shareProcessNamespace"].(bool); v {
		out = append(out, NewViolation(r, res, fmt.Sprintf("%s '%s' shares one process namespace across its containers.", res.Kind, res.Name)))
	}
	return out, nil
}
