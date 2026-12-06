package rules

import (
	"context"
	"fmt"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
)

// AutomountServiceAccountTokenRule pods mount a service account API token by default, which an attacker can use against the API server after a compromise.
type AutomountServiceAccountTokenRule struct{}

func (r *AutomountServiceAccountTokenRule) ID() string   { return "KS-012" }
func (r *AutomountServiceAccountTokenRule) Name() string { return "Service Account Token Auto-Mounted" }
func (r *AutomountServiceAccountTokenRule) Description() string {
	return "Pods mount a service account API token by default, which an attacker can use against the API server after a compromise."
}
func (r *AutomountServiceAccountTokenRule) Severity() domain.Severity { return domain.SeverityMedium }
func (r *AutomountServiceAccountTokenRule) Category() domain.Category {
	return domain.CategoryAccessControl
}
func (r *AutomountServiceAccountTokenRule) Remediation() string {
	return "Set `automountServiceAccountToken: false` on the pod spec (or the ServiceAccount) unless the workload calls the Kubernetes API."
}
func (r *AutomountServiceAccountTokenRule) Reference() string {
	return "https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/#opt-out-of-api-credential-automounting"
}
func (r *AutomountServiceAccountTokenRule) K8sDocURL() string {
	return "https://kubernetes.io/docs/concepts/security/service-accounts/"
}
func (r *AutomountServiceAccountTokenRule) CISBenchmark() string {
	return "CIS Kubernetes Benchmark v1.8 - 5.1.6"
}

func (r *AutomountServiceAccountTokenRule) Evaluate(ctx context.Context, res domain.Resource) ([]domain.Violation, error) {
	var out []domain.Violation

	if len(res.PodSpec) == 0 {
		return out, nil
	}
	if v, ok := res.PodSpec["automountServiceAccountToken"].(bool); ok && !v {
		return out, nil
	}
	out = append(out, NewViolation(r, res, fmt.Sprintf("%s '%s' mounts the service account API token automatically.", res.Kind, res.Name)))
	return out, nil
}
