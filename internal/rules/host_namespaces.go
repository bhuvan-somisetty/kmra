package rules

import (
	"context"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
)

// HostNamespacesRule detects usage of hostNetwork, hostPID, or hostIPC.
type HostNamespacesRule struct{}

func (r *HostNamespacesRule) ID() string           { return "KS-004" }
func (r *HostNamespacesRule) Name() string         { return "Host Namespace Sharing" }
func (r *HostNamespacesRule) Description() string  { return "Sharing hostNetwork, hostPID, or hostIPC exposes host processes, network traffic, and shared memory to container breakouts." }
func (r *HostNamespacesRule) Severity() domain.Severity { return domain.SeverityHigh }
func (r *HostNamespacesRule) Category() domain.Category { return domain.CategoryNetworkSecurity }
func (r *HostNamespacesRule) Remediation() string {
	return "Set `hostNetwork: false`, `hostPID: false`, and `hostIPC: false` in the pod spec."
}
func (r *HostNamespacesRule) Reference() string { return "https://kubernetes.io/docs/concepts/security/pod-security-standards/#baseline" }
func (r *HostNamespacesRule) K8sDocURL() string { return "https://kubernetes.io/docs/concepts/policy/pod-security-policy/#host-namespaces" }
func (r *HostNamespacesRule) CISBenchmark() string { return "CIS Kubernetes Benchmark v1.23 - 5.2.2" }

func (r *HostNamespacesRule) Evaluate(ctx context.Context, res domain.Resource) ([]domain.Violation, error) {
	var violations []domain.Violation
	if len(res.PodSpec) == 0 {
		return violations, nil
	}

	if val, ok := res.PodSpec["hostNetwork"].(bool); ok && val {
		msg := "Pod shares the host network namespace (hostNetwork: true)."
		violations = append(violations, NewViolation(r, res, msg))
	}

	if val, ok := res.PodSpec["hostPID"].(bool); ok && val {
		msg := "Pod shares the host process namespace (hostPID: true)."
		violations = append(violations, NewViolation(r, res, msg))
	}

	if val, ok := res.PodSpec["hostIPC"].(bool); ok && val {
		msg := "Pod shares the host IPC namespace (hostIPC: true)."
		violations = append(violations, NewViolation(r, res, msg))
	}

	return violations, nil
}
