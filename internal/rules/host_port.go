package rules

import (
	"context"
	"fmt"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
)

// HostPortRule hostPorts tie a pod to a node port, bypass Service-level controls and widen the node's network attack surface.
type HostPortRule struct{}

func (r *HostPortRule) ID() string   { return "KS-013" }
func (r *HostPortRule) Name() string { return "Container Binds Host Port" }
func (r *HostPortRule) Description() string {
	return "HostPorts tie a pod to a node port, bypass Service-level controls and widen the node's network attack surface."
}
func (r *HostPortRule) Severity() domain.Severity { return domain.SeverityMedium }
func (r *HostPortRule) Category() domain.Category { return domain.CategoryNetworkSecurity }
func (r *HostPortRule) Remediation() string {
	return "Remove `hostPort` from container ports and expose the workload through a Service instead."
}
func (r *HostPortRule) Reference() string {
	return "https://kubernetes.io/docs/concepts/security/pod-security-standards/#baseline"
}
func (r *HostPortRule) K8sDocURL() string {
	return "https://kubernetes.io/docs/concepts/configuration/overview/#services"
}
func (r *HostPortRule) CISBenchmark() string { return "CIS Kubernetes Benchmark v1.8 - 5.2.13" }

func (r *HostPortRule) Evaluate(ctx context.Context, res domain.Resource) ([]domain.Violation, error) {
	var out []domain.Violation

	for _, c := range extractContainers(res.PodSpec) {
		for _, p := range asSlice(c["ports"]) {
			if hp := toInt(asMap(p)["hostPort"]); hp > 0 {
				out = append(out, NewViolation(r, res, fmt.Sprintf("Container '%s' binds host port %d.", containerName(c), hp)))
			}
		}
	}
	return out, nil
}
