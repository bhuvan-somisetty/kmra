package rules

import (
	"context"
	"fmt"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
)

// ExposedServiceRule nodePort and unrestricted LoadBalancer Services expose workloads beyond the cluster network.
type ExposedServiceRule struct{}

func (r *ExposedServiceRule) ID() string   { return "KS-018" }
func (r *ExposedServiceRule) Name() string { return "Service Exposed Outside Cluster" }
func (r *ExposedServiceRule) Description() string {
	return "NodePort and unrestricted LoadBalancer Services expose workloads beyond the cluster network."
}
func (r *ExposedServiceRule) Severity() domain.Severity { return domain.SeverityLow }
func (r *ExposedServiceRule) Category() domain.Category { return domain.CategoryNetworkSecurity }
func (r *ExposedServiceRule) Remediation() string {
	return "Use ClusterIP behind an Ingress, or set `loadBalancerSourceRanges` to the client CIDRs that need access."
}
func (r *ExposedServiceRule) Reference() string {
	return "https://kubernetes.io/docs/concepts/services-networking/service/#publishing-services-service-types"
}
func (r *ExposedServiceRule) K8sDocURL() string {
	return "https://kubernetes.io/docs/concepts/services-networking/service/"
}
func (r *ExposedServiceRule) CISBenchmark() string {
	return "N/A - Kubernetes network hardening guidance"
}

func (r *ExposedServiceRule) Evaluate(ctx context.Context, res domain.Resource) ([]domain.Violation, error) {
	var out []domain.Violation

	if res.Kind != "Service" {
		return out, nil
	}
	switch t, _ := res.Spec["type"].(string); t {
	case "NodePort":
		out = append(out, NewViolation(r, res, fmt.Sprintf("Service '%s' is exposed on every node through a NodePort.", res.Name)))
	case "LoadBalancer":
		if len(asSlice(res.Spec["loadBalancerSourceRanges"])) == 0 {
			out = append(out, NewViolation(r, res, fmt.Sprintf("Service '%s' is a LoadBalancer open to any source IP.", res.Name)))
		}
	}
	return out, nil
}
