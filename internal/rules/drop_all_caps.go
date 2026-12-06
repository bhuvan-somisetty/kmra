package rules

import (
	"context"
	"fmt"
	"strings"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
)

// DropAllCapabilitiesRule containers keep the runtime's default Linux capabilities (such as NET_RAW) unless they drop ALL explicitly.
type DropAllCapabilitiesRule struct{}

func (r *DropAllCapabilitiesRule) ID() string   { return "KS-017" }
func (r *DropAllCapabilitiesRule) Name() string { return "Capabilities Not Dropped" }
func (r *DropAllCapabilitiesRule) Description() string {
	return "Containers keep the runtime's default Linux capabilities (such as NET_RAW) unless they drop ALL explicitly."
}
func (r *DropAllCapabilitiesRule) Severity() domain.Severity { return domain.SeverityLow }
func (r *DropAllCapabilitiesRule) Category() domain.Category { return domain.CategoryWorkloadSecurity }
func (r *DropAllCapabilitiesRule) Remediation() string {
	return "Add `securityContext.capabilities.drop: [\"ALL\"]` and add back only the capabilities the app needs."
}
func (r *DropAllCapabilitiesRule) Reference() string {
	return "https://kubernetes.io/docs/concepts/security/pod-security-standards/#restricted"
}
func (r *DropAllCapabilitiesRule) K8sDocURL() string {
	return "https://kubernetes.io/docs/tasks/configure-pod-container/security-context/#set-capabilities-for-a-container"
}
func (r *DropAllCapabilitiesRule) CISBenchmark() string {
	return "CIS Kubernetes Benchmark v1.8 - 5.2.9"
}

func (r *DropAllCapabilitiesRule) Evaluate(ctx context.Context, res domain.Resource) ([]domain.Violation, error) {
	var out []domain.Violation

	for _, c := range extractContainers(res.PodSpec) {
		caps := asMap(asMap(c["securityContext"])["capabilities"])
		dropped := false
		for _, d := range asSlice(caps["drop"]) {
			if s, _ := d.(string); strings.EqualFold(s, "ALL") {
				dropped = true
			}
		}
		if !dropped {
			out = append(out, NewViolation(r, res, fmt.Sprintf("Container '%s' does not drop ALL capabilities.", containerName(c))))
		}
	}
	return out, nil
}
