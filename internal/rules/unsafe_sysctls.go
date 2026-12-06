package rules

import (
	"context"
	"fmt"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
)

// UnsafeSysctlsRule sysctls outside the Kubernetes safe set can change kernel behaviour for every pod on the node.
type UnsafeSysctlsRule struct{}

func (r *UnsafeSysctlsRule) ID() string   { return "KS-021" }
func (r *UnsafeSysctlsRule) Name() string { return "Unsafe Sysctl Configured" }
func (r *UnsafeSysctlsRule) Description() string {
	return "Sysctls outside the Kubernetes safe set can change kernel behaviour for every pod on the node."
}
func (r *UnsafeSysctlsRule) Severity() domain.Severity { return domain.SeverityHigh }
func (r *UnsafeSysctlsRule) Category() domain.Category { return domain.CategoryWorkloadSecurity }
func (r *UnsafeSysctlsRule) Remediation() string {
	return "Remove sysctls that are not in the Pod Security Standards safe list from `securityContext.sysctls`."
}
func (r *UnsafeSysctlsRule) Reference() string {
	return "https://kubernetes.io/docs/concepts/security/pod-security-standards/#baseline"
}
func (r *UnsafeSysctlsRule) K8sDocURL() string {
	return "https://kubernetes.io/docs/tasks/administer-cluster/sysctl-cluster/"
}
func (r *UnsafeSysctlsRule) CISBenchmark() string { return "N/A - Pod Security Standards (Baseline)" }

func (r *UnsafeSysctlsRule) Evaluate(ctx context.Context, res domain.Resource) ([]domain.Violation, error) {
	var out []domain.Violation

	for _, s := range asSlice(asMap(res.PodSpec["securityContext"])["sysctls"]) {
		name, _ := asMap(s)["name"].(string)
		if name != "" && !safeSysctls[name] {
			out = append(out, NewViolation(r, res, fmt.Sprintf("%s '%s' sets unsafe sysctl %s.", res.Kind, res.Name, name)))
		}
	}
	return out, nil
}
