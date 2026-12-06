package rules

import (
	"context"
	"fmt"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
)

// SeccompProfileRule without a seccomp profile a container can call every Linux syscall, including ones used in kernel exploits.
type SeccompProfileRule struct{}

func (r *SeccompProfileRule) ID() string   { return "KS-015" }
func (r *SeccompProfileRule) Name() string { return "Missing Seccomp Profile" }
func (r *SeccompProfileRule) Description() string {
	return "Without a seccomp profile a container can call every Linux syscall, including ones used in kernel exploits."
}
func (r *SeccompProfileRule) Severity() domain.Severity { return domain.SeverityMedium }
func (r *SeccompProfileRule) Category() domain.Category { return domain.CategoryWorkloadSecurity }
func (r *SeccompProfileRule) Remediation() string {
	return "Set `securityContext.seccompProfile.type: RuntimeDefault` on the pod or each container."
}
func (r *SeccompProfileRule) Reference() string {
	return "https://kubernetes.io/docs/concepts/security/pod-security-standards/#restricted"
}
func (r *SeccompProfileRule) K8sDocURL() string {
	return "https://kubernetes.io/docs/tutorials/security/seccomp/"
}
func (r *SeccompProfileRule) CISBenchmark() string { return "CIS Kubernetes Benchmark v1.8 - 5.7.2" }

func (r *SeccompProfileRule) Evaluate(ctx context.Context, res domain.Resource) ([]domain.Violation, error) {
	var out []domain.Violation

	if len(res.PodSpec) == 0 {
		return out, nil
	}
	podType := seccompType(asMap(res.PodSpec["securityContext"]))
	for _, c := range extractContainers(res.PodSpec) {
		t := seccompType(asMap(c["securityContext"]))
		if t == "" {
			t = podType
		}
		switch t {
		case "":
			out = append(out, NewViolation(r, res, fmt.Sprintf("Container '%s' has no seccomp profile.", containerName(c))))
		case "Unconfined":
			out = append(out, NewViolation(r, res, fmt.Sprintf("Container '%s' runs with an Unconfined seccomp profile.", containerName(c))))
		}
	}
	return out, nil
}
