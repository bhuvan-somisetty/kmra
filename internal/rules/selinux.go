package rules

import (
	"context"
	"fmt"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
)

// SELinuxOptionsRule setting a custom SELinux type, user or role can lift the confinement the container runtime applies by default.
type SELinuxOptionsRule struct{}

func (r *SELinuxOptionsRule) ID() string   { return "KS-027" }
func (r *SELinuxOptionsRule) Name() string { return "Custom SELinux Options" }
func (r *SELinuxOptionsRule) Description() string {
	return "Setting a custom SELinux type, user or role can lift the confinement the container runtime applies by default."
}
func (r *SELinuxOptionsRule) Severity() domain.Severity { return domain.SeverityMedium }
func (r *SELinuxOptionsRule) Category() domain.Category { return domain.CategoryWorkloadSecurity }
func (r *SELinuxOptionsRule) Remediation() string {
	return "Remove `seLinuxOptions.user` and `role`, and use only container_t, container_init_t, container_kvm_t or container_engine_t as type."
}
func (r *SELinuxOptionsRule) Reference() string {
	return "https://kubernetes.io/docs/concepts/security/pod-security-standards/#baseline"
}
func (r *SELinuxOptionsRule) K8sDocURL() string {
	return "https://kubernetes.io/docs/tasks/configure-pod-container/security-context/#assign-selinux-labels-to-a-container"
}
func (r *SELinuxOptionsRule) CISBenchmark() string { return "N/A - Pod Security Standards (Baseline)" }

func (r *SELinuxOptionsRule) Evaluate(ctx context.Context, res domain.Resource) ([]domain.Violation, error) {
	var out []domain.Violation

	check := func(who string, sc map[string]interface{}) {
		opts := asMap(sc["seLinuxOptions"])
		if t, _ := opts["type"].(string); !allowedSELinuxTypes[t] {
			out = append(out, NewViolation(r, res, fmt.Sprintf("%s sets SELinux type %s.", who, t)))
		}
		for _, key := range []string{"user", "role"} {
			if v, _ := opts[key].(string); v != "" {
				out = append(out, NewViolation(r, res, fmt.Sprintf("%s sets SELinux %s %s.", who, key, v)))
			}
		}
	}
	check(fmt.Sprintf("%s '%s'", res.Kind, res.Name), asMap(res.PodSpec["securityContext"]))
	for _, c := range extractContainers(res.PodSpec) {
		check(fmt.Sprintf("Container '%s'", containerName(c)), asMap(c["securityContext"]))
	}
	return out, nil
}
