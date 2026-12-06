package rules

import (
	"context"
	"fmt"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
)

// PrivilegedContainerRule detects containers configured with privileged execution permissions.
type PrivilegedContainerRule struct{}

func (r *PrivilegedContainerRule) ID() string   { return "KS-001" }
func (r *PrivilegedContainerRule) Name() string { return "Privileged Container Execution" }
func (r *PrivilegedContainerRule) Description() string {
	return "Containers running as privileged gain all root capabilities and host device access."
}
func (r *PrivilegedContainerRule) Severity() domain.Severity { return domain.SeverityCritical }
func (r *PrivilegedContainerRule) Category() domain.Category { return domain.CategoryWorkloadSecurity }
func (r *PrivilegedContainerRule) Remediation() string {
	return "Set `securityContext.privileged: false` on container security contexts."
}
func (r *PrivilegedContainerRule) Reference() string {
	return "https://kubernetes.io/docs/concepts/security/pod-security-standards/#restricted"
}
func (r *PrivilegedContainerRule) K8sDocURL() string {
	return "https://kubernetes.io/docs/tasks/configure-pod-container/security-context/"
}
func (r *PrivilegedContainerRule) CISBenchmark() string {
	return "CIS Kubernetes Benchmark v1.23 - 5.2.1"
}

func (r *PrivilegedContainerRule) Evaluate(ctx context.Context, res domain.Resource) ([]domain.Violation, error) {
	var violations []domain.Violation
	if len(res.PodSpec) == 0 {
		return violations, nil
	}

	containers := extractContainers(res.PodSpec)
	for _, c := range containers {
		if secCtx, ok := c["securityContext"].(map[string]interface{}); ok {
			if priv, ok := secCtx["privileged"].(bool); ok && priv {
				msg := fmt.Sprintf("Container '%s' is configured to run in privileged mode.", c["name"])
				violations = append(violations, NewViolation(r, res, msg))
			}
		}
	}

	return violations, nil
}

func extractContainers(podSpec map[string]interface{}) []map[string]interface{} {
	var result []map[string]interface{}

	for _, key := range []string{"containers", "initContainers", "ephemeralContainers"} {
		if rawList, ok := podSpec[key].([]interface{}); ok {
			for _, item := range rawList {
				if containerMap, ok := item.(map[string]interface{}); ok {
					result = append(result, containerMap)
				}
			}
		}
	}
	return result
}
