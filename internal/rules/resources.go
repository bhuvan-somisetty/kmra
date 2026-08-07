package rules

import (
	"context"
	"fmt"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
)

// ResourceLimitsRule detects containers lacking CPU/Memory requests or limits.
type ResourceLimitsRule struct{}

func (r *ResourceLimitsRule) ID() string           { return "KS-008" }
func (r *ResourceLimitsRule) Name() string         { return "Missing Resource Limits and Requests" }
func (r *ResourceLimitsRule) Description() string  { return "Unconstrained containers can cause node resource starvation (OOMKilled) or Denial of Service." }
func (r *ResourceLimitsRule) Severity() domain.Severity { return domain.SeverityMedium }
func (r *ResourceLimitsRule) Category() domain.Category { return domain.CategoryResourceManagement }
func (r *ResourceLimitsRule) Remediation() string {
	return "Define explicit `resources.requests` and `resources.limits` for both CPU and memory."
}
func (r *ResourceLimitsRule) Reference() string { return "https://kubernetes.io/docs/concepts/configuration/manage-resources-containers/" }
func (r *ResourceLimitsRule) K8sDocURL() string { return "https://kubernetes.io/docs/tasks/configure-pod-container/assign-cpu-resource/" }
func (r *ResourceLimitsRule) CISBenchmark() string { return "CIS Kubernetes Benchmark v1.23 - 5.2.13" }

func (r *ResourceLimitsRule) Evaluate(ctx context.Context, res domain.Resource) ([]domain.Violation, error) {
	var violations []domain.Violation
	if len(res.PodSpec) == 0 {
		return violations, nil
	}

	containers := extractContainers(res.PodSpec)
	for _, c := range containers {
		cName, _ := c["name"].(string)
		resMap, _ := c["resources"].(map[string]interface{})

		if resMap == nil {
			msg := fmt.Sprintf("Container '%s' has no resource requests or limits configured.", cName)
			violations = append(violations, NewViolation(r, res, msg))
			continue
		}

		reqs, _ := resMap["requests"].(map[string]interface{})
		limits, _ := resMap["limits"].(map[string]interface{})

		if reqs == nil || reqs["cpu"] == nil || reqs["memory"] == nil {
			msg := fmt.Sprintf("Container '%s' is missing CPU/memory requests.", cName)
			violations = append(violations, NewViolation(r, res, msg))
		}

		if limits == nil || limits["cpu"] == nil || limits["memory"] == nil {
			msg := fmt.Sprintf("Container '%s' is missing CPU/memory limits.", cName)
			violations = append(violations, NewViolation(r, res, msg))
		}
	}

	return violations, nil
}
