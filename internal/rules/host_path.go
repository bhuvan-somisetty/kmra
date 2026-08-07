package rules

import (
	"context"
	"fmt"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
)

// HostPathRule detects hostPath volume mounts.
type HostPathRule struct{}

func (r *HostPathRule) ID() string           { return "KS-005" }
func (r *HostPathRule) Name() string         { return "HostPath Volume Mount" }
func (r *HostPathRule) Description() string  { return "HostPath volumes expose underlying node file systems directly to containers." }
func (r *HostPathRule) Severity() domain.Severity { return domain.SeverityHigh }
func (r *HostPathRule) Category() domain.Category { return domain.CategoryStorageSecurity }
func (r *HostPathRule) Remediation() string {
	return "Replace `hostPath` volumes with `emptyDir`, `persistentVolumeClaim`, or secret/configMap volumes."
}
func (r *HostPathRule) Reference() string { return "https://kubernetes.io/docs/concepts/storage/volumes/#hostpath" }
func (r *HostPathRule) K8sDocURL() string { return "https://kubernetes.io/docs/concepts/security/pod-security-standards/#baseline" }
func (r *HostPathRule) CISBenchmark() string { return "CIS Kubernetes Benchmark v1.23 - 5.2.3" }

func (r *HostPathRule) Evaluate(ctx context.Context, res domain.Resource) ([]domain.Violation, error) {
	var violations []domain.Violation
	if len(res.PodSpec) == 0 {
		return violations, nil
	}

	volumes, ok := res.PodSpec["volumes"].([]interface{})
	if !ok {
		return violations, nil
	}

	for _, v := range volumes {
		volMap, ok := v.(map[string]interface{})
		if !ok {
			continue
		}
		if hostPath, ok := volMap["hostPath"].(map[string]interface{}); ok {
			path, _ := hostPath["path"].(string)
			msg := fmt.Sprintf("Volume '%s' mounts hostPath '%s'.", volMap["name"], path)
			violations = append(violations, NewViolation(r, res, msg))
		}
	}

	return violations, nil
}
