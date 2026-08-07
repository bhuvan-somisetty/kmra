package rules

import (
	"context"
	"fmt"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
)

// ReadOnlyRootFSRule detects containers without a read-only root filesystem.
type ReadOnlyRootFSRule struct{}

func (r *ReadOnlyRootFSRule) ID() string           { return "KS-009" }
func (r *ReadOnlyRootFSRule) Name() string         { return "Writable Root Filesystem" }
func (r *ReadOnlyRootFSRule) Description() string  { return "A writable root filesystem allows attackers to persist malware or modify system binaries if compromised." }
func (r *ReadOnlyRootFSRule) Severity() domain.Severity { return domain.SeverityMedium }
func (r *ReadOnlyRootFSRule) Category() domain.Category { return domain.CategoryWorkloadSecurity }
func (r *ReadOnlyRootFSRule) Remediation() string {
	return "Set `securityContext.readOnlyRootFilesystem: true` and mount ephemeral volumes for temp writes."
}
func (r *ReadOnlyRootFSRule) Reference() string { return "https://kubernetes.io/docs/concepts/security/pod-security-standards/#restricted" }
func (r *ReadOnlyRootFSRule) K8sDocURL() string { return "https://kubernetes.io/docs/tasks/configure-pod-container/security-context/" }
func (r *ReadOnlyRootFSRule) CISBenchmark() string { return "CIS Kubernetes Benchmark v1.23 - 5.2.8" }

func (r *ReadOnlyRootFSRule) Evaluate(ctx context.Context, res domain.Resource) ([]domain.Violation, error) {
	var violations []domain.Violation
	if len(res.PodSpec) == 0 {
		return violations, nil
	}

	containers := extractContainers(res.PodSpec)
	for _, c := range containers {
		secCtx, _ := c["securityContext"].(map[string]interface{})
		if secCtx == nil {
			msg := fmt.Sprintf("Container '%s' does not enforce readOnlyRootFilesystem: true.", c["name"])
			violations = append(violations, NewViolation(r, res, msg))
			continue
		}

		if val, ok := secCtx["readOnlyRootFilesystem"].(bool); !ok || !val {
			msg := fmt.Sprintf("Container '%s' has a writable root filesystem (readOnlyRootFilesystem is not true).", c["name"])
			violations = append(violations, NewViolation(r, res, msg))
		}
	}

	return violations, nil
}
