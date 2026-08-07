package rules

import (
	"context"
	"fmt"
	"strings"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
)

// DangerousCapabilitiesRule detects dangerous added Linux capabilities or failure to drop ALL.
type DangerousCapabilitiesRule struct{}

func (r *DangerousCapabilitiesRule) ID() string           { return "KS-006" }
func (r *DangerousCapabilitiesRule) Name() string         { return "Dangerous Linux Capabilities" }
func (r *DangerousCapabilitiesRule) Description() string  { return "Granting dangerous capabilities (e.g., CAP_SYS_ADMIN, CAP_NET_ADMIN) increases vulnerability risk." }
func (r *DangerousCapabilitiesRule) Severity() domain.Severity { return domain.SeverityHigh }
func (r *DangerousCapabilitiesRule) Category() domain.Category { return domain.CategoryAccessControl }
func (r *DangerousCapabilitiesRule) Remediation() string {
	return "Drop all capabilities (`capabilities.drop: ['ALL']`) and add back only strictly necessary ones."
}
func (r *DangerousCapabilitiesRule) Reference() string { return "https://kubernetes.io/docs/concepts/security/pod-security-standards/#restricted" }
func (r *DangerousCapabilitiesRule) K8sDocURL() string { return "https://kubernetes.io/docs/tasks/configure-pod-container/security-context/#set-capabilities-for-a-container" }
func (r *DangerousCapabilitiesRule) CISBenchmark() string { return "CIS Kubernetes Benchmark v1.23 - 5.2.7" }

var dangerousCaps = map[string]bool{
	"SYS_ADMIN":  true,
	"NET_ADMIN":  true,
	"SYS_PTRACE": true,
	"SYS_MODULE": true,
	"DAC_OVERRIDE": true,
	"ALL":        true,
}

func (r *DangerousCapabilitiesRule) Evaluate(ctx context.Context, res domain.Resource) ([]domain.Violation, error) {
	var violations []domain.Violation
	if len(res.PodSpec) == 0 {
		return violations, nil
	}

	containers := extractContainers(res.PodSpec)
	for _, c := range containers {
		secCtx, _ := c["securityContext"].(map[string]interface{})
		if secCtx == nil {
			continue
		}

		caps, ok := secCtx["capabilities"].(map[string]interface{})
		if !ok {
			continue
		}

		if addList, ok := caps["add"].([]interface{}); ok {
			for _, item := range addList {
				capStr, _ := item.(string)
				capUpper := strings.ToUpper(strings.TrimPrefix(capStr, "CAP_"))
				if dangerousCaps[capUpper] {
					msg := fmt.Sprintf("Container '%s' adds dangerous capability 'CAP_%s'.", c["name"], capUpper)
					violations = append(violations, NewViolation(r, res, msg))
				}
			}
		}
	}

	return violations, nil
}
