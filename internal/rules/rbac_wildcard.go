package rules

import (
	"context"
	"fmt"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
)

// RBACWildcardRule a `*` in apiGroups, resources or verbs grants every current and future permission in that scope.
type RBACWildcardRule struct{}

func (r *RBACWildcardRule) ID() string   { return "KS-020" }
func (r *RBACWildcardRule) Name() string { return "Wildcard In RBAC Role" }
func (r *RBACWildcardRule) Description() string {
	return "A `*` in apiGroups, resources or verbs grants every current and future permission in that scope."
}
func (r *RBACWildcardRule) Severity() domain.Severity { return domain.SeverityHigh }
func (r *RBACWildcardRule) Category() domain.Category { return domain.CategoryAccessControl }
func (r *RBACWildcardRule) Remediation() string {
	return "Replace wildcards with the exact apiGroups, resources and verbs the subject needs."
}
func (r *RBACWildcardRule) Reference() string {
	return "https://kubernetes.io/docs/concepts/security/rbac-good-practices/#least-privilege"
}
func (r *RBACWildcardRule) K8sDocURL() string {
	return "https://kubernetes.io/docs/reference/access-authn-authz/rbac/"
}
func (r *RBACWildcardRule) CISBenchmark() string { return "CIS Kubernetes Benchmark v1.8 - 5.1.3" }

func (r *RBACWildcardRule) Evaluate(ctx context.Context, res domain.Resource) ([]domain.Violation, error) {
	var out []domain.Violation

	if res.Kind != "Role" && res.Kind != "ClusterRole" {
		return out, nil
	}
	for i, rr := range asSlice(res.Object["rules"]) {
		policy := asMap(rr)
		for _, field := range []string{"apiGroups", "resources", "verbs"} {
			if containsString(asSlice(policy[field]), "*") {
				out = append(out, NewViolation(r, res, fmt.Sprintf("%s '%s' rule %d uses a wildcard in %s.", res.Kind, res.Name, i+1, field)))
			}
		}
	}
	return out, nil
}
