package rules

import (
	"context"
	"fmt"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
)

// SecretsAccessRule reading Secrets usually means reading credentials, so get, list or watch on secrets should be rare and reviewed.
type SecretsAccessRule struct{}

func (r *SecretsAccessRule) ID() string   { return "KS-023" }
func (r *SecretsAccessRule) Name() string { return "RBAC Grants Secret Access" }
func (r *SecretsAccessRule) Description() string {
	return "Reading Secrets usually means reading credentials, so get, list or watch on secrets should be rare and reviewed."
}
func (r *SecretsAccessRule) Severity() domain.Severity { return domain.SeverityHigh }
func (r *SecretsAccessRule) Category() domain.Category { return domain.CategoryAccessControl }
func (r *SecretsAccessRule) Remediation() string {
	return "Limit secret access to the named Secrets the subject needs with `resourceNames`, or remove it."
}
func (r *SecretsAccessRule) Reference() string {
	return "https://kubernetes.io/docs/concepts/security/rbac-good-practices/#listing-secrets"
}
func (r *SecretsAccessRule) K8sDocURL() string {
	return "https://kubernetes.io/docs/reference/access-authn-authz/rbac/"
}
func (r *SecretsAccessRule) CISBenchmark() string { return "CIS Kubernetes Benchmark v1.8 - 5.1.2" }

func (r *SecretsAccessRule) Evaluate(ctx context.Context, res domain.Resource) ([]domain.Violation, error) {
	var out []domain.Violation

	if res.Kind != "Role" && res.Kind != "ClusterRole" {
		return out, nil
	}
	for i, rr := range asSlice(res.Object["rules"]) {
		policy := asMap(rr)
		if !containsString(asSlice(policy["resources"]), "secrets") || len(asSlice(policy["resourceNames"])) > 0 {
			continue
		}
		for _, verb := range []string{"get", "list", "watch", "*"} {
			if containsString(asSlice(policy["verbs"]), verb) {
				out = append(out, NewViolation(r, res, fmt.Sprintf("%s '%s' rule %d grants '%s' on all secrets.", res.Kind, res.Name, i+1, verb)))
				break
			}
		}
	}
	return out, nil
}
