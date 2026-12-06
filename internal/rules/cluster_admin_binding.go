package rules

import (
	"context"
	"fmt"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
)

// ClusterAdminBindingRule binding cluster-admin gives the subject unrestricted control over every resource in the cluster.
type ClusterAdminBindingRule struct{}

func (r *ClusterAdminBindingRule) ID() string   { return "KS-026" }
func (r *ClusterAdminBindingRule) Name() string { return "cluster-admin Role Bound" }
func (r *ClusterAdminBindingRule) Description() string {
	return "Binding cluster-admin gives the subject unrestricted control over every resource in the cluster."
}
func (r *ClusterAdminBindingRule) Severity() domain.Severity { return domain.SeverityCritical }
func (r *ClusterAdminBindingRule) Category() domain.Category { return domain.CategoryAccessControl }
func (r *ClusterAdminBindingRule) Remediation() string {
	return "Bind a narrower Role or ClusterRole that grants only the permissions the subject needs."
}
func (r *ClusterAdminBindingRule) Reference() string {
	return "https://kubernetes.io/docs/reference/access-authn-authz/rbac/#user-facing-roles"
}
func (r *ClusterAdminBindingRule) K8sDocURL() string {
	return "https://kubernetes.io/docs/reference/access-authn-authz/rbac/"
}
func (r *ClusterAdminBindingRule) CISBenchmark() string {
	return "CIS Kubernetes Benchmark v1.8 - 5.1.1"
}

func (r *ClusterAdminBindingRule) Evaluate(ctx context.Context, res domain.Resource) ([]domain.Violation, error) {
	var out []domain.Violation

	if res.Kind != "ClusterRoleBinding" && res.Kind != "RoleBinding" {
		return out, nil
	}
	if name, _ := asMap(res.Object["roleRef"])["name"].(string); name == "cluster-admin" {
		out = append(out, NewViolation(r, res, fmt.Sprintf("%s '%s' grants the cluster-admin role.", res.Kind, res.Name)))
	}
	return out, nil
}
