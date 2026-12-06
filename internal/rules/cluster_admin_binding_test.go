package rules

import (
	"testing"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
)

func TestClusterAdminBindingRule(t *testing.T) {
	binding := func(role string) domain.Resource {
		return domain.Resource{Kind: "ClusterRoleBinding", Name: "ci", Object: obj{"roleRef": obj{"kind": "ClusterRole", "name": role}}}
	}
	assertCount(t, &ClusterAdminBindingRule{}, binding("cluster-admin"), 1)
	assertCount(t, &ClusterAdminBindingRule{}, binding("view"), 0)
}
