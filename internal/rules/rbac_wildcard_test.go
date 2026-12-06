package rules

import (
	"testing"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
)

func TestRBACWildcardRule(t *testing.T) {
	role := func(rules list) domain.Resource {
		return domain.Resource{Kind: "ClusterRole", Name: "admin-ish", Object: obj{"rules": rules}}
	}
	assertCount(t, &RBACWildcardRule{}, role(list{obj{"apiGroups": list{"*"}, "resources": list{"*"}, "verbs": list{"get"}}}), 2)
	assertCount(t, &RBACWildcardRule{}, role(list{obj{"apiGroups": list{""}, "resources": list{"pods"}, "verbs": list{"get"}}}), 0)
}
