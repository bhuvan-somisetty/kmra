package rules

import (
	"testing"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
)

func TestSecretsAccessRule(t *testing.T) {
	role := func(rule obj) domain.Resource {
		return domain.Resource{Kind: "Role", Name: "reader", Object: obj{"rules": list{rule}}}
	}
	assertCount(t, &SecretsAccessRule{}, role(obj{"resources": list{"secrets"}, "verbs": list{"get", "list"}}), 1)
	assertCount(t, &SecretsAccessRule{}, role(obj{"resources": list{"secrets"}, "resourceNames": list{"tls"}, "verbs": list{"get"}}), 0)
	assertCount(t, &SecretsAccessRule{}, role(obj{"resources": list{"configmaps"}, "verbs": list{"get"}}), 0)
}
