package rules

import (
	"testing"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
)

func TestIngressTLSRule(t *testing.T) {
	ing := func(spec obj) domain.Resource { return domain.Resource{Kind: "Ingress", Name: "web", Spec: spec} }
	assertCount(t, &IngressTLSRule{}, ing(obj{"rules": list{}}), 1)
	assertCount(t, &IngressTLSRule{}, ing(obj{"tls": list{obj{"secretName": "web-tls"}}}), 0)
}
