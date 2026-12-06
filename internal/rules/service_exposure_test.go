package rules

import (
	"testing"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
)

func TestExposedServiceRule(t *testing.T) {
	svc := func(spec obj) domain.Resource { return domain.Resource{Kind: "Service", Name: "web", Spec: spec} }
	assertCount(t, &ExposedServiceRule{}, svc(obj{"type": "NodePort"}), 1)
	assertCount(t, &ExposedServiceRule{}, svc(obj{"type": "LoadBalancer"}), 1)
	assertCount(t, &ExposedServiceRule{}, svc(obj{"type": "LoadBalancer", "loadBalancerSourceRanges": list{"10.0.0.0/8"}}), 0)
	assertCount(t, &ExposedServiceRule{}, svc(obj{"type": "ClusterIP"}), 0)
}
