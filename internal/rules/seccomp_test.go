package rules

import "testing"

func TestSeccompProfileRule(t *testing.T) {
	assertCount(t, &SeccompProfileRule{}, podRes(containers(ctr(nil))), 1)
	unconfined := ctr(obj{"securityContext": obj{"seccompProfile": obj{"type": "Unconfined"}}})
	assertCount(t, &SeccompProfileRule{}, podRes(containers(unconfined)), 1)
	spec := containers(ctr(nil))
	spec["securityContext"] = obj{"seccompProfile": obj{"type": "RuntimeDefault"}}
	assertCount(t, &SeccompProfileRule{}, podRes(spec), 0)
}
