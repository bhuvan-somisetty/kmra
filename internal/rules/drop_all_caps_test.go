package rules

import "testing"

func TestDropAllCapabilitiesRule(t *testing.T) {
	assertCount(t, &DropAllCapabilitiesRule{}, podRes(containers(ctr(nil))), 1)
	good := ctr(obj{"securityContext": obj{"capabilities": obj{"drop": list{"ALL"}}}})
	assertCount(t, &DropAllCapabilitiesRule{}, podRes(containers(good)), 0)
}
