package rules

import "testing"

func TestUnmaskedProcMountRule(t *testing.T) {
	bad := ctr(obj{"securityContext": obj{"procMount": "Unmasked"}})
	assertCount(t, &UnmaskedProcMountRule{}, podRes(containers(bad)), 1)
	assertCount(t, &UnmaskedProcMountRule{}, podRes(containers(ctr(nil))), 0)
}
