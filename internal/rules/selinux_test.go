package rules

import "testing"

func TestSELinuxOptionsRule(t *testing.T) {
	bad := ctr(obj{"securityContext": obj{"seLinuxOptions": obj{"type": "spc_t"}}})
	assertCount(t, &SELinuxOptionsRule{}, podRes(containers(bad)), 1)
	good := ctr(obj{"securityContext": obj{"seLinuxOptions": obj{"type": "container_t", "level": "s0:c123,c456"}}})
	assertCount(t, &SELinuxOptionsRule{}, podRes(containers(good)), 0)
}
