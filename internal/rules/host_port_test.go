package rules

import "testing"

func TestHostPortRule(t *testing.T) {
	bad := ctr(obj{"ports": list{obj{"containerPort": 80, "hostPort": 8080}}})
	assertCount(t, &HostPortRule{}, podRes(containers(bad)), 1)
	good := ctr(obj{"ports": list{obj{"containerPort": 80}}})
	assertCount(t, &HostPortRule{}, podRes(containers(good)), 0)
}
