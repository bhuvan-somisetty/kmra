package rules

import "testing"

func TestDefaultServiceAccountRule(t *testing.T) {
	assertCount(t, &DefaultServiceAccountRule{}, podRes(containers(ctr(nil))), 1)
	spec := containers(ctr(nil))
	spec["serviceAccountName"] = "web"
	assertCount(t, &DefaultServiceAccountRule{}, podRes(spec), 0)
}
