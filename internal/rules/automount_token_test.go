package rules

import "testing"

func TestAutomountServiceAccountTokenRule(t *testing.T) {
	assertCount(t, &AutomountServiceAccountTokenRule{}, podRes(containers(ctr(nil))), 1)
	spec := containers(ctr(nil))
	spec["automountServiceAccountToken"] = false
	assertCount(t, &AutomountServiceAccountTokenRule{}, podRes(spec), 0)
}
