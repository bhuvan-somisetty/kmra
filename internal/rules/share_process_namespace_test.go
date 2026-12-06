package rules

import "testing"

func TestShareProcessNamespaceRule(t *testing.T) {
	spec := containers(ctr(nil))
	spec["shareProcessNamespace"] = true
	assertCount(t, &ShareProcessNamespaceRule{}, podRes(spec), 1)
	assertCount(t, &ShareProcessNamespaceRule{}, podRes(containers(ctr(nil))), 0)
}
