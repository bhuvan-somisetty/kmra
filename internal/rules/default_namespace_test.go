package rules

import "testing"

func TestDefaultNamespaceRule(t *testing.T) {
	res := podRes(containers(ctr(nil)))
	res.Namespace = "default"
	assertCount(t, &DefaultNamespaceRule{}, res, 1)
	assertCount(t, &DefaultNamespaceRule{}, podRes(containers(ctr(nil))), 0)
}
