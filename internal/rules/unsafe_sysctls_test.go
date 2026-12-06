package rules

import "testing"

func TestUnsafeSysctlsRule(t *testing.T) {
	spec := containers(ctr(nil))
	spec["securityContext"] = obj{"sysctls": list{obj{"name": "kernel.msgmax", "value": "65536"}, obj{"name": "net.ipv4.tcp_syncookies", "value": "1"}}}
	assertCount(t, &UnsafeSysctlsRule{}, podRes(spec), 1)
	assertCount(t, &UnsafeSysctlsRule{}, podRes(containers(ctr(nil))), 0)
}
