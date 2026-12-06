package rules

import "regexp"

// asMap returns v as a YAML mapping, or nil when it is something else.
func asMap(v interface{}) map[string]interface{} {
	m, _ := v.(map[string]interface{})
	return m
}

// asSlice returns v as a YAML sequence, or nil when it is something else.
func asSlice(v interface{}) []interface{} {
	s, _ := v.([]interface{})
	return s
}

// toInt converts the numeric types a YAML or JSON decoder can produce into an int.
func toInt(v interface{}) int {
	switch n := v.(type) {
	case int:
		return n
	case int64:
		return int(n)
	case uint64:
		return int(n)
	case float64:
		return int(n)
	default:
		return 0
	}
}

// containerName returns the container's name, or a placeholder when it is missing.
func containerName(c map[string]interface{}) string {
	if n, ok := c["name"].(string); ok && n != "" {
		return n
	}
	return "<unnamed>"
}

// containsString reports whether a YAML sequence contains the given string.
func containsString(values []interface{}, want string) bool {
	for _, v := range values {
		if s, ok := v.(string); ok && s == want {
			return true
		}
	}
	return false
}

// seccompType reads securityContext.seccompProfile.type.
func seccompType(sc map[string]interface{}) string {
	t, _ := asMap(sc["seccompProfile"])["type"].(string)
	return t
}

// secretEnvName matches env var names that usually hold credentials.
var secretEnvName = regexp.MustCompile(`(?i)(PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|CREDENTIAL)`)

// safeSysctls is the Pod Security Standards baseline list of namespaced, safe sysctls.
var safeSysctls = map[string]bool{
	"kernel.shm_rmid_forced":              true,
	"net.ipv4.ip_local_port_range":        true,
	"net.ipv4.ip_unprivileged_port_start": true,
	"net.ipv4.tcp_syncookies":             true,
	"net.ipv4.ping_group_range":           true,
	"net.ipv4.ip_local_reserved_ports":    true,
	"net.ipv4.tcp_keepalive_time":         true,
	"net.ipv4.tcp_fin_timeout":            true,
	"net.ipv4.tcp_keepalive_intvl":        true,
	"net.ipv4.tcp_keepalive_probes":       true,
}

// allowedSELinuxTypes is the Pod Security Standards baseline list of SELinux types.
var allowedSELinuxTypes = map[string]bool{
	"":                   true,
	"container_t":        true,
	"container_init_t":   true,
	"container_kvm_t":    true,
	"container_engine_t": true,
}
