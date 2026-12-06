package rules

import "testing"

func TestSecretInEnvRule(t *testing.T) {
	bad := ctr(obj{"env": list{obj{"name": "DB_PASSWORD", "value": "hunter2"}, obj{"name": "LOG_LEVEL", "value": "info"}}})
	assertCount(t, &SecretInEnvRule{}, podRes(containers(bad)), 1)
	good := ctr(obj{"env": list{obj{"name": "DB_PASSWORD", "valueFrom": obj{"secretKeyRef": obj{"name": "db", "key": "password"}}}}})
	assertCount(t, &SecretInEnvRule{}, podRes(containers(good)), 0)
}
