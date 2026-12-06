package rules

import (
	"context"
	"fmt"
	"regexp"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
)

// SecretInEnvRule credentials written as literal env values end up in Git, in `kubectl describe` output and in crash dumps.
type SecretInEnvRule struct{}

func (r *SecretInEnvRule) ID() string   { return "KS-016" }
func (r *SecretInEnvRule) Name() string { return "Plain-Text Secret In Environment" }
func (r *SecretInEnvRule) Description() string {
	return "Credentials written as literal env values end up in Git, in `kubectl describe` output and in crash dumps."
}
func (r *SecretInEnvRule) Severity() domain.Severity { return domain.SeverityHigh }
func (r *SecretInEnvRule) Category() domain.Category { return domain.CategoryAccessControl }
func (r *SecretInEnvRule) Remediation() string {
	return "Store the value in a Secret and reference it with `valueFrom.secretKeyRef`, or mount it as a file."
}
func (r *SecretInEnvRule) Reference() string {
	return "https://kubernetes.io/docs/concepts/configuration/secret/#using-secrets-as-environment-variables"
}
func (r *SecretInEnvRule) K8sDocURL() string {
	return "https://kubernetes.io/docs/concepts/security/secrets-good-practices/"
}
func (r *SecretInEnvRule) CISBenchmark() string { return "CIS Kubernetes Benchmark v1.8 - 5.4.1" }

func (r *SecretInEnvRule) Evaluate(ctx context.Context, res domain.Resource) ([]domain.Violation, error) {
	var out []domain.Violation

	for _, c := range extractContainers(res.PodSpec) {
		for _, e := range asSlice(c["env"]) {
			env := asMap(e)
			name, _ := env["name"].(string)
			if val, ok := env["value"].(string); ok && val != "" && secretEnvName.MatchString(name) {
				out = append(out, NewViolation(r, res, fmt.Sprintf("Container '%s' sets %s as a plain-text env value.", containerName(c), name)))
			}
		}
	}
	return out, nil
}
