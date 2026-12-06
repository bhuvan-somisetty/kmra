package rules

import (
	"context"
	"fmt"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
)

// IngressTLSRule an Ingress with no tls section serves plain HTTP, so credentials and session cookies travel unencrypted.
type IngressTLSRule struct{}

func (r *IngressTLSRule) ID() string   { return "KS-024" }
func (r *IngressTLSRule) Name() string { return "Ingress Without TLS" }
func (r *IngressTLSRule) Description() string {
	return "An Ingress with no tls section serves plain HTTP, so credentials and session cookies travel unencrypted."
}
func (r *IngressTLSRule) Severity() domain.Severity { return domain.SeverityMedium }
func (r *IngressTLSRule) Category() domain.Category { return domain.CategoryNetworkSecurity }
func (r *IngressTLSRule) Remediation() string {
	return "Add a `spec.tls` entry with the hosts and a TLS Secret (for example issued by cert-manager)."
}
func (r *IngressTLSRule) Reference() string {
	return "https://kubernetes.io/docs/concepts/services-networking/ingress/#tls"
}
func (r *IngressTLSRule) K8sDocURL() string {
	return "https://kubernetes.io/docs/concepts/services-networking/ingress/"
}
func (r *IngressTLSRule) CISBenchmark() string { return "N/A - Kubernetes network hardening guidance" }

func (r *IngressTLSRule) Evaluate(ctx context.Context, res domain.Resource) ([]domain.Violation, error) {
	var out []domain.Violation

	if res.Kind != "Ingress" || len(asSlice(res.Spec["tls"])) > 0 {
		return out, nil
	}
	out = append(out, NewViolation(r, res, fmt.Sprintf("Ingress '%s' serves traffic without TLS.", res.Name)))
	return out, nil
}
