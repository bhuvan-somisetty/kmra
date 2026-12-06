package rules

import (
	"context"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
)

// Rule defines the interface that all security risk inspection rules must implement.
type Rule interface {
	ID() string
	Name() string
	Description() string
	Severity() domain.Severity
	Category() domain.Category
	Remediation() string
	Reference() string
	K8sDocURL() string
	CISBenchmark() string

	// Evaluate analyzes a parsed Kubernetes resource and returns zero or more security violations.
	Evaluate(ctx context.Context, res domain.Resource) ([]domain.Violation, error)
}

// BaseRule provides common helper methods for building Violation instances.
type BaseRule struct{}

// NewViolation creates a pre-populated Violation struct using rule metadata.
func NewViolation(r Rule, res domain.Resource, message string) domain.Violation {
	v := domain.Violation{
		RuleID:       r.ID(),
		RuleName:     r.Name(),
		Severity:     r.Severity(),
		Category:     r.Category(),
		Message:      message,
		ResourceName: res.Name,
		Kind:         res.Kind,
		Namespace:    res.Namespace,
		FilePath:     res.FilePath,
		Remediation:  r.Remediation(),
		Reference:    r.Reference(),
		K8sDocURL:    r.K8sDocURL(),
		CISBenchmark: r.CISBenchmark(),
		Line:         res.Line,
	}
	v.Fingerprint = Fingerprint(v)
	return v
}
