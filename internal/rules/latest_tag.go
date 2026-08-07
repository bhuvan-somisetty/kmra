package rules

import (
	"context"
	"fmt"
	"strings"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
)

// LatestTagRule detects containers using the ':latest' image tag or lacking explicit tags.
type LatestTagRule struct{}

func (r *LatestTagRule) ID() string           { return "KS-003" }
func (r *LatestTagRule) Name() string         { return "Use of Mutable Image Tag" }
func (r *LatestTagRule) Description() string  { return "Using ':latest' image tags can lead to non-deterministic deployments and untracked container updates." }
func (r *LatestTagRule) Severity() domain.Severity { return domain.SeverityMedium }
func (r *LatestTagRule) Category() domain.Category { return domain.CategoryWorkloadSecurity }
func (r *LatestTagRule) Remediation() string {
	return "Use explicit immutable image tags or SHA256 digest pins (e.g., `image: myapp:v1.2.3` or `@sha256:...`)."
}
func (r *LatestTagRule) Reference() string { return "https://kubernetes.io/docs/concepts/configuration/overview/#container-images" }
func (r *LatestTagRule) K8sDocURL() string { return "https://kubernetes.io/docs/concepts/containers/images/" }
func (r *LatestTagRule) CISBenchmark() string { return "CIS Kubernetes Benchmark v1.23 - 5.2.10" }

func (r *LatestTagRule) Evaluate(ctx context.Context, res domain.Resource) ([]domain.Violation, error) {
	var violations []domain.Violation
	if len(res.PodSpec) == 0 {
		return violations, nil
	}

	containers := extractContainers(res.PodSpec)
	for _, c := range containers {
		image, _ := c["image"].(string)
		if image == "" {
			msg := fmt.Sprintf("Container '%s' has no image specified.", c["name"])
			violations = append(violations, NewViolation(r, res, msg))
			continue
		}

		if isLatestTag(image) {
			msg := fmt.Sprintf("Container '%s' relies on mutable image tag '%s'.", c["name"], image)
			violations = append(violations, NewViolation(r, res, msg))
		}
	}

	return violations, nil
}

func isLatestTag(image string) bool {
	if strings.HasSuffix(image, ":latest") {
		return true
	}
	parts := strings.Split(image, "/")
	lastPart := parts[len(parts)-1]

	if !strings.Contains(lastPart, ":") && !strings.Contains(lastPart, "@") {
		return true
	}
	return false
}
