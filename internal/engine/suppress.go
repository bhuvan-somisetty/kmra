package engine

import (
	"strings"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
)

// SuppressAnnotation lets manifest authors silence rules on one resource, for example
// `kmra.io/ignore: "KS-003,KS-008"` or `kmra.io/ignore: all`.
const SuppressAnnotation = "kmra.io/ignore"

// IsSuppressed reports whether the resource's annotations silence the given rule.
func IsSuppressed(res domain.Resource, ruleID string) bool {
	value, ok := res.Annotations[SuppressAnnotation]
	if !ok {
		return false
	}
	for _, part := range strings.Split(value, ",") {
		part = strings.TrimSpace(part)
		if strings.EqualFold(part, "all") || strings.EqualFold(part, ruleID) {
			return true
		}
	}
	return false
}
