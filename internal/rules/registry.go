package rules

import (
	"fmt"

	"github.com/bhuvan-somisetty/kmra/internal/config"
	"github.com/bhuvan-somisetty/kmra/internal/domain"
)

// Registry manages registered security inspection rules.
type Registry struct {
	rules map[string]Rule
}

// NewDefaultRegistry initializes a registry populated with all standard rules.
func NewDefaultRegistry() *Registry {
	reg := &Registry{
		rules: make(map[string]Rule),
	}

	reg.Register(&PrivilegedContainerRule{})
	reg.Register(&RunAsRootRule{})
	reg.Register(&LatestTagRule{})
	reg.Register(&HostNamespacesRule{})
	reg.Register(&HostPathRule{})
	reg.Register(&DangerousCapabilitiesRule{})
	reg.Register(&MissingProbesRule{})
	reg.Register(&ResourceLimitsRule{})
	reg.Register(&ReadOnlyRootFSRule{})
	reg.Register(&PrivilegeEscalationRule{})
	reg.Register(&MissingSecurityContextRule{})

	return reg
}

// Register adds a new rule to the registry.
func (r *Registry) Register(rule Rule) {
	r.rules[rule.ID()] = rule
}

// Get retrieves a rule by ID.
func (r *Registry) Get(id string) (Rule, bool) {
	rule, exists := r.rules[id]
	return rule, exists
}

// All returns a slice of all registered rules.
func (r *Registry) All() []Rule {
	list := make([]Rule, 0, len(r.rules))
	for _, rule := range r.rules {
		list = append(list, rule)
	}
	return list
}

// FilteredRules returns rules enabled by configuration, filtering out ignored rules or those below threshold.
func (r *Registry) FilteredRules(cfg *domain.Config) []Rule {
	if cfg == nil {
		cfg = config.DefaultConfig()
	}

	severityLevels := map[domain.Severity]int{
		domain.SeverityLow:      1,
		domain.SeverityMedium:   2,
		domain.SeverityHigh:     3,
		domain.SeverityCritical: 4,
	}

	thresholdLevel := severityLevels[cfg.SeverityThreshold]
	if thresholdLevel == 0 {
		thresholdLevel = 1
	}

	filtered := make([]Rule, 0)
	for _, rule := range r.rules {
		if cfg.IsRuleIgnored(rule.ID()) {
			continue
		}

		ruleSevLevel := severityLevels[rule.Severity()]
		if ruleSevLevel < thresholdLevel {
			continue
		}

		filtered = append(filtered, rule)
	}
	return filtered
}

// PrintRuleSummary displays registered rule information.
func (r *Registry) PrintRuleSummary() {
	for _, rule := range r.All() {
		fmt.Printf("[%s] %s (%s) - %s\n", rule.ID(), rule.Name(), rule.Severity(), rule.Category())
	}
}
