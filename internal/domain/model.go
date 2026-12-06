package domain

import (
	"fmt"
	"path/filepath"
	"strings"
	"time"
)

// Severity represents the impact level of a security risk rule or violation.
type Severity string

const (
	SeverityCritical Severity = "CRITICAL"
	SeverityHigh     Severity = "HIGH"
	SeverityMedium   Severity = "MEDIUM"
	SeverityLow      Severity = "LOW"
)

// Weight returns the numeric deduction weight for scoring.
func (s Severity) Weight() int {
	switch s {
	case SeverityCritical:
		return 25
	case SeverityHigh:
		return 15
	case SeverityMedium:
		return 8
	case SeverityLow:
		return 3
	default:
		return 5
	}
}

// Rank orders severities from LOW (1) to CRITICAL (4). Unknown values rank 0.
func (s Severity) Rank() int {
	switch s {
	case SeverityCritical:
		return 4
	case SeverityHigh:
		return 3
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 1
	default:
		return 0
	}
}

// ParseSeverity converts user input such as "high" into a Severity, rejecting unknown values.
func ParseSeverity(s string) (Severity, error) {
	sev := Severity(strings.ToUpper(strings.TrimSpace(s)))
	if sev.Rank() == 0 {
		return "", fmt.Errorf("invalid severity %q (want CRITICAL, HIGH, MEDIUM or LOW)", s)
	}
	return sev, nil
}

// Category organizes security rules into domain groups.
type Category string

const (
	CategoryWorkloadSecurity   Category = "Workload Security"
	CategoryAccessControl      Category = "Access Control"
	CategoryNetworkSecurity    Category = "Network Security"
	CategoryResourceManagement Category = "Resource Management"
	CategoryStorageSecurity    Category = "Storage Security"
)

// Resource represents an unmarshaled Kubernetes manifest object ready for evaluation.
type Resource struct {
	APIVersion string                 `json:"apiVersion" yaml:"apiVersion"`
	Kind       string                 `json:"kind" yaml:"kind"`
	Name       string                 `json:"name"`
	Namespace  string                 `json:"namespace"`
	FilePath   string                 `json:"filePath"`
	RawYAML    string                 `json:"rawYaml"`
	Spec       map[string]interface{} `json:"spec"`
	PodSpec    map[string]interface{} `json:"podSpec"`

	// Object is the full decoded document, used by rules that inspect fields outside spec (RBAC, Ingress).
	Object map[string]interface{} `json:"-"`
	// Line is the 1-based line where the document starts in its source file.
	Line int `json:"line,omitempty"`

	// Labels and Annotations are copied from metadata so rules and suppressions can read them.
	Labels      map[string]string `json:"labels,omitempty"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

// Violation represents a security risk or rule failure detected on a resource.
type Violation struct {
	RuleID       string   `json:"ruleId"`
	RuleName     string   `json:"ruleName"`
	Severity     Severity `json:"severity"`
	Category     Category `json:"category"`
	Message      string   `json:"message"`
	ResourceName string   `json:"resourceName"`
	Kind         string   `json:"kind"`
	Namespace    string   `json:"namespace"`
	FilePath     string   `json:"filePath"`
	Remediation  string   `json:"remediation"`
	Reference    string   `json:"reference"`
	K8sDocURL    string   `json:"k8sDocUrl"`
	CISBenchmark string   `json:"cisBenchmark"`
	Line         int      `json:"line,omitempty"`
	// Fingerprint identifies the same finding across scans (baselines, SARIF partialFingerprints).
	Fingerprint string `json:"fingerprint,omitempty"`
}

// ScanSummary contains aggregate metrics for a scan session.
type ScanSummary struct {
	TotalResources  scannedResourceCounts `json:"scannedResources"`
	TotalViolations int                   `json:"totalViolations"`
	CriticalCount   int                   `json:"criticalCount"`
	HighCount       int                   `json:"highCount"`
	MediumCount     int                   `json:"mediumCount"`
	LowCount        int                   `json:"lowCount"`
	SecurityScore   int                   `json:"securityScore"` // 0 - 100
	Grade           string                `json:"grade"`         // A+, A, B, C, D, F
	SuppressedCount int                   `json:"suppressedCount"`
}

type scannedResourceCounts struct {
	Total        int `json:"total"`
	Pods         int `json:"pods"`
	Deployments  int `json:"deployments"`
	StatefulSets int `json:"statefulSets"`
	DaemonSets   int `json:"daemonSets"`
	Jobs         int `json:"jobs"`
	CronJobs     int `json:"cronJobs"`
	Others       int `json:"others"`
}

// Report holds the complete results of a scanning execution.
type Report struct {
	Title        string      `json:"title"`
	Timestamp    time.Time   `json:"timestamp"`
	DurationMs   int64       `json:"durationMs"`
	Target       string      `json:"target"`
	Summary      ScanSummary `json:"summary"`
	Violations   []Violation `json:"violations"`
	ScannedFiles []string    `json:"scannedFiles"`
	ToolVersion  string      `json:"toolVersion,omitempty"`
}

// Config represents runtime configuration parameters for kmra scanner.
type Config struct {
	IgnoredRules       []string       `yaml:"ignoredRules" json:"ignoredRules"`
	ExcludedNamespaces []string       `yaml:"excludedNamespaces" json:"excludedNamespaces"`
	ExcludedFiles      []string       `yaml:"excludedFiles" json:"excludedFiles"`
	SeverityThreshold  Severity       `yaml:"severityThreshold" json:"severityThreshold"`
	Workers            int            `yaml:"workers" json:"workers"`
	CustomWeights      map[string]int `yaml:"customWeights" json:"customWeights"`
	OnlyRules          []string       `yaml:"onlyRules" json:"onlyRules"`
}

// IsPathExcluded checks if a given file matches any excluded pattern.
func (c *Config) IsPathExcluded(filePath string) bool {
	if c == nil {
		return false
	}
	base := filepath.Base(filePath)
	for _, pattern := range c.ExcludedFiles {
		matched, err := filepath.Match(pattern, base)
		if err == nil && matched {
			return true
		}
		if strings.Contains(filePath, pattern) {
			return true
		}
	}
	return false
}

// IsNamespaceExcluded checks if a Kubernetes namespace should be ignored.
func (c *Config) IsNamespaceExcluded(ns string) bool {
	if c == nil || ns == "" {
		return false
	}
	for _, excluded := range c.ExcludedNamespaces {
		if strings.EqualFold(ns, excluded) {
			return true
		}
	}
	return false
}

// IsRuleSelected reports whether a rule should run given onlyRules. An empty list selects every rule.
func (c *Config) IsRuleSelected(ruleID string) bool {
	if c == nil || len(c.OnlyRules) == 0 {
		return true
	}
	for _, id := range c.OnlyRules {
		if strings.EqualFold(id, ruleID) {
			return true
		}
	}
	return false
}

// IsRuleIgnored checks if a rule ID is configured in ignored rules.
func (c *Config) IsRuleIgnored(ruleID string) bool {
	if c == nil {
		return false
	}
	for _, id := range c.IgnoredRules {
		if strings.EqualFold(id, ruleID) {
			return true
		}
	}
	return false
}
