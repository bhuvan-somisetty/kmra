package reporter

import (
	"encoding/json"
	"io"
	"sort"
	"strings"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
)

// SARIFReporter generates OASIS Static Analysis Results Interchange Format (SARIF v2.1.0) reports.
type SARIFReporter struct{}

type sarifReport struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string                 `json:"id"`
	Name             string                 `json:"name"`
	ShortDescription sarifMultiformatText   `json:"shortDescription"`
	FullDescription  sarifMultiformatText   `json:"fullDescription"`
	HelpURI          string                 `json:"helpUri"`
	Properties       map[string]interface{} `json:"properties"`
}

type sarifMultiformatText struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID              string               `json:"ruleId"`
	Level               string               `json:"level"`
	Message             sarifMultiformatText `json:"message"`
	Locations           []sarifLocation      `json:"locations"`
	PartialFingerprints map[string]string    `json:"partialFingerprints,omitempty"`
	dropLocationsTag    []sarifLocation      `json:"locations"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           *sarifRegion          `json:"region,omitempty"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

// securitySeverity maps kmra severities to the CVSS-like scores GitHub code scanning expects.
func securitySeverity(s domain.Severity) string {
	switch s {
	case domain.SeverityCritical:
		return "9.5"
	case domain.SeverityHigh:
		return "7.5"
	case domain.SeverityMedium:
		return "5.0"
	default:
		return "2.0"
	}
}

// region returns a SARIF region for a known line, or nil when the line is unknown.
func region(line int) *sarifRegion {
	if line <= 0 {
		return nil
	}
	return &sarifRegion{StartLine: line}
}

func (sr *SARIFReporter) Render(report *domain.Report, w io.Writer) error {
	ruleMap := make(map[string]sarifRule)
	var results []sarifResult

	for _, v := range report.Violations {
		if _, exists := ruleMap[v.RuleID]; !exists {
			ruleMap[v.RuleID] = sarifRule{
				ID:   v.RuleID,
				Name: v.RuleName,
				ShortDescription: sarifMultiformatText{
					Text: v.RuleName,
				},
				FullDescription: sarifMultiformatText{
					Text: v.Message,
				},
				HelpURI: v.K8sDocURL,
				Properties: map[string]interface{}{
					"category":          string(v.Category),
					"remediation":       v.Remediation,
					"cisBenchmark":      v.CISBenchmark,
					"security-severity": securitySeverity(v.Severity),
					"tags":              []string{"security", "kubernetes"},
				},
			}
		}

		level := "warning"
		if v.Severity == domain.SeverityCritical || v.Severity == domain.SeverityHigh {
			level = "error"
		} else if v.Severity == domain.SeverityLow {
			level = "note"
		}

		filePath := v.FilePath
		if filePath == "" {
			filePath = report.Target
		}

		results = append(results, sarifResult{
			RuleID:              v.RuleID,
			Level:               level,
			PartialFingerprints: map[string]string{"kmra/v1": v.Fingerprint},
			Message: sarifMultiformatText{
				Text: v.Message,
			},
			Locations: []sarifLocation{
				{
					PhysicalLocation: sarifPhysicalLocation{
						ArtifactLocation: sarifArtifactLocation{
							URI: filePath,
						},
						Region: region(v.Line),
					},
				},
			},
		})
	}

	rules := make([]sarifRule, 0, len(ruleMap))
	for _, r := range ruleMap {
		rules = append(rules, r)
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].ID < rules[j].ID })

	toolVersion := strings.TrimPrefix(report.ToolVersion, "v")
	if toolVersion == "" {
		toolVersion = "dev"
	}

	output := sarifReport{
		Schema:  "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifDriver{
						Name:           "kmra",
						Version:        toolVersion,
						InformationURI: "https://github.com/bhuvan-somisetty/kmra",
						Rules:          rules,
					},
				},
				Results: results,
			},
		},
	}

	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	return encoder.Encode(output)
}
