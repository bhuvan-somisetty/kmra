package reporter

import (
	"encoding/xml"
	"fmt"
	"io"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
)

// JUnitReporter maps each rule to a test case so CI systems (GitLab, Jenkins, Azure) show findings as failures.
type JUnitReporter struct{}

type junitSuites struct {
	XMLName xml.Name     `xml:"testsuites"`
	Suites  []junitSuite `xml:"testsuite"`
}

type junitSuite struct {
	Name     string      `xml:"name,attr"`
	Tests    int         `xml:"tests,attr"`
	Failures int         `xml:"failures,attr"`
	Time     string      `xml:"time,attr"`
	Cases    []junitCase `xml:"testcase"`
}

type junitCase struct {
	Name      string        `xml:"name,attr"`
	ClassName string        `xml:"classname,attr"`
	Failure   *junitFailure `xml:"failure,omitempty"`
}

type junitFailure struct {
	Message string `xml:"message,attr"`
	Type    string `xml:"type,attr"`
	Body    string `xml:",chardata"`
}

func (jr *JUnitReporter) Render(report *domain.Report, w io.Writer) error {
	suite := junitSuite{Name: "kmra: " + report.Target, Time: fmt.Sprintf("%.3f", float64(report.DurationMs)/1000)}
	for _, v := range report.Violations {
		suite.Cases = append(suite.Cases, junitCase{
			Name:      fmt.Sprintf("%s %s/%s", v.RuleID, v.Kind, v.ResourceName),
			ClassName: v.FilePath,
			Failure: &junitFailure{
				Message: v.Message,
				Type:    string(v.Severity),
				Body:    fmt.Sprintf("%s\nRemediation: %s\nReference: %s", v.RuleName, v.Remediation, v.Reference),
			},
		})
	}
	if len(suite.Cases) == 0 {
		suite.Cases = append(suite.Cases, junitCase{Name: "no security findings", ClassName: report.Target})
	}
	suite.Tests = len(suite.Cases)
	suite.Failures = len(report.Violations)

	if _, err := io.WriteString(w, xml.Header); err != nil {
		return err
	}
	enc := xml.NewEncoder(w)
	enc.Indent("", "  ")
	if err := enc.Encode(junitSuites{Suites: []junitSuite{suite}}); err != nil {
		return err
	}
	_, err := io.WriteString(w, "\n")
	return err
}
