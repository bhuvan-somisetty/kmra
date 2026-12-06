package reporter

import (
	"bytes"
	"encoding/csv"
	"encoding/xml"
	"strings"
	"testing"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
)

func sample() *domain.Report {
	return &domain.Report{
		Target:  "manifests/",
		Summary: domain.ScanSummary{TotalViolations: 1, HighCount: 1, SecurityScore: 85, Grade: "A"},
		Violations: []domain.Violation{{
			RuleID: "KS-016", RuleName: "Plain-Text Secret", Severity: domain.SeverityHigh, Kind: "Deployment",
			ResourceName: "api", FilePath: "app.yaml", Line: 12, Message: "env | DB_PASSWORD", Fingerprint: "abc",
		}},
	}
}

func TestMarkdownReporter(t *testing.T) {
	var buf bytes.Buffer
	if err := (&MarkdownReporter{}).Render(sample(), &buf); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{"Score 85/100", "`app.yaml:12`", "env \\| DB_PASSWORD", "KS-016"} {
		if !strings.Contains(out, want) {
			t.Errorf("markdown missing %q\n%s", want, out)
		}
	}
}

func TestJUnitReporter(t *testing.T) {
	var buf bytes.Buffer
	if err := (&JUnitReporter{}).Render(sample(), &buf); err != nil {
		t.Fatal(err)
	}
	var parsed junitSuites
	if err := xml.Unmarshal(buf.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid XML: %v", err)
	}
	if parsed.Suites[0].Failures != 1 || parsed.Suites[0].Cases[0].Failure == nil {
		t.Fatalf("unexpected suite %+v", parsed.Suites[0])
	}
}

func TestCSVReporter(t *testing.T) {
	var buf bytes.Buffer
	if err := (&CSVReporter{}).Render(sample(), &buf); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&buf).ReadAll()
	if err != nil || len(rows) != 2 || rows[1][0] != "KS-016" || rows[1][7] != "12" {
		t.Fatalf("rows=%v err=%v", rows, err)
	}
}

func TestIsFormat(t *testing.T) {
	if !IsFormat("junit") || !IsFormat("md") || IsFormat("pdf") {
		t.Fatal("IsFormat is wrong")
	}
}
