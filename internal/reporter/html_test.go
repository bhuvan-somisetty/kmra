package reporter

import (
	"bytes"
	"strings"
	"testing"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
)

func TestHTMLReporter(t *testing.T) {
	var buf bytes.Buffer
	if err := (&HTMLReporter{}).Render(sample(), &buf); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{`rel="icon"`, "KS-016", "app.yaml:12", `data-sev="HIGH"`, "stroke-dashoffset", "aria-live"} {
		if !strings.Contains(out, want) {
			t.Errorf("HTML missing %q", want)
		}
	}

	buf.Reset()
	if err := (&HTMLReporter{}).Render(&domain.Report{Target: "clean/", Summary: domain.ScanSummary{SecurityScore: 100, Grade: "A+"}}, &buf); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "No security findings.") {
		t.Error("empty state not rendered")
	}
}

func TestHTMLViewGauge(t *testing.T) {
	v := newHTMLView(&domain.Report{Summary: domain.ScanSummary{SecurityScore: 50}})
	if v.GaugeDash < 163 || v.GaugeDash > 164 || v.ScoreTone != "poor" {
		t.Fatalf("gauge %.2f tone %s", v.GaugeDash, v.ScoreTone)
	}
}
