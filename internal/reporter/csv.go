package reporter

import (
	"encoding/csv"
	"io"
	"strconv"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
)

// CSVReporter writes one row per finding for spreadsheets and audit evidence.
type CSVReporter struct{}

func (cr *CSVReporter) Render(report *domain.Report, w io.Writer) error {
	cw := csv.NewWriter(w)
	header := []string{"rule_id", "severity", "category", "kind", "namespace", "resource", "file", "line", "message", "remediation", "cis_benchmark", "fingerprint"}
	if err := cw.Write(header); err != nil {
		return err
	}
	for _, v := range report.Violations {
		row := []string{v.RuleID, string(v.Severity), string(v.Category), v.Kind, v.Namespace, v.ResourceName, v.FilePath, strconv.Itoa(v.Line), v.Message, v.Remediation, v.CISBenchmark, v.Fingerprint}
		if err := cw.Write(row); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}
