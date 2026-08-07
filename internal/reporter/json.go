package reporter

import (
	"encoding/json"
	"io"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
)

// JSONReporter formats scan results into indented JSON.
type JSONReporter struct{}

func (jr *JSONReporter) Render(report *domain.Report, w io.Writer) error {
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	return encoder.Encode(report)
}
