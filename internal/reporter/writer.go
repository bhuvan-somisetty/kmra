package reporter

import (
	"io"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
)

// Reporter defines the interface for rendering scan reports to an output destination.
type Reporter interface {
	Render(report *domain.Report, w io.Writer) error
}

// GetReporter returns the matching Reporter strategy based on requested output format string.
func GetReporter(format string) Reporter {
	switch format {
	case "json":
		return &JSONReporter{}
	case "html":
		return &HTMLReporter{}
	case "sarif":
		return &SARIFReporter{}
	case "markdown", "md":
		return &MarkdownReporter{}
	case "junit":
		return &JUnitReporter{}
	case "csv":
		return &CSVReporter{}
	default:
		return &TerminalReporter{}
	}
}
