package reporter

import (
	"io"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
)

// Reporter defines the interface for rendering scan reports to an output destination.
type Reporter interface {
	Render(report *domain.Report, w io.Writer) error
}

// Formats lists every output format accepted by GetReporter.
var Formats = []string{"terminal", "json", "html", "sarif", "markdown", "junit", "csv"}

// IsFormat reports whether name is a supported output format.
func IsFormat(name string) bool {
	if name == "md" {
		return true
	}
	for _, f := range Formats {
		if f == name {
			return true
		}
	}
	return false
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
