package provider

import (
	"fmt"
	"os/exec"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
	"github.com/bhuvan-somisetty/kmra/internal/parser"
)

// HelmProvider renders Helm charts into Kubernetes manifests for security evaluation.
type HelmProvider struct {
	parser *parser.Parser
}

// NewHelmProvider creates a new HelmProvider instance.
func NewHelmProvider() *HelmProvider {
	return &HelmProvider{
		parser: parser.NewParser(),
	}
}

// RenderAndParse executes `helm template` dry-run on chartPath and parses the rendered manifest stream.
func (hp *HelmProvider) RenderAndParse(chartPath string) ([]domain.Resource, error) {
	cmd := exec.Command("helm", "template", "kmra-release", chartPath)
	output, err := cmd.Output()
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			return nil, fmt.Errorf("helm template rendering failed: %s (stderr: %s)", err, string(exitErr.Stderr))
		}
		return nil, fmt.Errorf("failed to execute 'helm template': %w. Ensure helm CLI is installed", err)
	}

	resources, err := hp.parser.ParseBytes(output, fmt.Sprintf("helm://%s", chartPath))
	if err != nil {
		return nil, fmt.Errorf("failed parsing rendered helm template output: %w", err)
	}

	return resources, nil
}
