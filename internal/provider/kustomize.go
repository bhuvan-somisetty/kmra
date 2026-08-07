package provider

import (
	"fmt"
	"os/exec"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
	"github.com/bhuvan-somisetty/kmra/internal/parser"
)

// KustomizeProvider renders Kustomize overlay directories into Kubernetes manifests for security evaluation.
type KustomizeProvider struct {
	parser *parser.Parser
}

// NewKustomizeProvider creates a new KustomizeProvider instance.
func NewKustomizeProvider() *KustomizeProvider {
	return &KustomizeProvider{
		parser: parser.NewParser(),
	}
}

// RenderAndParse executes `kustomize build` or `kubectl kustomize` on overlayPath and parses resultant manifests.
func (kp *KustomizeProvider) RenderAndParse(overlayPath string) ([]domain.Resource, error) {
	cmd := exec.Command("kustomize", "build", overlayPath)
	output, err := cmd.Output()
	if err != nil {
		// Fallback to kubectl kustomize
		cmd = exec.Command("kubectl", "kustomize", overlayPath)
		output, err = cmd.Output()
		if err != nil {
			return nil, fmt.Errorf("failed executing kustomize build on '%s': %w. Ensure kustomize or kubectl CLI is installed", overlayPath, err)
		}
	}

	resources, err := kp.parser.ParseBytes(output, fmt.Sprintf("kustomize://%s", overlayPath))
	if err != nil {
		return nil, fmt.Errorf("failed parsing rendered kustomize output: %w", err)
	}

	return resources, nil
}
