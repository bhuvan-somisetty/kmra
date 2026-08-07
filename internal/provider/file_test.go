package provider

import (
	"testing"

	"github.com/bhuvan-somisetty/kmra/internal/config"
)

func TestFileProvider_CollectManifests(t *testing.T) {
	fp := NewFileProvider()
	resources, scannedFiles, err := fp.CollectManifests("../../examples/manifests", config.DefaultConfig())
	if err != nil {
		t.Fatalf("unexpected error collecting manifests: %v", err)
	}

	if len(resources) == 0 {
		t.Errorf("expected resources from examples/manifests, got 0")
	}

	if len(scannedFiles) == 0 {
		t.Errorf("expected scanned files list to be non-empty")
	}
}
