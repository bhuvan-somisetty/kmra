package analyzer

import (
	"context"
	"testing"

	"github.com/bhuvan-somisetty/kmra/internal/config"
)

func TestAnalyzer_ScanBytes(t *testing.T) {
	yamlData := []byte(`
apiVersion: apps/v1
kind: Deployment
metadata:
  name: sample-app
  namespace: test
spec:
  replicas: 1
  template:
    spec:
      containers:
      - name: web
        image: nginx:latest
`)

	az := New(config.DefaultConfig())
	report, err := az.ScanBytes(context.Background(), "test-bytes.yaml", yamlData)
	if err != nil {
		t.Fatalf("unexpected error scanning bytes: %v", err)
	}

	if report == nil {
		t.Fatal("expected report to be non-nil")
	}

	if report.Summary.TotalResources.Total != 1 {
		t.Errorf("expected 1 scanned resource, got %d", report.Summary.TotalResources.Total)
	}

	if report.Summary.TotalViolations == 0 {
		t.Errorf("expected violations for nginx:latest tag, got 0")
	}
}
