package engine

import (
	"context"
	"testing"
	"time"

	"github.com/bhuvan-somisetty/kmra/internal/config"
	"github.com/bhuvan-somisetty/kmra/internal/domain"
	"github.com/bhuvan-somisetty/kmra/internal/rules"
)

func TestEngine_ScanResources(t *testing.T) {
	eng := NewEngine(rules.NewDefaultRegistry())

	resources := []domain.Resource{
		{
			Name:       "vulnerable-deployment",
			Kind:       "Deployment",
			Namespace:  "default",
			APIVersion: "apps/v1",
			PodSpec: map[string]interface{}{
				"containers": []interface{}{
					map[string]interface{}{
						"name":  "web",
						"image": "nginx:latest",
						"securityContext": map[string]interface{}{
							"privileged": true,
						},
					},
				},
			},
		},
	}

	report, err := eng.ScanResources(context.Background(), "test-target", resources, []string{"test.yaml"}, config.DefaultConfig())
	if err != nil {
		t.Fatalf("unexpected error scanning resources: %v", err)
	}

	if report.Summary.TotalViolations == 0 {
		t.Errorf("expected violations, got 0")
	}

	if report.Summary.CriticalCount == 0 {
		t.Errorf("expected privileged container critical violation")
	}
}

func TestEngine_ContextCancellation(t *testing.T) {
	eng := NewEngine(rules.NewDefaultRegistry())

	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Microsecond)
	defer cancel()

	resources := make([]domain.Resource, 100)
	for i := 0; i < 100; i++ {
		resources[i] = domain.Resource{
			Name: "pod",
			Kind: "Pod",
			PodSpec: map[string]interface{}{
				"containers": []interface{}{
					map[string]interface{}{"name": "app", "image": "nginx:latest"},
				},
			},
		}
	}

	_, err := eng.ScanResources(ctx, "cancel-target", resources, nil, config.DefaultConfig())
	if err != nil {
		t.Fatalf("scan failed unexpectedly with error: %v", err)
	}
}
