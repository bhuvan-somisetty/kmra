package engine

import (
	"context"
	"fmt"
	"testing"

	"github.com/bhuvan-somisetty/kmra/internal/config"
	"github.com/bhuvan-somisetty/kmra/internal/domain"
	"github.com/bhuvan-somisetty/kmra/internal/rules"
)

func BenchmarkEngine_ScanResources(b *testing.B) {
	eng := NewEngine(rules.NewDefaultRegistry())
	cfg := config.DefaultConfig()
	cfg.Workers = 8

	// Construct 100 sample resources
	resources := make([]domain.Resource, 100)
	for i := 0; i < 100; i++ {
		resources[i] = domain.Resource{
			Name:      fmt.Sprintf("pod-%d", i),
			Kind:      "Pod",
			Namespace: "default",
			PodSpec: map[string]interface{}{
				"containers": []interface{}{
					map[string]interface{}{
						"name":  "app",
						"image": "nginx:latest",
						"securityContext": map[string]interface{}{
							"privileged": (i%2 == 0),
						},
					},
				},
			},
		}
	}

	ctx := context.Background()
	b.ResetTimer()
	b.ReportAllocs()

	for i := 0; i < b.N; i++ {
		_, _ = eng.ScanResources(ctx, "bench-target", resources, nil, cfg)
	}
}
