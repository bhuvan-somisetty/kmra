package rules

import (
	"context"
	"testing"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
)

func TestRules_TableDriven(t *testing.T) {
	tests := []struct {
		name           string
		rule           Rule
		resource       domain.Resource
		wantViolations int
	}{
		{
			name: "KS-001 Privileged Container Detected",
			rule: &PrivilegedContainerRule{},
			resource: domain.Resource{
				Name: "vulnerable-pod",
				Kind: "Pod",
				PodSpec: map[string]interface{}{
					"containers": []interface{}{
						map[string]interface{}{
							"name": "app",
							"securityContext": map[string]interface{}{
								"privileged": true,
							},
						},
					},
				},
			},
			wantViolations: 1,
		},
		{
			name: "KS-001 Secure Container No Violation",
			rule: &PrivilegedContainerRule{},
			resource: domain.Resource{
				Name: "secure-pod",
				Kind: "Pod",
				PodSpec: map[string]interface{}{
					"containers": []interface{}{
						map[string]interface{}{
							"name": "app",
							"securityContext": map[string]interface{}{
								"privileged": false,
							},
						},
					},
				},
			},
			wantViolations: 0,
		},
		{
			name: "KS-003 Mutable Image Tag Detected",
			rule: &LatestTagRule{},
			resource: domain.Resource{
				Name: "latest-pod",
				Kind: "Pod",
				PodSpec: map[string]interface{}{
					"containers": []interface{}{
						map[string]interface{}{
							"name":  "web",
							"image": "nginx:latest",
						},
					},
				},
			},
			wantViolations: 1,
		},
		{
			name: "KS-004 Host Namespaces Detected",
			rule: &HostNamespacesRule{},
			resource: domain.Resource{
				Name: "host-ns-pod",
				Kind: "Pod",
				PodSpec: map[string]interface{}{
					"hostNetwork": true,
					"hostPID":     true,
				},
			},
			wantViolations: 2,
		},
		{
			name: "KS-005 HostPath Mount Detected",
			rule: &HostPathRule{},
			resource: domain.Resource{
				Name: "host-path-pod",
				Kind: "Pod",
				PodSpec: map[string]interface{}{
					"volumes": []interface{}{
						map[string]interface{}{
							"name": "host-vol",
							"hostPath": map[string]interface{}{
								"path": "/var/run/docker.sock",
							},
						},
					},
				},
			},
			wantViolations: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.rule.Evaluate(context.Background(), tt.resource)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(got) != tt.wantViolations {
				t.Errorf("got %d violations, want %d", len(got), tt.wantViolations)
			}
		})
	}
}
