package parser

import (
	"testing"
)

func TestParser_ParseBytes(t *testing.T) {
	yamlInput := `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: nginx-deployment
  namespace: prod
spec:
  replicas: 3
  template:
    spec:
      containers:
      - name: nginx
        image: nginx:1.21.0
---
apiVersion: v1
kind: Pod
metadata:
  name: secure-pod
spec:
  containers:
  - name: app
    image: app:v1.0.0
`

	p := NewParser()
	resources, err := p.ParseBytes([]byte(yamlInput), "test.yaml")
	if err != nil {
		t.Fatalf("unexpected error parsing bytes: %v", err)
	}

	if len(resources) != 2 {
		t.Fatalf("expected 2 resources, got %d", len(resources))
	}

	if resources[0].Kind != "Deployment" || resources[0].Name != "nginx-deployment" {
		t.Errorf("unexpected first resource: %+v", resources[0])
	}

	if resources[1].Kind != "Pod" || resources[1].Name != "secure-pod" {
		t.Errorf("unexpected second resource: %+v", resources[1])
	}

	if len(resources[0].PodSpec) == 0 {
		t.Errorf("expected podSpec for Deployment to be populated")
	}
}
