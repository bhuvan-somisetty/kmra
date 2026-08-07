package parser

import (
	"testing"
)

func BenchmarkParser_ParseBytes(b *testing.B) {
	sampleYAML := []byte(`
apiVersion: apps/v1
kind: Deployment
metadata:
  name: bench-deployment
  namespace: benchmark
spec:
  replicas: 5
  template:
    spec:
      containers:
      - name: web
        image: nginx:latest
        securityContext:
          privileged: true
      - name: redis
        image: redis:6-alpine
`)

	p := NewParser()
	b.ResetTimer()
	b.ReportAllocs()

	for i := 0; i < b.N; i++ {
		_, _ = p.ParseBytes(sampleYAML, "bench.yaml")
	}
}
