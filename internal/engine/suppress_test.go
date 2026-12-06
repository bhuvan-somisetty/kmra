package engine

import (
	"context"
	"testing"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
	"github.com/bhuvan-somisetty/kmra/internal/rules"
)

func TestIsSuppressed(t *testing.T) {
	res := domain.Resource{Annotations: map[string]string{SuppressAnnotation: "KS-003, ks-008"}}
	if !IsSuppressed(res, "KS-003") || !IsSuppressed(res, "KS-008") || IsSuppressed(res, "KS-001") {
		t.Fatal("list suppression is wrong")
	}
	all := domain.Resource{Annotations: map[string]string{SuppressAnnotation: "all"}}
	if !IsSuppressed(all, "KS-020") {
		t.Fatal("'all' should suppress every rule")
	}
}

func TestScanHonoursSuppression(t *testing.T) {
	pod := domain.Resource{
		Kind: "Pod", Name: "p", Namespace: "apps",
		Annotations: map[string]string{SuppressAnnotation: "all"},
		PodSpec: map[string]interface{}{"containers": []interface{}{
			map[string]interface{}{"name": "app", "image": "nginx", "securityContext": map[string]interface{}{"privileged": true}},
		}},
	}
	rep, err := NewEngine(rules.NewDefaultRegistry()).ScanResources(context.Background(), "t", []domain.Resource{pod}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Violations) != 0 || rep.Summary.SuppressedCount == 0 {
		t.Fatalf("got %d violations, %d suppressed", len(rep.Violations), rep.Summary.SuppressedCount)
	}
}
