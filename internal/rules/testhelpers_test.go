package rules

import (
	"context"
	"testing"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
)

type obj = map[string]interface{}
type list = []interface{}

// podRes wraps a pod spec in a Pod resource living in a non-default namespace.
func podRes(spec obj) domain.Resource {
	return domain.Resource{Kind: "Pod", Name: "web", Namespace: "apps", PodSpec: spec}
}

// ctr builds a container named "app" with a pinned image plus extra fields.
func ctr(fields obj) obj {
	c := obj{"name": "app", "image": "nginx:1.27"}
	for k, v := range fields {
		c[k] = v
	}
	return c
}

// containers builds a pod spec holding the given containers.
func containers(cs ...obj) obj {
	l := list{}
	for _, c := range cs {
		l = append(l, c)
	}
	return obj{"containers": l}
}

// assertCount evaluates a rule and checks the number of violations.
func assertCount(t *testing.T, r Rule, res domain.Resource, want int) {
	t.Helper()
	got, err := r.Evaluate(context.Background(), res)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != want {
		t.Fatalf("%s: got %d violations, want %d: %+v", r.ID(), len(got), want, got)
	}
	for _, v := range got {
		if v.RuleID != r.ID() || v.Message == "" {
			t.Fatalf("%s: malformed violation %+v", r.ID(), v)
		}
	}
}
