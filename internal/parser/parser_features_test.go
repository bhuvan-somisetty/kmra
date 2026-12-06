package parser

import (
	"strings"
	"testing"
)

const twoDocs = `apiVersion: v1
kind: Pod
metadata:
  name: first
  labels:
    app: web
  annotations:
    kmra.io/ignore: KS-003
spec:
  containers:
    - name: app
      image: nginx:1.27
---
apiVersion: v1
kind: List
items:
  - apiVersion: apps/v1
    kind: Deployment
    metadata:
      name: from-list
    spec:
      template:
        spec:
          containers:
            - name: app
              image: nginx:1.27
  - apiVersion: v1
    kind: ReplicationController
    metadata:
      name: rc
    spec:
      template:
        spec:
          containers:
            - name: app
              image: nginx:1.27
`

func TestParserFeatures(t *testing.T) {
	res, err := NewParser().ParseReader(strings.NewReader(twoDocs), "stdin")
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 3 {
		t.Fatalf("got %d resources, want 3", len(res))
	}
	if res[0].Labels["app"] != "web" || res[0].Annotations["kmra.io/ignore"] != "KS-003" {
		t.Errorf("metadata not copied: %+v %+v", res[0].Labels, res[0].Annotations)
	}
	if res[0].Line != 1 || res[1].Line != 14 {
		t.Errorf("lines = %d, %d; want 1, 14", res[0].Line, res[1].Line)
	}
	if res[1].Name != "from-list" || res[1].PodSpec == nil {
		t.Errorf("List item not expanded: %+v", res[1])
	}
	if res[2].Kind != "ReplicationController" || res[2].PodSpec == nil {
		t.Errorf("ReplicationController pod spec missing")
	}
	if res[0].Object["kind"] != "Pod" {
		t.Errorf("Object not kept")
	}
}
