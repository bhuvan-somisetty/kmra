package parser

import (
	"bytes"
	"fmt"
	"io"
	"os"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
	"gopkg.in/yaml.v3"
)

// Parser streams and unmarshals multi-document Kubernetes YAML content.
// It normalizes disparate workload kinds (Pods, Deployments, CronJobs) into a unified domain.Resource
// representation so security rules can evaluate container specs uniformly regardless of parent controller type.
type Parser struct{}

// NewParser constructs a new Parser instance.
func NewParser() *Parser {
	return &Parser{}
}

// ParseFile reads a YAML manifest file from disk and parses all contained documents.
func (p *Parser) ParseFile(filePath string) ([]domain.Resource, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("failed to read file %s: %w", filePath, err)
	}

	resources, err := p.ParseBytes(data, filePath)
	if err != nil {
		return nil, fmt.Errorf("failed to parse file %s: %w", filePath, err)
	}

	return resources, nil
}

// ParseReader parses manifests from any reader, for example os.Stdin.
func (p *Parser) ParseReader(r io.Reader, name string) ([]domain.Resource, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("failed to read %s: %w", name, err)
	}
	return p.ParseBytes(data, name)
}

// ParseBytes parses a raw byte stream of multi-document YAML content.
// It iterates through YAML document stream separators (---) using yaml.NewDecoder,
// skipping empty or non-Kubernetes YAML blocks gracefully.
func (p *Parser) ParseBytes(data []byte, filePath string) ([]domain.Resource, error) {
	var resources []domain.Resource

	decoder := yaml.NewDecoder(bytes.NewReader(data))
	for {
		var doc yaml.Node
		err := decoder.Decode(&doc)
		if err != nil {
			if err == io.EOF {
				break
			}
			// A syntax error stops the decoder; return what was parsed so far.
			break
		}

		var node map[string]interface{}
		if err := doc.Decode(&node); err != nil || len(node) == 0 {
			// Skip malformed or empty documents in multi-doc YAML streams to remain resilient during bulk scans.
			continue
		}

		line := doc.Line
		if len(doc.Content) > 0 {
			line = doc.Content[0].Line
		}

		for _, res := range p.expand(node, filePath) {
			res.Line = line
			resources = append(resources, res)
		}
	}

	return resources, nil
}

// expand turns one decoded document into resources. A `kind: List` (as printed by
// `kubectl get -o yaml`) is flattened into its items.
func (p *Parser) expand(node map[string]interface{}, filePath string) []domain.Resource {
	if kind, _ := node["kind"].(string); kind == "List" {
		items, _ := node["items"].([]interface{})
		out := make([]domain.Resource, 0, len(items))
		for _, it := range items {
			if m, ok := it.(map[string]interface{}); ok {
				if res, ok := p.ConvertNodeToResource(m, filePath); ok {
					out = append(out, res)
				}
			}
		}
		return out
	}
	if res, ok := p.ConvertNodeToResource(node, filePath); ok {
		return []domain.Resource{res}
	}
	return nil
}

// ConvertNodeToResource converts an unmarshaled YAML map into a domain.Resource.
// It extracts the embedded PodSpec based on controller type (Deployment -> spec.template.spec,
// CronJob -> spec.jobTemplate.spec.template.spec) so rules evaluate pod security context consistently.
func (p *Parser) ConvertNodeToResource(node map[string]interface{}, filePath string) (domain.Resource, bool) {
	apiVersion, _ := node["apiVersion"].(string)
	kind, _ := node["kind"].(string)

	if kind == "" {
		return domain.Resource{}, false
	}

	meta, _ := node["metadata"].(map[string]interface{})
	name := ""
	namespace := "default"
	if clusterScoped[kind] {
		namespace = ""
	}
	if meta != nil {
		if n, ok := meta["name"].(string); ok {
			name = n
		}
		if ns, ok := meta["namespace"].(string); ok && ns != "" {
			namespace = ns
		}
	}

	var labels, annotations map[string]string
	if meta != nil {
		labels = toStringMap(meta["labels"])
		annotations = toStringMap(meta["annotations"])
	}

	spec, _ := node["spec"].(map[string]interface{})
	podSpec := extractPodSpec(kind, spec)

	res := domain.Resource{
		APIVersion:  apiVersion,
		Kind:        kind,
		Name:        name,
		Namespace:   namespace,
		FilePath:    filePath,
		Spec:        spec,
		PodSpec:     podSpec,
		Object:      node,
		Labels:      labels,
		Annotations: annotations,
	}

	return res, true
}

// clusterScoped lists common kinds that have no namespace, so they are not reported as "default".
var clusterScoped = map[string]bool{
	"Namespace": true, "Node": true, "PersistentVolume": true, "StorageClass": true,
	"ClusterRole": true, "ClusterRoleBinding": true, "CustomResourceDefinition": true,
	"PriorityClass": true, "IngressClass": true, "ValidatingWebhookConfiguration": true,
	"MutatingWebhookConfiguration": true, "RuntimeClass": true,
}

// toStringMap converts a decoded YAML mapping into map[string]string, skipping non-string values.
func toStringMap(v interface{}) map[string]string {
	raw, ok := v.(map[string]interface{})
	if !ok || len(raw) == 0 {
		return nil
	}
	out := make(map[string]string, len(raw))
	for k, val := range raw {
		if s, ok := val.(string); ok {
			out[k] = s
		}
	}
	return out
}

func extractPodSpec(kind string, spec map[string]interface{}) map[string]interface{} {
	if spec == nil {
		return nil
	}

	switch kind {
	case "Pod":
		return spec
	case "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "ReplicationController", "Rollout":
		if tmpl, ok := spec["template"].(map[string]interface{}); ok {
			if tmplSpec, ok := tmpl["spec"].(map[string]interface{}); ok {
				return tmplSpec
			}
		}
	case "CronJob":
		if jobTmpl, ok := spec["jobTemplate"].(map[string]interface{}); ok {
			if jobSpec, ok := jobTmpl["spec"].(map[string]interface{}); ok {
				if tmpl, ok := jobSpec["template"].(map[string]interface{}); ok {
					if tmplSpec, ok := tmpl["spec"].(map[string]interface{}); ok {
						return tmplSpec
					}
				}
			}
		}
	}
	return nil
}
