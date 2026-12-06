# Guide to Writing Custom Security Rules in kmra

All security inspection rules in `kmra` implement the `rules.Rule` interface defined in `internal/rules/rule.go`.

---

## The Rule Interface

```go
type Rule interface {
    ID() string
    Name() string
    Description() string
    Severity() domain.Severity
    Category() domain.Category
    Remediation() string
    Reference() string
    K8sDocURL() string
    CISBenchmark() string

    Evaluate(ctx context.Context, res domain.Resource) ([]domain.Violation, error)
}
```

---

## Step-by-Step Tutorial: Implementing a New Rule

### 1. Create a New Rule File
Create `internal/rules/read_only_mounts.go`:

```go
package rules

import (
    "context"
    "fmt"
    "github.com/bhuvan-somisetty/kmra/internal/domain"
)

type ReadOnlyMountsRule struct{}

func (r *ReadOnlyMountsRule) ID() string           { return "KS-012" }
func (r *ReadOnlyMountsRule) Name() string         { return "Enforce Read-Only Volume Mounts" }
func (r *ReadOnlyMountsRule) Description() string  { return "Volume mounts should be read-only unless write access is explicitly required." }
func (r *ReadOnlyMountsRule) Severity() domain.Severity { return domain.SeverityLow }
func (r *ReadOnlyMountsRule) Category() domain.Category { return domain.CategoryStorageSecurity }
func (r *ReadOnlyMountsRule) Remediation() string { return "Set `readOnly: true` on volumeMounts." }
func (r *ReadOnlyMountsRule) Reference() string   { return "https://kubernetes.io/docs/concepts/storage/volumes/" }
func (r *ReadOnlyMountsRule) K8sDocURL() string   { return "https://kubernetes.io/docs/tasks/configure-pod-container/configure-volume-storage/" }
func (r *ReadOnlyMountsRule) CISBenchmark() string { return "CIS Kubernetes Benchmark v1.23 - 5.2.14" }

func (r *ReadOnlyMountsRule) Evaluate(ctx context.Context, res domain.Resource) ([]domain.Violation, error) {
    var violations []domain.Violation
    // Implementation logic here...
    return violations, nil
}
```

### 2. Register Rule in `internal/rules/registry.go`
```go
func NewDefaultRegistry() *Registry {
    reg := &Registry{rules: make(map[string]Rule)}
    // ...
    reg.Register(&ReadOnlyMountsRule{})
    return reg
}
```


## Helpers and tests for new rules

`internal/rules/helpers.go` holds small readers for decoded YAML: `asMap`, `asSlice`, `toInt`, `containsString`,
`containerName` and `seccompType`. `extractContainers` returns regular, init and ephemeral containers.
Rules that look outside the pod spec (RBAC, Ingress, Services) read `res.Spec` or the full document in `res.Object`.

Tests use the helpers in `internal/rules/testhelpers_test.go`:

```go
func TestHostPortRule(t *testing.T) {
	bad := ctr(obj{"ports": list{obj{"containerPort": 80, "hostPort": 8080}}})
	assertCount(t, &HostPortRule{}, podRes(containers(bad)), 1)
}
```

Every new rule needs one positive and one negative case, a row in `docs/rules.md` and a `reg.Register` line in `registry.go`.
