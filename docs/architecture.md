# kmra Technical Architecture & Design Document

`kmra` (KubeManifest Risk Analyzer) is built using **Clean Architecture** principles in Go. It cleanly decouples input manifest providers, parser processing, concurrency worker scheduling, security rule evaluation, and output report rendering.

---

## High-Level Architecture Diagram

```
                                  ┌────────────────────────────────┐
                                  │            Cobra CLI           │
                                  │           (cmd/kmra)           │
                                  └───────────────┬────────────────┘
                                                  │
                                   ┌──────────────┴──────────────┐
                                   ▼                             ▼
                    ┌────────────────────────────┐  ┌────────────────────────────┐
                    │    SDK Layer (pkg/analyzer)│  │   Config Loader (config/)  │
                    └──────────────┬─────────────┘  └─────────────┬──────────────┘
                                   │                              │
                                   └──────────────┬───────────────┘
                                                  ▼
                                    ┌───────────────────────────┐
                                    │      Engine (engine/)     │
                                    │  - Worker Pool Concurrency│
                                    │  - Context Cancellation   │
                                    │  - Security Scoring       │
                                    └─────────────┬─────────────┘
                                                  │
      ┌───────────────────────┬───────────────────┼───────────────────┬───────────────────────┐
      ▼                       ▼                   ▼                   ▼                       ▼
┌───────────┐           ┌───────────┐       ┌───────────┐       ┌───────────┐           ┌───────────┐
│ File Provider         │ Cluster   │       │ Helm      │       │ Kustomize │           │ Rules     │
│ (parser/) │           │ Provider  │       │ Provider  │       │ Provider  │           │ Engine    │
└───────────┘           └───────────┘       └───────────┘       └───────────┘           └───────────┘
```

---

## Core Components

### 1. Providers (`internal/provider/`)
Abstracts input sources into standard `domain.Resource` objects:
- **FileProvider**: Recursively traverses filesystem directories parsing multi-doc YAML files.
- **ClusterProvider**: Uses `k8s.io/client-go` to dynamically query active pods, deployments, statefulsets, daemonsets, jobs, and cronjobs.
- **HelmProvider**: Executes in-memory or CLI `helm template` dry-run rendering.
- **KustomizeProvider**: Resolves `kustomization.yaml` overlays into unmarshaled resources.

### 2. Parser (`internal/parser/`)
Utilizes `gopkg.in/yaml.v3` to stream and unmarshal multi-document Kubernetes YAML streams, extracting metadata and PodTemplateSpecs for workload controllers.

### 3. Worker Pool Scanner Engine (`internal/engine/`)
Dispatches unmarshaled resources onto Go channels read by a pool of worker goroutines (`cfg.Workers`).
- Implements `context.Context` timeout and cancellation propagation.
- Guarantees zero goroutine leaks on worker shutdown.
- Computes aggregate 0–100 security scores and letter grades.

### 4. Rule Engine & Registry (`internal/rules/`)
Contains decoupled, interface-driven security inspection rules implementing `Rule`. Enables thread-safe registration and runtime filtering based on ignore flags or severity thresholds.

### 5. Reporters (`internal/reporter/`)
Formatters implementing `Reporter`:
- **Terminal**: ANSI-colored tabular summary cards.
- **SARIF**: OASIS SARIF v2.1.0 schema for GitHub Security Code Scanning.
- **HTML**: Self-contained web dashboard.
- **JSON**: Machine-readable output.
