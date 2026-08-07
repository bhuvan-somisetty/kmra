# 🛡️ KubeManifest Risk Analyzer (`kmra`)

[![CI Pipeline](https://github.com/bhuvan-somisetty/kmra/actions/workflows/ci.yaml/badge.svg)](https://github.com/bhuvan-somisetty/kmra/actions)
[![Go Version](https://img.shields.io/badge/Go-1.22+-00ADD8?style=flat&logo=go)](https://golang.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![CNCF Ecosystem](https://img.shields.io/badge/CNCF-Kubescape%20Ecosystem-blue)](https://kubescape.io)

`kmra` (**KubeManifest Risk Analyzer**) is a production-quality, concurrent static and runtime Kubernetes security risk analyzer written in idiomatic Go. Designed as an open-source contribution portfolio project aligned with the **Kubescape / CNCF (Cloud Native Computing Foundation)** ecosystem, `kmra` detects security misconfigurations, privilege escalation vectors, dangerous capabilities, and best-practice violations before deployment.

`kmra` seamlessly scans local YAML manifests, live Kubernetes clusters via `client-go`, Helm charts, and Kustomize overlays, delivering machine-readable **SARIF** (GitHub Code Scanning), **HTML dashboards**, **JSON**, and ANSI colorized terminal reports.

---

## 📐 Architecture & System Overview

```
                                  ┌────────────────────────────────┐
                                  │          Cobra CLI             │
                                  │         (cmd/kmra)             │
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

## ✨ Key Features

- 🚀 **Multi-Source Target Scanning**:
  - **Local YAML Manifests**: Recursive scanning of single or multi-doc YAML files.
  - **Live Kubernetes Clusters**: Scans active workloads directly via `k8s.io/client-go`.
  - **Helm Charts**: Dry-run template rendering and security rule analysis.
  - **Kustomize Overlays**: Resolves `kustomization.yaml` overlays into evaluated manifests.
- ⚡ **High Concurrency & Goroutine Safety**:
  - Worker pool concurrency architecture using goroutines, channels, and `sync.WaitGroup`.
  - Graceful signal handling (`os.Interrupt`, `SIGTERM`) and `context.Context` cancellation with **zero goroutine leaks**.
- 📊 **Security Scoring Engine**:
  - Computes an aggregate **0–100 Security Rating Score** and letter grade (`A+`, `A`, `B`, `C`, `D`, `F`) based on weighted violation severities.
- 🛡️ **11 Production Security Rules**:
  - Mapped directly to **CIS Kubernetes Benchmarks** and **Pod Security Standards (Restricted/Baseline)**.
- 📄 **Multi-Format Exporters**:
  - **SARIF**: Full OASIS SARIF v2.1.0 compliance for GitHub Code Scanning alerts.
  - **HTML**: Self-contained visual security dashboard with CSS styling.
  - **Terminal**: ANSI-colorized tabular view with summary cards.
  - **JSON**: Structured machine-readable pipeline output.
- 🔧 **Developer Tooling**:
  - GoReleaser, Docker multi-stage build, `.golangci.yaml`, `.devcontainer`, `.pre-commit-config.yaml`, and Makefile.

---

## 🔒 Security Inspection Rules Matrix

| Rule ID | Name | Severity | Category | CIS Benchmark |
| :--- | :--- | :--- | :--- | :--- |
| **`KS-001`** | Privileged Container Execution | **CRITICAL** | Workload Security | CIS K8s v1.23 - 5.2.1 |
| **`KS-002`** | Container Running as Root | **HIGH** | Workload Security | CIS K8s v1.23 - 5.2.6 |
| **`KS-003`** | Use of Mutable Image Tag (`:latest`) | **MEDIUM** | Workload Security | CIS K8s v1.23 - 5.2.10 |
| **`KS-004`** | Host Namespace Sharing (`hostNetwork`/`PID`/`IPC`) | **HIGH** | Network Security | CIS K8s v1.23 - 5.2.2 |
| **`KS-005`** | HostPath Volume Mount | **HIGH** | Storage Security | CIS K8s v1.23 - 5.2.3 |
| **`KS-006`** | Dangerous Linux Capabilities (`SYS_ADMIN`, `NET_ADMIN`) | **HIGH** | Access Control | CIS K8s v1.23 - 5.2.7 |
| **`KS-007`** | Missing Health Probes (`liveness`/`readiness`) | **MEDIUM** | Resource Management | K8s Best Practice |
| **`KS-008`** | Missing Resource Limits/Requests | **MEDIUM** | Resource Management | CIS K8s v1.23 - 5.2.13 |
| **`KS-009`** | Writable Root Filesystem | **MEDIUM** | Workload Security | CIS K8s v1.23 - 5.2.8 |
| **`KS-010`** | Allow Privilege Escalation Enabled | **HIGH** | Workload Security | CIS K8s v1.23 - 5.2.5 |
| **`KS-011`** | Missing Security Context Definition | **MEDIUM** | Workload Security | CIS K8s v1.23 - 5.2.4 |

---

## ⚡ Performance Benchmarks

Executed on an 8-core workstation scanning synthetic Kubernetes manifests:

```bash
$ kmra benchmark --count 1000
⚡ Running kmra benchmark with 1000 synthetic manifests...
✅ Benchmark Completed!
   Total Scanned:     1000 manifests
   Total Duration:    42.15 ms
   Throughput:        23,724.79 manifests/sec
   Worker Goroutines: 8
```

---

## 🚀 Quick Start & Installation

### Option 1: Install via Script
```bash
curl -sSL https://raw.githubusercontent.com/bhuvan-somisetty/kmra/main/scripts/install.sh | bash
```

### Option 2: Build from Source
```bash
git clone https://github.com/bhuvan-somisetty/kmra.git
cd kmra
make build
./bin/kmra version
```

### Option 3: Docker
```bash
docker run --rm -v $(pwd):/work -w /work bhuvan-somisetty/kmra:latest scan -p ./examples/manifests
```

---

## 💡 Usage Examples

### 1. Scan Local Manifest Directory
```bash
kmra scan -p ./examples/manifests
```

### 2. Export GitHub Security SARIF Report
```bash
kmra scan -p ./examples/manifests -o sarif -f kmra-results.sarif
```

### 3. Generate Visual HTML Dashboard
```bash
kmra scan -p ./examples/manifests -o html -f report.html
```

### 4. Scan Live Kubernetes Cluster
```bash
kmra scan cluster --namespace production --context minikube
```

### 5. Scan Helm Chart
```bash
kmra scan helm ./examples/helm/sample-app
```

### 6. Scan Kustomize Overlay
```bash
kmra scan kustomize ./examples/kustomize/overlays/prod
```

### 7. List All Registered Security Rules
```bash
kmra rules
```

---

## ⚙️ Configuration (`.kmra.yaml`)

Custom configurations can be supplied via `.kmra.yaml`:

```yaml
ignoredRules:
  - KS-007

excludedNamespaces:
  - kube-system
  - kube-public

severityThreshold: LOW
workers: 8

customWeights:
  KS-001: 30
```

---

## 🤝 Contributing

Contributions are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) and adhere to our DCO sign-off guidelines:

```text
Signed-off-by: bhuvan-somisetty <somisettybhuvan5@gmail.com>
```

---

## 📄 License

Distributed under the **MIT License**. See [`LICENSE`](LICENSE) for details.
