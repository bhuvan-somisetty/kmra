<div align="center">

# 🛡️ KubeManifest Risk Analyzer (`kmra`)

**A High-Performance, Concurrent Static & Cluster Security Risk Analyzer for Kubernetes**

[![CI Pipeline](https://github.com/bhuvan-somisetty/kmra/actions/workflows/ci.yaml/badge.svg)](https://github.com/bhuvan-somisetty/kmra/actions)
[![Go Version](https://img.shields.io/badge/Go-1.22+-00ADD8?style=flat&logo=go)](https://golang.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![CNCF Alignment](https://img.shields.io/badge/CNCF-Kubescape%20Ecosystem-blue)](https://kubescape.io)
[![Go Report Card](https://goreportcard.com/badge/github.com/bhuvan-somisetty/kmra)](https://goreportcard.com/report/github.com/bhuvan-somisetty/kmra)

<p align="center">
  <a href="#-key-features">Key Features</a> •
  <a href="#-why-kmra">Why KMRA?</a> •
  <a href="#-architecture">Architecture</a> •
  <a href="#-installation">Installation</a> •
  <a href="#-quick-start">Quick Start</a> •
  <a href="#-reporting-formats">Reporting Formats</a> •
  <a href="#-benchmarks">Benchmarks</a> •
  <a href="#-roadmap">Roadmap</a>
</p>

</div>

---

## 📖 Overview

**KMRA** (**KubeManifest Risk Analyzer**) is a production-grade Kubernetes manifest security scanner written in idiomatic Go. Designed to complement tools in the **Kubescape / CNCF (Cloud Native Computing Foundation)** ecosystem, KMRA performs static security analysis on Kubernetes YAML manifests, live clusters via `client-go`, Helm charts, and Kustomize overlays.

KMRA evaluates workloads against **CIS Kubernetes Benchmarks** and **Pod Security Standards (Restricted/Baseline)**, computing an overall 0–100 security score and producing actionable reports in **OASIS SARIF**, **HTML**, **JSON**, and **Terminal ANSI** formats.

---

## ✨ Key Features

- 🚀 **Multi-Target Scanning**:
  - **Local Manifests**: Recursively scans single or multi-doc YAML files.
  - **Live Kubernetes Cluster**: Scans active cluster workloads directly via `k8s.io/client-go`.
  - **Helm Charts**: Renders templates in dry-run mode and evaluates resultant manifests.
  - **Kustomize Overlays**: Resolves `kustomization.yaml` overlays into evaluated workloads.
- ⚡ **Concurrent Worker Pool Engine**:
  - Distributes workload evaluation across configurable goroutine worker pools.
  - Context cancellation and signal handling (`SIGINT`, `SIGTERM`) with **zero goroutine leaks**.
- 🛡️ **Extensible Security Rules Engine**:
  - 11 built-in rules detecting root execution, privileged containers, hostPath volume mounts, dangerous capabilities (`CAP_SYS_ADMIN`), and missing resource limits.
- 📊 **Security Risk Scoring**:
  - Calculates a 0–100 risk rating score and letter grade (`A+` through `F`) based on weighted violation severities.
- 📄 **OASIS SARIF v2.1.0 Support**:
  - Native integration with GitHub Security & Code Scanning alerts tab.
- 🔧 **Enterprise & Developer Ready**:
  - Includes `Makefile`, `Dockerfile`, `.goreleaser.yaml`, `.golangci.yaml`, `.devcontainer`, `.pre-commit-config.yaml`, and exported Go SDK (`pkg/analyzer`).

---

## 💡 Why KMRA?

While vulnerability scanners focus on CVEs inside container images, **KMRA focuses explicitly on Kubernetes workload security configurations and deployment manifests**.

| Feature | KMRA | Generic Linters | Image Scanners |
| :--- | :---: | :---: | :---: |
| **Static Manifest Scanning** | ✅ | ✅ | ❌ |
| **Live Cluster Scanning (`client-go`)** | ✅ | ❌ | ❌ |
| **Helm & Kustomize Support** | ✅ | Partial | ❌ |
| **Native GitHub SARIF Output** | ✅ | ❌ | ✅ |
| **0–100 Security Risk Scoring** | ✅ | ❌ | ❌ |
| **Go Concurrency Worker Pools** | ✅ | ❌ | ❌ |

---

## 📐 Architecture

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

## 🔒 Security Rules Matrix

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

## 📦 Installation

### Build from Source
```bash
git clone https://github.com/bhuvan-somisetty/kmra.git
cd kmra
make build
./bin/kmra version
```

### Install Script
```bash
curl -sSL https://raw.githubusercontent.com/bhuvan-somisetty/kmra/main/scripts/install.sh | bash
```

### Docker
```bash
docker run --rm -v $(pwd):/work -w /work bhuvan-somisetty/kmra:latest scan -p ./examples/manifests
```

---

## ⚡ Quick Start & CLI Examples

### 1. Scan Local Manifest Directory
```bash
kmra scan -p ./examples/manifests
```

### 2. Export GitHub Code Scanning SARIF Report
```bash
kmra scan -p ./examples/manifests -o sarif -f kmra-results.sarif
```

### 3. Generate HTML Dashboard
```bash
kmra scan -p ./examples/manifests -o html -f report.html
```

### 4. Scan Live Kubernetes Cluster
```bash
kmra scan cluster --namespace production
```

### 5. Scan Helm Chart
```bash
kmra scan helm ./examples/helm/sample-app
```

### 6. Scan Kustomize Overlay
```bash
kmra scan kustomize ./examples/kustomize/overlays/prod
```

### 7. List Registered Rules
```bash
kmra rules
```

---

## 🖥️ Terminal Sample Output

```text
🛡️  KubeManifest Risk Analyzer (kmra) - Scan Report for ./examples/manifests
Scan Duration: 0 ms | Timestamp: 2026-08-07 08:36:06

+------------------------+-------------+
|         METRIC         |    VALUE    |
+------------------------+-------------+
| Scanned Resources      |           2 |
| Total Violations       |          14 |
| Critical Risks         |           1 |
| High Risks             |           7 |
| Medium Risks           |           6 |
| Low Risks              |           0 |
| Security Score (0-100) | 0 / 100 (F) |
+------------------------+-------------+

📋 Detailed Security Risks & Violations:
+---------+----------+----------------+------+---------------------+------------------------------------------+
| RULE ID | SEVERITY |    RESOURCE    | KIND |      CATEGORY       |                 MESSAGE                  |
+---------+----------+----------------+------+---------------------+------------------------------------------+
| KS-001  | CRITICAL | vulnerable-pod | Pod  | Workload Security   | Container 'web-app' is configured to run |
|         |          |                |      |                     | in privileged mode.                      |
| KS-002  | HIGH     | vulnerable-pod | Pod  | Workload Security   | Container 'web-app' does not enforce     |
|         |          |                |      |                     | runAsNonRoot: true.                      |
| KS-005  | HIGH     | vulnerable-pod | Pod  | Storage Security    | Volume 'docker-socket' mounts hostPath   |
|         |          |                |      |                     | '/var/run/docker.sock'.                  |
+---------+----------+----------------+------+---------------------+------------------------------------------+
```

---

## 📄 Output Formats

### JSON Output Sample (`-o json`)
```json
{
  "title": "KubeManifest Risk Analyzer Security Report",
  "summary": {
    "scannedResources": { "total": 2, "pods": 1, "deployments": 1 },
    "totalViolations": 14,
    "securityScore": 0,
    "grade": "F"
  }
}
```

### SARIF Output Sample (`-o sarif`)
```json
{
  "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
  "version": "2.1.0",
  "runs": [
    {
      "tool": { "driver": { "name": "kmra", "version": "1.0.0" } }
    }
  ]
}
```

---

## 📊 Benchmarks & Performance

Benchmark evaluations were measured using Go's built-in testing framework (`go test -bench=.`):

```bash
$ kmra benchmark --count 1000
⚡ Running kmra benchmark with 1000 synthetic manifests...
✅ Benchmark Completed!
   Total Scanned:     1000 manifests
   Total Duration:    9.74ms
   Throughput:        102,669 manifests/sec
   Worker Goroutines: 8
```

### Measurement Protocol
- **Environment**: AMD64 / 8-core CPU / Go 1.22.0.
- **Methodology**: In-memory parsing and worker pool evaluation across 8 goroutines.

---

## 🗺️ Project Roadmap

- [x] **v1.0.0**: Core scanner engine, live cluster scanning, Helm/Kustomize providers, SARIF/HTML reporters.
- [ ] **v1.1.0**: OPA/Rego custom rule plugin integration.
- [ ] **v1.2.0**: Validating Admission Webhook mode (`kmra mutate` / `kmra validate`).

---

## 🤝 Contributing

We welcome contributions! Please review [CONTRIBUTING.md](CONTRIBUTING.md) and adhere to our DCO sign-off rule:

```text
Signed-off-by: bhuvan-somisetty <somisettybhuvan5@gmail.com>
```

---

## 📄 License

Distributed under the **MIT License**. See [`LICENSE`](LICENSE) for details.
