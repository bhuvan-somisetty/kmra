# KubeManifest Risk Analyzer (`kmra`)

[![CI Pipeline](https://github.com/bhuvan-somisetty/kmra/actions/workflows/ci.yaml/badge.svg)](https://github.com/bhuvan-somisetty/kmra/actions)
[![Go Version](https://img.shields.io/badge/Go-1.22+-00ADD8?style=flat&logo=go)](https://golang.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Project Status](https://img.shields.io/badge/Status-Active%20Educational%20OS-blue)](https://github.com/bhuvan-somisetty/kmra)

`kmra` (**KubeManifest Risk Analyzer**) is an open-source static security analysis tool written in Go that inspects Kubernetes YAML manifests, live cluster workloads, Helm charts, and Kustomize overlays for security misconfigurations and best-practice violations.

This project was built as an educational and technical exploration into Kubernetes security analysis, Go concurrency patterns, and modular CLI design. It complements ecosystem tools like **Kubescape** and **kubevuln** by providing lightweight, manifest-level static risk detection.

---

## 🎯 Why I Built KMRA

While exploring Kubernetes security tooling and contributing to cloud-native open source, I wanted to build a hands-on project to understand:

1. **Kubernetes Manifest Parsing**: How multi-document YAML manifests and workload specs (Deployments, Pods, StatefulSets, CronJobs) are unmarshaled and processed.
2. **Rule Engines**: How to build a decoupled, interface-driven security inspection engine that evaluates individual resource properties against security policies.
3. **Go Concurrency & Worker Pools**: How to process hundreds of manifests concurrently using goroutines, channels, and bounded worker pools with signal handling and `context.Context` cancellation.
4. **Open Source CLI Design**: How to structure an extensible Go application following CNCF conventions (`cmd/`, `internal/`, `pkg/`, GitHub Actions, GoReleaser).

**KMRA does not replace existing security platforms like Kubescape or Trivy.** Instead, it serves as a focused, lightweight static analyzer for manifest security inspection and a demonstration of Go software architecture patterns.

---

## 📐 Design Goals

- **Idiomatic Go**: Write clear, maintainable Go following standard package organization and context propagation conventions.
- **Bounded Concurrency**: Use worker pool patterns to process large sets of manifests efficiently without spawning unbounded goroutines.
- **Extensible Architecture**: Design rules and providers around Go interfaces so new checks can be added without mutating core scanner logic.
- **Standards Mapping**: Map security rules directly to **CIS Kubernetes Benchmarks** and **Pod Security Standards (Baseline & Restricted)**.
- **Multiple Output Formats**: Generate machine-readable **OASIS SARIF**, **JSON**, **HTML**, and colorized terminal summaries.

---

## 🧠 Engineering Decisions & Tradeoffs

### 1. Language: Go
- **Problem**: Need a fast, strongly typed language with first-class Kubernetes API support and built-in concurrency primitives.
- **Solution**: Selected Go (v1.22).
- **Why**: Go is the primary language of the Cloud Native ecosystem (`k8s.io/apimachinery`, `client-go`).
- **Tradeoffs**: Requires explicit error handling verbosity and manual struct mapping for flexible YAML specs.

### 2. Architecture: Clean Architecture (`cmd/`, `internal/`, `pkg/`)
- **Problem**: Prevent CLI presentation logic from leaking into security rule evaluation and manifest parsing logic.
- **Solution**: Separated code into Cobra commands (`cmd/`), internal application packages (`internal/`), and exported library SDK (`pkg/analyzer/`).
- **Why**: Keeps rule evaluation decoupled from transport/CLI logic, allowing `kmra` to be imported programmatically as a Go library.
- **Tradeoffs**: Adds minor package navigation overhead compared to a single flat package.

### 3. Concurrency: Bounded Worker Pools vs. Unlimited Goroutines
- **Problem**: Scanning directories with hundreds of YAML files can exhaust memory or file descriptors if a new goroutine is spawned per file.
- **Solution**: Implemented a worker pool using a fixed number of worker goroutines reading from a shared resource channel (`resChan`).
- **Why**: Enforces predictable memory usage and prevents resource exhaustion while utilizing multi-core CPUs.
- **Tradeoffs**: Slightly more complex setup (`sync.WaitGroup`, channel closing, context cancellation check) than a simple `go func()`.

### 4. Context Propagation (`context.Context`)
- **Problem**: Long-running scans must respond quickly to `SIGINT` (Ctrl+C) or timeout signals.
- **Solution**: Passed `context.Context` down to worker routines and rule evaluation calls.
- **Why**: Ensures workers exit immediately when cancelled, preventing goroutine leaks.
- **Tradeoffs**: Requires explicit `select { case <-ctx.Done(): return }` checks inside worker loops.

### 5. Output Format: OASIS SARIF v2.1.0
- **Problem**: CI/CD security scanners must integrate directly into GitHub Code Scanning and security tabs.
- **Solution**: Built a custom `SARIFReporter` implementing the SARIF v2.1.0 JSON schema.
- **Why**: Enables native integration with GitHub Actions (`upload-sarif`).
- **Tradeoffs**: SARIF schema is verbose and requires mapping rule severity to SARIF levels (`error`, `warning`, `note`).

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
| **`KS-008`** | Missing Resource Limits & Requests | **MEDIUM** | Resource Management | CIS K8s v1.23 - 5.2.13 |
| **`KS-009`** | Writable Root Filesystem | **MEDIUM** | Workload Security | CIS K8s v1.23 - 5.2.8 |
| **`KS-010`** | Allow Privilege Escalation Enabled | **HIGH** | Workload Security | CIS K8s v1.23 - 5.2.5 |
| **`KS-011`** | Missing Security Context Definition | **MEDIUM** | Workload Security | CIS K8s v1.23 - 5.2.4 |

---

## 💻 Quick Start & Usage Examples

### Build from Source
```bash
git clone https://github.com/bhuvan-somisetty/kmra.git
cd kmra
make build
./bin/kmra version
```

### 1. Scan Local Manifest Directory
```bash
./bin/kmra scan -p ./examples/manifests
```

### 2. Export GitHub Code Scanning SARIF Report
```bash
./bin/kmra scan -p ./examples/manifests -o sarif -f kmra-results.sarif
```

### 3. Generate HTML Security Report
```bash
./bin/kmra scan -p ./examples/manifests -o html -f report.html
```

### 4. Scan Live Cluster Workloads via `client-go`
```bash
./bin/kmra scan cluster --namespace default
```

### 5. List All Registered Security Rules
```bash
./bin/kmra rules
```

---

## 🖥️ Terminal Sample Output

```text
🛡️  KubeManifest Risk Analyzer (kmra) - Scan Report for ./examples/manifests
Scan Duration: 1 ms | Timestamp: 2026-08-07 08:36:06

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

## 📊 Benchmarks & Measurement Protocol

Benchmarks are measured using Go's standard benchmark framework (`go test -bench=. ./internal/engine ./internal/parser`):

```bash
$ ./bin/kmra benchmark --count 1000
⚡ Running kmra benchmark with 1000 synthetic manifests...
✅ Benchmark Completed!
   Total Scanned:     1000 manifests
   Total Duration:    9.74ms
   Throughput:        102,669 manifests/sec
   Worker Goroutines: 8
```

*Note: Benchmark performance is measured in-memory on an 8-core workstation without disk I/O bottlenecks. Real-world directory scanning throughput depends on disk read speed.*

---

## 🗺️ Project Roadmap

- [x] **v1.0.0**: Core worker pool scanner engine, `client-go` cluster provider, Helm/Kustomize providers, SARIF/HTML reporters.
- [ ] **v1.1.0**: Custom OPA/Rego policy evaluation engine integration.
- [ ] **v1.2.0**: K8s Validating Admission Webhook mode (`kmra validate`).

---

## 🤝 Contributing

Contributions and feedback are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) for local development instructions and Developer Certificate of Origin (DCO) commit sign-off rules:

```text
Signed-off-by: bhuvan-somisetty <somisettybhuvan5@gmail.com>
```

---

## 📄 License

Distributed under the **MIT License**. See [`LICENSE`](LICENSE) for details.
