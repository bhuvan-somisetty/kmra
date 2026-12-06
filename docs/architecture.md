# Architecture & Engineering Decision Records (ADR) - `kmra`

This document details the architectural design, component interactions, and engineering decision records behind `kmra` (KubeManifest Risk Analyzer).

---

## 🏛️ System Architecture Overview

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

## 📝 Architecture Decision Records (ADRs)

### ADR 001: Clean Architecture Package Separation
- **Status**: Accepted
- **Context**: Code must cleanly separate input gathering, manifest parsing, concurrency scheduling, rule evaluation, and CLI presentation.
- **Decision**: Adopt Standard Go project layout (`cmd/`, `internal/`, `pkg/`).
  - `cmd/kmra`: Entrypoint and Cobra CLI flags.
  - `internal/domain`: Pure data models (`Resource`, `Violation`, `Config`, `Severity`).
  - `internal/engine`: Concurrent worker pool orchestrator.
  - `internal/rules`: Rule definitions and registry.
  - `internal/provider`: File, cluster, Helm, and Kustomize manifest collectors.
  - `internal/reporter`: Output formatters (Terminal, SARIF, HTML, JSON).
  - `pkg/analyzer`: Exported Go library SDK.
- **Consequences**: Ensures internal logic cannot be improperly imported outside the repository while providing a clean SDK interface in `pkg/analyzer`.

---

### ADR 002: Bounded Worker Pool Concurrency Model
- **Status**: Accepted
- **Context**: Scanning directories with hundreds of YAML files can exhaust OS file descriptors or memory if goroutines are spawned unbounded (`go func()`).
- **Decision**: Implement a bounded worker pool.
  - Resources are pushed to a buffered channel `resChan`.
  - A fixed pool of worker goroutines (`cfg.Workers`, default 4–8) reads from `resChan`.
  - Violations are sent to `violationChan`, collected, and summarized.
  - Workers monitor `ctx.Done()` for clean cancellation.
- **Consequences**: Guarantees predictable memory and CPU usage while utilizing multi-core hardware.

---

### ADR 003: Interface-Driven Extensible Rule Engine
- **Status**: Accepted
- **Context**: Adding new security checks should not require altering core scanner loops or parser logic.
- **Decision**: Define a single `Rule` interface:
  ```go
  type Rule interface {
      ID() string
      Name() string
      Severity() domain.Severity
      Category() domain.Category
      Remediation() string
      CISBenchmark() string
      Evaluate(ctx context.Context, res domain.Resource) ([]domain.Violation, error)
  }
  ```
- **Consequences**: New security checks can be implemented in self-contained files and registered in `internal/rules/registry.go` with zero modification to the concurrency engine.

---

### ADR 004: OASIS SARIF v2.1.0 Exporter Integration
- **Status**: Accepted
- **Context**: Modern CI/CD pipelines require security scanners to emit standard Static Analysis Results Interchange Format (SARIF) for GitHub Code Scanning tab integration.
- **Decision**: Implement `SARIFReporter` converting `domain.Report` objects into SARIF v2.1.0 compliant JSON schema.
- **Consequences**: Enables zero-friction integration with GitHub Actions workflows via `github/codeql-action/upload-sarif`.

---

### ADR 005: Inline Suppressions and Fingerprinted Baselines
- **Status**: Accepted
- **Context**: Teams adopting a scanner on an existing repo get hundreds of findings at once, and some risks are accepted on purpose.
- **Decision**: Resources can carry `kmra.io/ignore: "KS-xxx,..."`; the engine skips those rule evaluations and counts them in `suppressedCount`.
  Every finding gets a fingerprint (SHA-256 of rule, kind, namespace, resource, file and message, without the line number) so
  `--baseline` can hide findings that already existed and SARIF `partialFingerprints` keep GitHub alerts stable across edits.
- **Consequences**: Exceptions live next to the manifest they apply to and are reviewed in the same PR; CI can fail only on new risk.

---

### ADR 006: Score Normalised by Resource Count
- **Status**: Accepted
- **Context**: Subtracting every deduction from 100 drove any repo with more than a handful of findings to 0, so the score stopped comparing anything.
- **Decision**: The score is `100 - ceil(total deduction / resources)`, floored at 0, with the same grade bands.
- **Consequences**: A single misconfigured workload among many lowers the grade without hiding the difference between a mostly clean repo and a broken one.

---

## 🔄 Concurrency Data Flow Model

```
[Producer: File/Cluster Provider]
               │
               ▼  (Pushes Resources)
         ┌───────────┐
         │ resChan   │ (Buffered Channel)
         └─────┬─────┘
               │
      ┌────────┴────────┬────────────────┐
      ▼                 ▼                ▼
┌───────────┐     ┌───────────┐    ┌───────────┐
│ Worker 1  │     │ Worker 2  │    │ Worker N  │  (Bounded Goroutines)
└─────┬─────┘     └─────┬─────┘    └─────┬─────┘
      │                 │                │
      └────────┬────────┴────────────────┘
               ▼  (Emits Violations)
         ┌───────────────┐
         │ violationChan │
         └───────┬───────┘
                 ▼
     [Aggregator & Score Engine]
                 │
                 ▼
     [Report Output Renderers]
```
