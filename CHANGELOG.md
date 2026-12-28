# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.1.1] - 2026-12-28

### Added
- `CITATION.cff` with author ORCID, so each release can be archived and cited with a DOI.

### Fixed
- Missing word in the MIT license text ("WITHOUT WARRANTY OF ANY KIND").

## [1.1.0] - 2026-12-07

### Added
- 16 new rules (KS-012 to KS-027): service account token automount, host ports, default namespace, seccomp,
  plain-text secrets in env, capabilities not dropped, exposed Services, default service account, RBAC wildcards,
  unsafe sysctls, unmasked /proc, secret read access, Ingress without TLS, shared process namespace,
  cluster-admin bindings and custom SELinux options.
- Inline suppressions with the `kmra.io/ignore` annotation, counted as `suppressedCount`.
- `--baseline` to report only findings that are new since an earlier JSON report.
- `--fail-on <severity>`, `--only <rules>` and `--path -` (stdin).
- `kmra explain <rule-id>` and `kmra rules -o json`.
- Markdown, JUnit XML and CSV reporters.
- SARIF line regions, `partialFingerprints` and `security-severity`.
- Source line numbers and stable fingerprints on every finding.
- Parser support for `kind: List`, ReplicationController, Argo Rollout and ephemeral containers.
- Redesigned HTML dashboard with score ring, severity and category charts, filters, search and a favicon.

### Changed
- Score is averaged over the number of resources, so one bad workload in a large repo no longer scores 0.
- Findings are sorted by severity, file and line, so output is identical between runs.
- `.kmra.yaml` values are no longer overridden by default flag values; only flags you pass win.

### Fixed
- Malformed `.kmra.yaml` and invalid severities now fail with a clear error instead of being ignored.
- `--fail-score` returns an error, so report files are flushed before exit.
- Output flags now work on `scan helm`, `scan kustomize` and `scan cluster`.
- Cluster-scoped kinds are no longer reported in the `default` namespace.

## [1.0.0] - 2026-08-07

### Added
- Initial public production release of KubeManifest Risk Analyzer (`kmra`).
- Support for scanning local YAML files, live Kubernetes clusters (`k8s.io/client-go`), Helm charts, and Kustomize overlays.
- 11 built-in security rules with CIS Kubernetes Benchmark mappings.
- Multi-format output exporters: Terminal, JSON, HTML dashboard, and OASIS SARIF v2.1.0.
- High-performance worker pool scanner engine with context cancellation support.
- Full GoReleaser, Docker multi-stage build, and GitHub Actions CI pipelines.
