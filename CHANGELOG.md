# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-08-07

### Added
- Initial public production release of KubeManifest Risk Analyzer (`kmra`).
- Support for scanning local YAML files, live Kubernetes clusters (`k8s.io/client-go`), Helm charts, and Kustomize overlays.
- 11 built-in security rules with CIS Kubernetes Benchmark mappings.
- Multi-format output exporters: Terminal, JSON, HTML dashboard, and OASIS SARIF v2.1.0.
- High-performance worker pool scanner engine with context cancellation support.
- Full GoReleaser, Docker multi-stage build, and GitHub Actions CI pipelines.
