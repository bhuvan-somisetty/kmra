# kmra Project Roadmap

## Q1 2026: v1.0.0 Initial Release (Completed)
- [x] Concurrent worker pool scanning engine.
- [x] 11 core Kubernetes security rules with CIS Benchmark mappings.
- [x] Live cluster scanning via `client-go`.
- [x] Helm chart and Kustomize overlay rendering providers.
- [x] SARIF, HTML, JSON, and Terminal report outputs.

## Q4 2026: v1.1.0 Rule Coverage and CI Workflow (Completed)
- [x] 27 rules covering RBAC, network exposure, seccomp, sysctls and secrets.
- [x] Inline `kmra.io/ignore` suppressions and `--baseline` new-findings mode.
- [x] Markdown, JUnit and CSV reporters; SARIF line regions and fingerprints.
- [x] Redesigned HTML dashboard.

## Next: Ecosystem Integrations (Planned)
- [ ] OPA/Rego custom rule plugin support.
- [ ] Kubescape/kubevuln custom CRD scanner integrations.
- [ ] Webhook admission controller mode (`kmra mutate` / `kmra validate`).

## Q3 2026: Enterprise & Cloud Capabilities
- [ ] Multi-cluster scanning orchestrator.
- [ ] Prometheus metrics endpoint.
