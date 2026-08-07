# GitHub Issues Backlog (20+ CNCF Community Task Portfolio)

This issue backlog demonstrates project maturity and offers curated tasks for LFX mentees and open-source contributors across all skill levels.

---

## Beginner / Good First Issues (Issues 1 – 7)

### Issue #1: Add `kmra rules --category` filtering flag
**Difficulty**: Beginner | **Labels**: `good first issue`, `kind/feature`, `area/cli`  
**Description**: Support filtering the `kmra rules` CLI output by security category (e.g., `kmra rules --category "Network Security"`).

### Issue #2: Implement `--quiet` flag for JSON/SARIF scripting
**Difficulty**: Beginner | **Labels**: `good first issue`, `kind/feature`, `area/cli`  
**Description**: Add a `-q / --quiet` flag to silence informational logs and spinner output when writing machine-readable JSON/SARIF output to stdout.

### Issue #3: Validate YAML file extensions in FileProvider
**Difficulty**: Beginner | **Labels**: `good first issue`, `kind/bug`, `area/provider`  
**Description**: Ensure case-insensitive matching for `.YAML`, `.YML`, `.yaml`, `.yml` extensions when walking target manifest directories.

### Issue #4: Expand CLI `version` command metadata
**Difficulty**: Beginner | **Labels**: `good first issue`, `kind/enhancement`  
**Description**: Include Git commit hash, build timestamp, and compiler flags in `kmra version` output.

### Issue #5: Add CSV Report Exporter
**Difficulty**: Beginner | **Labels**: `good first issue`, `kind/feature`, `area/reporter`  
**Description**: Implement a `CSVReporter` (`--output csv`) to export violation summaries for spreadsheet analysis.

### Issue #6: Add custom rule check for `imagePullPolicy: Always`
**Difficulty**: Beginner | **Labels**: `good first issue`, `kind/rule`  
**Description**: Create rule `KS-012` to flag containers using `:latest` tags without `imagePullPolicy: Always`.

### Issue #7: Add Shell Autocompletion command (`kmra completion`)
**Difficulty**: Beginner | **Labels**: `good first issue`, `area/cli`  
**Description**: Add Cobra shell autocompletion script generation for bash, zsh, and fish.

---

## Intermediate Issues (Issues 8 – 14)

### Issue #8: Support remote HTTP/S YAML URL scanning
**Difficulty**: Intermediate | **Labels**: `kind/feature`, `area/provider`  
**Description**: Enable scanning manifests hosted at remote URLs (e.g. `kmra scan -p https://raw.githubusercontent.com/.../deploy.yaml`).

### Issue #9: Implement ConfigMap & Secret plaintext exposure rule (`KS-013`)
**Difficulty**: Intermediate | **Labels**: `kind/rule`, `area/security`  
**Description**: Detect sensitive keys (passwords, tokens, private keys) committed in plain text inside ConfigMaps or Secrets.

### Issue #10: Add GitHub Actions inline PR annotation reporter
**Difficulty**: Intermediate | **Labels**: `kind/feature`, `area/ci`  
**Description**: Support emitting GitHub Workflow commands (`::warning file=...::`) so violations automatically annotate PR diffs in GitHub Actions.

### Issue #11: Cache client-go RESTConfig across cluster scans
**Difficulty**: Intermediate | **Labels**: `area/performance`, `area/cluster`  
**Description**: Optimize cluster scanning connection establishment time by caching and reusing client-go REST client instances.

### Issue #12: Implement rule check for missing NetworkPolicies (`KS-014`)
**Difficulty**: Intermediate | **Labels**: `kind/rule`, `area/network`  
**Description**: Flag namespaces lacking default-deny ingress/egress NetworkPolicy definitions.

### Issue #13: Support custom severity weights via CLI flags
**Difficulty**: Intermediate | **Labels**: `kind/feature`, `area/config`  
**Description**: Allow users to pass `--weight KS-001=35` dynamically on CLI execution to override default scoring weights.

### Issue #14: Add worker pool dynamic scaling benchmark
**Difficulty**: Intermediate | **Labels**: `area/benchmark`, `area/engine`  
**Description**: Create a benchmark test comparing scanner throughput across 2, 4, 8, 16, and 32 worker goroutine pools.

---

## Advanced Issues (Issues 15 – 20+)

### Issue #15: OPA/Rego Custom Policy Plugin Engine
**Difficulty**: Advanced | **Labels**: `kind/feature`, `area/plugins`  
**Description**: Integrate Open Policy Agent (OPA) Go SDK to allow users to load custom `.rego` policies alongside native Go rules.

### Issue #16: Kubernetes Admission Webhook Controller (`kmra-operator`)
**Difficulty**: Advanced | **Labels**: `kind/feature`, `area/kubernetes`  
**Description**: Package `kmra` scanner engine as a validating admission webhook controller rejecting non-compliant deployment requests.

### Issue #17: Differential Manifest Scan (`kmra diff`)
**Difficulty**: Advanced | **Labels**: `kind/feature`, `area/git`  
**Description**: Compare security scores and violations between two Git commits or branches, highlighting newly introduced risks.

### Issue #18: Interactive Terminal UI (TUI) Dashboard with Bubbletea
**Difficulty**: Advanced | **Labels**: `kind/feature`, `area/tui`  
**Description**: Implement an interactive terminal user interface using Charm's `bubbletea` for navigating scan reports and rule remediation steps.

### Issue #19: Real-time File System Watcher (`kmra watch`)
**Difficulty**: Advanced | **Labels**: `kind/feature`, `area/dev`  
**Description**: Monitor manifest directory changes using `fsnotify` and re-evaluate security rules continuously during local development.

### Issue #20: Export Prometheus Metrics for Cluster Security Monitoring
**Difficulty**: Advanced | **Labels**: `kind/feature`, `area/metrics`  
**Description**: Expose a `/metrics` HTTP endpoint emitting security score gauges and violation counters for Grafana dashboards.
