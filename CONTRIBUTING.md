# Contributing to KubeManifest Risk Analyzer (kmra)

Thank you for your interest in contributing to `kmra`! As an open-source project designed within the CNCF ecosystem, we welcome community contributions including bug fixes, new security rules, performance optimizations, and documentation enhancements.

---

## Developer Setup

### Prerequisites
- Go 1.22+ installed
- Docker (optional, for container builds)
- `golangci-lint` (for code quality checks)

### Quick Start
```bash
# Clone repository
git clone https://github.com/bhuvan-somisetty/kmra.git
cd kmra

# Download dependencies
go mod download

# Run unit tests
make test

# Build local binary
make build

# Test CLI execution
./bin/kmra scan -p ./examples/manifests
```

---

## Commit & PR Sign-Off Guidelines

All contributions must follow the Developer Certificate of Origin (DCO) commit sign-off standard:

```text
Signed-off-by: bhuvan-somisetty <somisettybhuvan5@gmail.com>
```

Ensure no AI co-author signatures or agent attribution tags are appended to commit messages or PR descriptions.

---

## Submitting a Pull Request

1. Fork the repository and create your feature branch: `git checkout -b feature/my-new-rule`.
2. Make sure all unit tests pass cleanly: `make test`.
3. Run benchmarks to ensure zero regression: `make bench`.
4. Ensure `golangci-lint run` passes without errors.
5. Push your branch and open a PR against `main`.
