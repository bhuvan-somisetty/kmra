# kmra Go API & SDK Documentation

The `pkg/analyzer` package exports a high-level programmatic interface for embedding `kmra` scanning capabilities into third-party Go microservices, CI operators, or custom Kubernetes controllers.

## Primary SDK Structs & Methods

### `analyzer.New(cfg *domain.Config) *Analyzer`
Initializes a new analyzer instance configured with rule engine registries and runtime options.

### `(*Analyzer) ScanPath(ctx context.Context, targetPath string) (*domain.Report, error)`
Scans local files or directory trees recursively.

### `(*Analyzer) ScanBytes(ctx context.Context, targetName string, data []byte) (*domain.Report, error)`
Scans in-memory raw multi-document YAML content streams.
