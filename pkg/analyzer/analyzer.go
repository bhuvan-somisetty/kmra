package analyzer

import (
	"context"

	"github.com/bhuvan-somisetty/kmra/internal/config"
	"github.com/bhuvan-somisetty/kmra/internal/domain"
	"github.com/bhuvan-somisetty/kmra/internal/engine"
	"github.com/bhuvan-somisetty/kmra/internal/parser"
	"github.com/bhuvan-somisetty/kmra/internal/provider"
	"github.com/bhuvan-somisetty/kmra/internal/rules"
)

// Analyzer provides a programmatic Go SDK wrapper for scanning Kubernetes manifests.
type Analyzer struct {
	engine *engine.Engine
	cfg    *domain.Config
	parser *parser.Parser
}

// New constructs an Analyzer with default rules and configuration.
func New(cfg *domain.Config) *Analyzer {
	if cfg == nil {
		cfg = config.DefaultConfig()
	}
	reg := rules.NewDefaultRegistry()
	return &Analyzer{
		engine: engine.NewEngine(reg),
		cfg:    cfg,
		parser: parser.NewParser(),
	}
}

// ScanPath recursively scans a directory or single YAML file on disk.
func (a *Analyzer) ScanPath(ctx context.Context, targetPath string) (*domain.Report, error) {
	fileProv := provider.NewFileProvider()
	resources, scannedFiles, err := fileProv.CollectManifests(targetPath, a.cfg)
	if err != nil {
		return nil, err
	}

	return a.engine.ScanResources(ctx, targetPath, resources, scannedFiles, a.cfg)
}

// ScanBytes parses raw multi-document YAML bytes and evaluates security rules.
func (a *Analyzer) ScanBytes(ctx context.Context, targetName string, data []byte) (*domain.Report, error) {
	resources, err := a.parser.ParseBytes(data, targetName)
	if err != nil {
		return nil, err
	}

	return a.engine.ScanResources(ctx, targetName, resources, []string{targetName}, a.cfg)
}
