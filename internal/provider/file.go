package provider

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/bhuvan-somisetty/kmra/internal/config"
	"github.com/bhuvan-somisetty/kmra/internal/domain"
	"github.com/bhuvan-somisetty/kmra/internal/parser"
)

// FileProvider locates and parses Kubernetes manifest YAML files recursively from disk.
type FileProvider struct {
	parser *parser.Parser
}

// NewFileProvider creates a new FileProvider instance.
func NewFileProvider() *FileProvider {
	return &FileProvider{
		parser: parser.NewParser(),
	}
}

// CollectManifests walks target directory or parses single file path for K8s resources.
func (p *FileProvider) CollectManifests(targetPath string, cfg *domain.Config) ([]domain.Resource, []string, error) {
	if cfg == nil {
		cfg = config.DefaultConfig()
	}

	info, err := os.Stat(targetPath)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid path '%s': %w", targetPath, err)
	}

	var scannedFiles []string
	var allResources []domain.Resource

	if !info.IsDir() {
		if cfg.IsPathExcluded(targetPath) {
			return nil, nil, nil
		}
		targetPath = filepath.ToSlash(targetPath)
		res, parseErr := p.parser.ParseFile(targetPath)
		if parseErr != nil {
			return nil, nil, parseErr
		}
		scannedFiles = append(scannedFiles, targetPath)
		return res, scannedFiles, nil
	}

	err = filepath.Walk(targetPath, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}

		if info.IsDir() {
			return nil
		}

		ext := strings.ToLower(filepath.Ext(path))
		if ext != ".yaml" && ext != ".yml" {
			return nil
		}

		if cfg.IsPathExcluded(path) {
			return nil
		}

		path = filepath.ToSlash(path)
		resources, err := p.parser.ParseFile(path)
		if err != nil {
			// Skip unparseable files, maintain resilience
			return nil
		}

		if len(resources) > 0 {
			allResources = append(allResources, resources...)
			scannedFiles = append(scannedFiles, path)
		}

		return nil
	})

	if err != nil {
		return nil, nil, fmt.Errorf("failed walking directory %s: %w", targetPath, err)
	}

	return allResources, scannedFiles, nil
}
