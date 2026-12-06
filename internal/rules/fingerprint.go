package rules

import (
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"strings"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
)

// Fingerprint returns a short hash that identifies the same finding across scans.
// It ignores line numbers so that unrelated edits above a resource do not change it.
func Fingerprint(v domain.Violation) string {
	key := strings.Join([]string{v.RuleID, v.Kind, v.Namespace, v.ResourceName, filepath.ToSlash(v.FilePath), v.Message}, "|")
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:8])
}
