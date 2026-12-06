package rules

import (
	"testing"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
)

func TestFingerprint(t *testing.T) {
	a := domain.Violation{RuleID: "KS-001", Kind: "Pod", ResourceName: "web", Message: "m", Line: 3}
	b := a
	b.Line = 40
	if Fingerprint(a) != Fingerprint(b) {
		t.Fatal("fingerprint should not depend on line")
	}
	c := a
	c.RuleID = "KS-002"
	if Fingerprint(a) == Fingerprint(c) {
		t.Fatal("different rules must not collide")
	}
	if len(Fingerprint(a)) != 16 {
		t.Fatalf("unexpected fingerprint length %d", len(Fingerprint(a)))
	}
}
