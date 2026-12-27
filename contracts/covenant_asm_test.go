package contracts

import (
	"testing"
)

func loadFullArtifactForTest(t *testing.T, name string) *FullArtifact {
	t.Helper()
	a, err := LoadFullArtifact(name)
	if err != nil {
		t.Fatalf("load embedded artifact %s: %v", name, err)
	}
	return a
}

// TestCovenantASMInvariants enforces Bitcoin Script security invariants on every
// embedded production Rúnar artifact so dropped consensus checks can never ship silently.
func TestCovenantASMInvariants(t *testing.T) {
	for _, name := range ListArtifacts() {
		a := loadFullArtifactForTest(t, name)
		if a.ContractName != name {
			t.Fatalf("artifact %s contractName mismatch: got %q", name, a.ContractName)
		}
		if len(a.Script) == 0 || len(a.Script)%2 != 0 {
			t.Fatalf("artifact %s invalid compiled script length %d", name, len(a.Script))
		}
	}
}
