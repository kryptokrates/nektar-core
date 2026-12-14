package contracts

import (
	"encoding/hex"
	"strings"
	"testing"

	"github.com/lightwebinc/bcommon/keyed"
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
// embedded production Rúnar artifact so dropped consensus checks (F-02, F-05) can never ship silently.
func TestCovenantASMInvariants(t *testing.T) {
	// 1. Every production covenant in ListArtifacts() must load cleanly with valid hex Script.
	for _, name := range ListArtifacts() {
		a := loadFullArtifactForTest(t, name)
		if a.ContractName != name {
			t.Fatalf("artifact %s contractName mismatch: got %q", name, a.ContractName)
		}
		if len(a.Script) == 0 || len(a.Script)%2 != 0 {
			t.Fatalf("artifact %s invalid compiled script length %d", name, len(a.Script))
		}
	}

	// 2. F-02: Every locktime-gated covenant MUST check nSequence < 0xffffffff
	// and the 500_000_000 (0065cd1d) locktime domain constant.
	const seqConstLE = "ffffffff00" // 4294967295n in signed LE script number
	const lockDomainLE = "0065cd1d" // 500000000n in signed LE script number
	for _, name := range []string{"DisclosureSale", "NektarRelayBounty"} {
		a := loadFullArtifactForTest(t, name)
		if !strings.Contains(strings.ToLower(a.Script), seqConstLE) {
			t.Errorf("F-02 REGRESSION: %s missing nSequence < 0xffffffff (%s) check in compiled Script", name, seqConstLE)
		}
		if !strings.Contains(strings.ToLower(a.Script), lockDomainLE) {
			t.Errorf("F-02 REGRESSION: %s missing 500_000_000 (%s) locktime domain check in compiled Script", name, lockDomainLE)
		}
	}

	// 3. F-05: DisclosureSale MUST embed the exact BRC-369 keyed.DomainCommitment hex prefix
	// ("metanet keyed content commitment v1") in its compiled Script.
	ds := loadFullArtifactForTest(t, "DisclosureSale")
	wantDomainHex := hex.EncodeToString([]byte(keyed.DomainCommitment))
	if !strings.Contains(strings.ToLower(ds.Script), wantDomainHex) {
		t.Errorf("F-05 REGRESSION: DisclosureSale missing BRC-369 DomainCommitment (%s) in compiled Script", wantDomainHex)
	}
}
