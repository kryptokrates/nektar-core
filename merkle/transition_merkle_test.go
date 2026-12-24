package merkle

import (
	"testing"

	"github.com/kryptokrates/nektar-core/core"
)

func TestTransitionMerkleRootProofAndPrefixCheck(t *testing.T) {
	trs := make([]core.TransitionRecord, 5)
	for i := range trs {
		seed := []byte{byte(i + 1)}
		trs[i] = core.TransitionRecord{
			Seq:        int64(i + 1),
			NextStateQ: core.DSHA256(append([]byte("q:"), seed...)),
			Hash:       core.DSHA256(append([]byte("h:"), seed...)),
		}
	}
	root, err := ComputeTransitionMerkleRoot(trs)
	if err != nil {
		t.Fatalf("ComputeTransitionMerkleRoot: %v", err)
	}
	for i := range trs {
		pf, pErr := ComputeTransitionMerkleProof(trs, i)
		if pErr != nil {
			t.Fatalf("ComputeTransitionMerkleProof[%d]: %v", i, pErr)
		}
		if !VerifyTransitionMerkleProof(trs[i].Hash, pf, len(trs), root) {
			t.Fatalf("expected proof[%d] to verify", i)
		}
		// CVE-2012-2459 leaf-count/height mismatch must fail closed.
		if VerifyTransitionMerkleProof(trs[i].Hash, pf, len(trs)*2, root) {
			t.Fatalf("expected wrong tree height (leafCount=%d) to fail proof[%d]", len(trs)*2, i)
		}
	}
	// Verify prefix Merkle root ending at index 2.
	prefixRoot, err := ComputeTransitionMerkleRoot(trs[:3])
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyTransitionPrefixMerkleRoot(trs, core.ToHex(trs[2].NextStateQ), core.ToHex(prefixRoot)); err != nil {
		t.Fatalf("expected prefix Merkle root to pass: %v", err)
	}
	if err := VerifyTransitionPrefixMerkleRoot(trs, core.ToHex(trs[2].NextStateQ), core.ToHex(root)); err == nil {
		t.Fatal("expected full root to fail prefix check ending at index 2")
	}
	if err := VerifyTransitionPrefixMerkleRoot(trs, core.ToHex(core.Zero32Bytes()), core.ToHex(prefixRoot)); err == nil {
		t.Fatal("expected missing headStepStateQ to fail closed")
	}
}
