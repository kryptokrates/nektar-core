package merkle

import (
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/kryptokrates/nektar-core/core"
)

func extractTransitionHashes(records []core.TransitionRecord) ([][]byte, error) {
	if len(records) == 0 {
		return nil, ErrEmptyLeaves
	}
	hashes := make([][]byte, len(records))
	for i, tr := range records {
		if len(tr.Hash) != 32 {
			return nil, fmt.Errorf("merkle: transition[%d] seq=%d missing 32-byte hash", i, tr.Seq)
		}
		cp := make([]byte, 32)
		copy(cp, tr.Hash)
		hashes[i] = cp
	}
	return hashes, nil
}

// ComputeTransitionMerkleRoot computes R_n = Root(P_n) directly over the transition hashes
// {h_1, ..., h_n} of a Merkle Automaton execution trace gamma_n (Paper §3).
func ComputeTransitionMerkleRoot(records []core.TransitionRecord) ([]byte, error) {
	hashes, err := extractTransitionHashes(records)
	if err != nil {
		return nil, err
	}
	return MerkleRoot(hashes)
}

// VerifyTransitionPrefixMerkleRoot verifies that the prefix of records ending at headStepStateQHex
// hashes to expectedRootHex via MerkleRoot({h_1, ..., h_k}).
func VerifyTransitionPrefixMerkleRoot(records []core.TransitionRecord, headStepStateQHex, expectedRootHex string) error {
	want := strings.ToLower(strings.TrimSpace(expectedRootHex))
	if want == "" {
		return nil
	}
	headQ := strings.ToLower(strings.TrimSpace(headStepStateQHex))
	if headQ == "" {
		return fmt.Errorf("merkle: transitionMerkleRoot %s set without headStepStateQ", want)
	}
	endIdx := -1
	for i, tr := range records {
		if strings.EqualFold(core.ToHex(tr.NextStateQ), headQ) {
			endIdx = i
			break
		}
	}
	if endIdx < 0 {
		return fmt.Errorf("merkle: transition prefix ending at headStepStateQ %s not found in trace", headQ)
	}
	got, err := ComputeTransitionMerkleRoot(records[:endIdx+1])
	if err != nil {
		return err
	}
	if !strings.EqualFold(hex.EncodeToString(got), want) {
		return fmt.Errorf("merkle: transitionMerkleRoot mismatch (got %x want %s)", got, want)
	}
	return nil
}

// ComputeTransitionMerkleProof constructs the O(log n) inclusion path P_n for transition record index
// inside the Merkle tree over {h_1, ..., h_n} (Paper §3).
func ComputeTransitionMerkleProof(records []core.TransitionRecord, index int) (*MerkleProof, error) {
	hashes, err := extractTransitionHashes(records)
	if err != nil {
		return nil, err
	}
	return ComputeMerkleProof(hashes, index)
}

// VerifyTransitionMerkleProof verifies a transition hash h_i inclusion proof against R_n while
// binding exact tree height to leafCount (preventing CVE-2012-2459 odd-leaf duplication).
func VerifyTransitionMerkleProof(leafHash []byte, proof *MerkleProof, leafCount int, root []byte) bool {
	if proof == nil || leafCount <= 0 || proof.Index < 0 || proof.Index >= leafCount {
		return false
	}
	if len(proof.Siblings) != HeightForLeafCount(leafCount) {
		return false
	}
	return VerifyProof(leafHash, proof, root)
}
