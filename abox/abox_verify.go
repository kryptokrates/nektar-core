package abox

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"strings"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/merkle"
)

// VerifyABoxNonMembershipProof verifies offline that TargetOrderKey does NOT exist in expectedTierRootHex.
func VerifyABoxNonMembershipProof(proof *ABoxNonMembershipProof, expectedTierRootHex string) error {
	if proof == nil || len(proof.TargetOrderKey) == 0 {
		return errors.New("abox: invalid non-membership proof")
	}
	ordRoot, _, _, err := verifyTierCommitmentHeader(proof.TierCommitment, expectedTierRootHex)
	if err != nil {
		return err
	}
	if err := verifyAdjacentOrderedBounds(proof.TierCommitment, ordRoot, proof.Left, proof.Right); err != nil {
		return err
	}
	if proof.Left != nil && bytes.Compare(proof.Left.Entry.OrderKey, proof.TargetOrderKey) >= 0 {
		return errors.New("abox: left neighbor orderKey is not strictly less than target")
	}
	if proof.Right != nil && bytes.Compare(proof.TargetOrderKey, proof.Right.Entry.OrderKey) >= 0 {
		return errors.New("abox: right neighbor orderKey is not strictly greater than target")
	}
	return nil
}

// VerifyNoNewerEpochProof verifies offline that NO entry exists in expectedTierRootHex with
// `(Predicate, Key)` and `Epoch > Epoch` (strictGT) or `Epoch >= Epoch` (!strictGT).
func VerifyNoNewerEpochProof(proof *ABoxNoNewerEpochProof, expectedTierRootHex string) error {
	if proof == nil || strings.TrimSpace(proof.Predicate) == "" || strings.TrimSpace(proof.Key) == "" {
		return errors.New("abox: invalid no-newer-epoch proof")
	}
	ordRoot, _, _, err := verifyTierCommitmentHeader(proof.TierCommitment, expectedTierRootHex)
	if err != nil {
		return err
	}
	if proof.StrictGT && proof.Epoch == math.MaxUint64 {
		return nil
	}
	wantMin := proof.Epoch
	if proof.StrictGT {
		wantMin = proof.Epoch + 1
	}
	if proof.MinForbiddenEpoch != wantMin {
		return fmt.Errorf("abox: minForbiddenEpoch %d != expected %d", proof.MinForbiddenEpoch, wantMin)
	}
	if err := verifyAdjacentOrderedBounds(proof.TierCommitment, ordRoot, proof.Left, proof.Right); err != nil {
		return err
	}
	seekKey := BuildRevisionSeekKey(proof.Predicate, proof.Key, wantMin)
	prefix := BuildRevisionPrefix(proof.Predicate, proof.Key)

	if proof.Left != nil && bytes.Compare(proof.Left.Entry.OrderKey, seekKey) >= 0 {
		return errors.New("abox: left neighbor is at or above minForbiddenEpoch")
	}
	if proof.Right != nil {
		if bytes.Compare(proof.Right.Entry.OrderKey, seekKey) < 0 {
			return errors.New("abox: right neighbor is below minForbiddenEpoch")
		}
		if bytes.HasPrefix(proof.Right.Entry.OrderKey, prefix) {
			return errors.New("abox: right-adjacent entry IS a newer revision for the same (predicate, key)")
		}
	}
	return nil
}

// VerifyPredicatePartitionProof verifies offline that a PredicatePartitionProof delivers either
// cryptographic absence OR the complete, exact set of all committed atoms for `Predicate` in expectedTierRootHex.
func VerifyPredicatePartitionProof(proof *PredicatePartitionProof, expectedTierRootHex string) error {
	if proof == nil || strings.TrimSpace(proof.Predicate) == "" {
		return errors.New("abox: invalid predicate partition proof")
	}
	_, pmRoot, _, err := verifyTierCommitmentHeader(proof.TierCommitment, expectedTierRootHex)
	if err != nil {
		return err
	}
	pred := strings.TrimSpace(proof.Predicate)
	tc := proof.TierCommitment
	if proof.Absent {
		return verifyAbsentPredicatePartitionProof(proof, pred, pmRoot)
	}

	if proof.PredOpening == nil || proof.PredOpening.Predicate != pred {
		return errors.New("abox: missing or mismatched predicate map opening")
	}
	if err := verifyPredMapLeafOpening(proof.PredOpening, tc.Tier, tc.PredMapCount, pmRoot); err != nil {
		return err
	}
	if len(proof.Entries) != proof.PredOpening.Count {
		return fmt.Errorf("abox: predicate partition omitted atoms (got %d, committed %d)", len(proof.Entries), proof.PredOpening.Count)
	}
	leaves := make([][]byte, len(proof.Entries))
	for i, e := range proof.Entries {
		if e.Tier != tc.Tier || strings.TrimSpace(e.Predicate) != pred {
			return fmt.Errorf("abox: partition entry %d tier/predicate mismatch", i)
		}
		if i > 0 && bytes.Compare(proof.Entries[i-1].OrderKey, e.OrderKey) >= 0 {
			return errors.New("abox: partition entries must be strictly sorted by OrderKey")
		}
		leaves[i] = computeABoxPartLeaf(tc.Tier, i, e)
	}
	tree, err := merkle.BuildTree(leaves)
	if err != nil {
		return err
	}
	if !strings.EqualFold(core.ToHex(tree.Root), proof.PredOpening.PartitionRootHex) {
		return errors.New("abox: predicate partition root mismatch (forged or altered atoms)")
	}
	return nil
}

func verifyAbsentPredicatePartitionProof(proof *PredicatePartitionProof, pred string, pmRoot []byte) error {
	tc := proof.TierCommitment
	if len(proof.Entries) != 0 || proof.PredOpening != nil {
		return errors.New("abox: absent predicate proof must carry zero entries")
	}
	if tc.PredMapCount == 0 {
		if !bytes.Equal(pmRoot, zeroRoot32()) || proof.LeftPred != nil || proof.RightPred != nil {
			return errors.New("abox: empty predicate map mismatch")
		}
		return nil
	}
	if proof.LeftPred == nil && proof.RightPred == nil {
		return errors.New("abox: non-empty predicate map requires neighbor opening")
	}
	if proof.LeftPred != nil {
		if err := verifyPredMapLeafOpening(proof.LeftPred, tc.Tier, tc.PredMapCount, pmRoot); err != nil {
			return err
		}
		if proof.LeftPred.Predicate >= pred {
			return errors.New("abox: left predicate is not strictly less than target")
		}
	}
	if proof.RightPred != nil {
		if err := verifyPredMapLeafOpening(proof.RightPred, tc.Tier, tc.PredMapCount, pmRoot); err != nil {
			return err
		}
		if proof.RightPred.Predicate <= pred {
			return errors.New("abox: right predicate is not strictly greater than target")
		}
	}
	switch {
	case proof.LeftPred == nil:
		if proof.RightPred.Index != 0 {
			return errors.New("abox: absent left-boundary predicate proof requires right.Index == 0")
		}
	case proof.RightPred == nil:
		if proof.LeftPred.Index != tc.PredMapCount-1 {
			return errors.New("abox: absent right-boundary predicate proof requires left.Index == PredMapCount-1")
		}
	default:
		if proof.LeftPred.Index+1 != proof.RightPred.Index {
			return errors.New("abox: non-adjacent predicate map indices")
		}
	}
	return nil
}
