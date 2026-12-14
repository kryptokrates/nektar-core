package archive

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/bsv-blockchain/go-sdk/transaction/chaintracker"

	"github.com/kryptokrates/nektar-core/contracts"
	"github.com/kryptokrates/nektar-core/core"
)

// CompositeNotarizationProof proves a Space leaf (0x01 ClassNote or 0x02 ClassTrace) was anchored on BSV
// through a Zero-Wallet Sponsored Notarization Hub without exposing user content or Space metadata to the Hub:
//
//	SpaceLeaf -> SpacePath (pinned to SpaceBatchSize via SpaceBatchSig) -> SpaceMerkleRoot
//	  -> 0x03 HubLeaf = DSHA256(TagHubNotarizeLeafV1 || SpaceMerkleRoot || SubmitterPub)
//	  -> HubProof.Path -> HubBatchRoot -> BSV NektarAnchor UTXO + BUMP.
type CompositeNotarizationProof struct {
	Version         int                         `json:"v"`
	SpaceLeaf       string                      `json:"spaceLeaf"`
	SpaceLeafIndex  int                         `json:"spaceLeafIndex"`
	SpaceBatchSize  uint64                      `json:"spaceBatchSize"`
	SpacePath       []string                    `json:"spacePath"`
	SpaceMerkleRoot string                      `json:"spaceMerkleRoot"`
	SpaceBatchSig   string                      `json:"spaceBatchSig"`
	SubmitterPub    string                      `json:"submitterPub"`
	HubProof        contracts.ProofBundle       `json:"hubProof"`
	HubAuthorship   *contracts.AnchorAuthorship `json:"hubAuthorship,omitempty"`
}

// CompositeVerifyOptions configures offline SPV verification of a CompositeNotarizationProof.
type CompositeVerifyOptions struct {
	Tracker           chaintracker.ChainTracker
	MinDepth          int
	OfflineStructural bool
	AllowUnsettled    bool
}

// VerifyCompositeNotarizationProof cryptographically verifies both Merkle levels, anti-CVE-2012-2459
// batch-size authentication, 0x03 Hub domain separation, and outer BSV SPV settlement.
func VerifyCompositeNotarizationProof(ctx context.Context, cnp *CompositeNotarizationProof, opts CompositeVerifyOptions) (string, error) {
	if cnp == nil {
		return "", errors.New("missing CompositeNotarizationProof")
	}
	if cnp.Version != 1 {
		return "", fmt.Errorf("unsupported CompositeNotarizationProof version %d", cnp.Version)
	}
	if cnp.SpaceBatchSize == 0 || cnp.SpaceBatchSize > contracts.MaxMerkleBatchSize {
		return "", errors.New("sponsored proof: spaceBatchSize out of bounds")
	}
	if len(cnp.SpacePath) > core.MaxMerkleProofDepth {
		return "", errors.New("sponsored proof: spacePath depth exceeds cap")
	}
	if cnp.SpaceLeafIndex < 0 || uint64(cnp.SpaceLeafIndex) >= cnp.SpaceBatchSize {
		return "", errors.New("sponsored proof: spaceLeafIndex outside spaceBatchSize")
	}
	if len(cnp.SpacePath) != core.HeightForLeafCount(int(cnp.SpaceBatchSize)) {
		return "", errors.New("sponsored proof: spacePath height mismatches committed spaceBatchSize")
	}
	leafBytes, err := hex.DecodeString(strings.TrimSpace(cnp.SpaceLeaf))
	if err != nil || len(leafBytes) != 32 {
		return "", errors.New("sponsored proof: spaceLeaf must be 32-byte hex")
	}
	sibs := make([][]byte, len(cnp.SpacePath))
	for i, s := range cnp.SpacePath {
		b, dErr := hex.DecodeString(strings.TrimSpace(s))
		if dErr != nil || len(b) != 32 {
			return "", errors.New("sponsored proof: spacePath sibling must be 32-byte hex")
		}
		sibs[i] = b
	}
	recomputedSpaceRoot, err := core.ReconstructRootChecked(leafBytes, &core.MerkleProof{
		Index:    cnp.SpaceLeafIndex,
		Siblings: sibs,
	})
	if err != nil {
		return "", fmt.Errorf("sponsored proof: reconstruct space root: %w", err)
	}
	wantRootHex := strings.ToLower(strings.TrimSpace(cnp.SpaceMerkleRoot))
	if core.ToHex(recomputedSpaceRoot) != wantRootHex {
		return "", errors.New("sponsored proof: recomputed SpaceMerkleRoot mismatch")
	}
	batchDigest, err := core.SponsoredSpaceBatchDigest(wantRootHex, cnp.SpaceBatchSize)
	if err != nil {
		return "", err
	}
	if err := core.FastVerifyStrictHex(strings.TrimSpace(cnp.SubmitterPub), strings.TrimSpace(cnp.SpaceBatchSig), batchDigest); err != nil {
		return "", fmt.Errorf("sponsored proof: spaceBatchSig invalid: %w", err)
	}
	hubLeafBytes, err := core.ComputeHubNotarizeLeaf(wantRootHex, strings.TrimSpace(cnp.SubmitterPub))
	if err != nil {
		return "", err
	}
	if !strings.EqualFold(core.ToHex(hubLeafBytes), strings.TrimSpace(cnp.HubProof.Leaf)) {
		return "", errors.New("sponsored proof: 0x03 Hub leaf does not match HubProof.Leaf")
	}
	anchorState, err := VerifySPVProofBundle(ctx, &cnp.HubProof, opts)
	if err != nil {
		return "", fmt.Errorf("sponsored proof hub anchor: %w", err)
	}
	if cnp.HubAuthorship == nil {
		return "", errors.New("sponsored proof: missing hubAuthorship signature (§4)")
	}
	if err := VerifyProofAuthorship(&cnp.HubProof, cnp.HubAuthorship); err != nil {
		return "", fmt.Errorf("sponsored proof hub authorship: %w", err)
	}
	return anchorState, nil
}

// VerifySPVProofBundle verifies a NektarAnchor ProofBundle structurally or against a ChainTracker.
func VerifySPVProofBundle(ctx context.Context, pb *contracts.ProofBundle, opts CompositeVerifyOptions) (string, error) {
	if pb == nil {
		return "", errors.New("missing ProofBundle")
	}
	if opts.OfflineStructural || opts.Tracker == nil {
		vr := contracts.VerifyFragmentStructural(*pb)
		if !vr.OK {
			return "", fmt.Errorf("SPV structural verify failed: %s", vr.Reason)
		}
		if opts.OfflineStructural || vr.Settled {
			return "mined", nil
		}
		return "unsettled", nil
	}
	vr := contracts.VerifyFragment(*pb, opts.Tracker)
	if vr.OK && vr.Settled {
		return "mined", nil
	}
	if opts.AllowUnsettled && vr.Reason == "Unsettled" && contracts.VerifyFragmentStructural(*pb).OK {
		return "unsettled", nil
	}
	return "", fmt.Errorf("SPV verify failed: %s", vr.Reason)
}

// VerifyProofAuthorship checks that an AnchorAuthorship signature matches its ProofBundle anchor fields.
func VerifyProofAuthorship(pb *contracts.ProofBundle, auth *contracts.AnchorAuthorship) error {
	if pb == nil || auth == nil {
		return errors.New("missing proof or authorship")
	}
	if err := contracts.VerifyAnchorAuthorship(*auth); err != nil {
		return err
	}
	if pb.Anchor.TxID != "" && auth.SpendTxID != "" && !strings.EqualFold(pb.Anchor.TxID, auth.SpendTxID) {
		return errors.New("authorship spendTxid mismatches ProofBundle anchor txid")
	}
	if pb.Anchor.R != "" && auth.RHex != "" && !strings.EqualFold(pb.Anchor.R, auth.RHex) {
		return errors.New("authorship R mismatches ProofBundle anchor R")
	}
	if pb.Anchor.Rp != "" && auth.RpHex != "" && !strings.EqualFold(pb.Anchor.Rp, auth.RpHex) {
		return errors.New("authorship Rp mismatches ProofBundle anchor Rp")
	}
	return nil
}
