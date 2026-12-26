package archive

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/bsv-blockchain/go-sdk/transaction/chaintracker"
	"github.com/lightwebinc/bcommon/guard"

	"github.com/kryptokrates/nektar-core/contracts"
	"github.com/kryptokrates/nektar-core/core"

	"github.com/kryptokrates/nektar-core/merkle"
	"github.com/kryptokrates/nektar-core/protocol"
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

// VerifyCompositeSpaceToHubBinding cryptographically verifies the inner Space Merkle proof,
// anti-CVE-2012-2459 SpaceBatchSize signature, and 0x03 Hub leaf domain separation of cnp.
func VerifyCompositeSpaceToHubBinding(cnp *CompositeNotarizationProof) error {
	if cnp == nil {
		return errors.New("missing CompositeNotarizationProof")
	}
	if cnp.Version != 1 {
		return fmt.Errorf("unsupported CompositeNotarizationProof version %d", cnp.Version)
	}
	if cnp.SpaceBatchSize == 0 || cnp.SpaceBatchSize > contracts.MaxMerkleBatchSize {
		return errors.New("sponsored proof: spaceBatchSize out of bounds")
	}
	if len(cnp.SpacePath) > merkle.MaxMerkleProofDepth {
		return errors.New("sponsored proof: spacePath depth exceeds cap")
	}
	if cnp.SpaceLeafIndex < 0 || uint64(cnp.SpaceLeafIndex) >= cnp.SpaceBatchSize {
		return errors.New("sponsored proof: spaceLeafIndex outside spaceBatchSize")
	}
	if len(cnp.SpacePath) != merkle.HeightForLeafCount(int(cnp.SpaceBatchSize)) {
		return errors.New("sponsored proof: spacePath height mismatches committed spaceBatchSize")
	}
	leafBytes, err := hex.DecodeString(strings.TrimSpace(cnp.SpaceLeaf))
	if err != nil || len(leafBytes) != 32 {
		return errors.New("sponsored proof: spaceLeaf must be 32-byte hex")
	}
	sibs := make([][]byte, len(cnp.SpacePath))
	for i, s := range cnp.SpacePath {
		b, dErr := hex.DecodeString(strings.TrimSpace(s))
		if dErr != nil || len(b) != 32 {
			return errors.New("sponsored proof: spacePath sibling must be 32-byte hex")
		}
		sibs[i] = b
	}
	recomputedSpaceRoot, err := merkle.ReconstructRootChecked(leafBytes, &merkle.MerkleProof{
		Index:    cnp.SpaceLeafIndex,
		Siblings: sibs,
	})
	if err != nil {
		return fmt.Errorf("sponsored proof: reconstruct space root: %w", err)
	}
	wantRootHex := strings.ToLower(strings.TrimSpace(cnp.SpaceMerkleRoot))
	if core.ToHex(recomputedSpaceRoot) != wantRootHex {
		return errors.New("sponsored proof: recomputed SpaceMerkleRoot mismatch")
	}
	batchDigest, err := protocol.SponsoredSpaceBatchDigest(wantRootHex, cnp.SpaceBatchSize)
	if err != nil {
		return err
	}
	if err := core.FastVerifyStrictHex(strings.TrimSpace(cnp.SubmitterPub), strings.TrimSpace(cnp.SpaceBatchSig), batchDigest); err != nil {
		return fmt.Errorf("sponsored proof: spaceBatchSig invalid: %w", err)
	}
	hubLeafBytes, err := protocol.ComputeHubNotarizeLeaf(wantRootHex, strings.TrimSpace(cnp.SubmitterPub))
	if err != nil {
		return err
	}
	if !strings.EqualFold(core.ToHex(hubLeafBytes), strings.TrimSpace(cnp.HubProof.Leaf)) {
		return errors.New("sponsored proof: 0x03 Hub leaf does not match HubProof.Leaf")
	}
	return nil
}

// VerifyCompositeNotarizationProof cryptographically verifies both Merkle levels, anti-CVE-2012-2459
// batch-size authentication, 0x03 Hub domain separation, and outer BSV SPV settlement.
func VerifyCompositeNotarizationProof(ctx context.Context, cnp *CompositeNotarizationProof, opts CompositeVerifyOptions) (string, error) {
	if err := VerifyCompositeSpaceToHubBinding(cnp); err != nil {
		return "", err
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

type sponsoredBatchMetaWire struct {
	SponsoredEnvelope json.RawMessage `json:"sponsoredEnvelope,omitempty"`
}

type sponsoredBatchEnvelopeWire struct {
	ShardID        string                      `json:"shardId,omitempty"`
	BatchN         uint64                      `json:"batchN"`
	SpaceBatchSize uint64                      `json:"spaceBatchSize"`
	SpaceBatchSig  string                      `json:"spaceBatchSig"`
	SubmitterPub   string                      `json:"submitterPub"`
	HubLeaf        string                      `json:"hubLeaf"`
	HubProof       contracts.ProofBundle       `json:"hubProof"`
	HubAuthorship  *contracts.AnchorAuthorship `json:"hubAuthorship"`
}

// UpgradeHubProofBEEF returns a copy of pb with its AnchorBEEF upgraded to upgradedBeef when
// upgradedBeef is a valid AtomicBEEF for the exact same TxID carrying a mined MerklePath (BUMP).
// This allows RefreshAnchorProofs to upgrade 0-conf sponsored anchors to "mined" via BatchAnchor.Beef
// without mutating the user-signed BatchMetaJSON envelope.
func UpgradeHubProofBEEF(pb *contracts.ProofBundle, upgradedBeef []byte) (contracts.ProofBundle, error) {
	if pb == nil {
		return contracts.ProofBundle{}, errors.New("missing ProofBundle")
	}
	out := *pb
	if len(upgradedBeef) == 0 {
		return out, nil
	}
	_, tx, txHash, err := guard.ParseBEEF(upgradedBeef, guard.DefaultBound)
	if err != nil || tx == nil {
		return out, fmt.Errorf("invalid upgraded anchor BEEF: %w", err)
	}
	gotTxID := tx.TxID().String()
	if txHash != nil && txHash.String() != "" {
		gotTxID = txHash.String()
	}
	wantTxID := strings.TrimSpace(pb.Anchor.TxID)
	if wantTxID != "" && !strings.EqualFold(gotTxID, wantTxID) {
		return out, fmt.Errorf("upgraded anchor BEEF txid %s mismatches HubProof.Anchor.TxID %s", gotTxID, wantTxID)
	}
	if tx.MerklePath == nil {
		return out, nil
	}
	out.AnchorBEEF = upgradedBeef
	out.Anchor.AnchorBEEF = upgradedBeef
	if len(out.ChainTail) > 0 {
		tail := make([]contracts.AnchorLink, len(out.ChainTail))
		copy(tail, out.ChainTail)
		tail[len(tail)-1].AnchorBEEF = upgradedBeef
		out.ChainTail = tail
	}
	return out, nil
}

// VerifySponsoredBatchAnchor detects and cryptographically verifies a Zero-Wallet Sponsored
// Notarization anchor (stored in BatchMetaJSON.sponsoredEnvelope) inside a canonical MemoryPacket. When upgradedBeef carries a mined BUMP for the same Hub anchor TxID (populated
// by RefreshAnchorProofs), it is overlaid before SPV verification without altering signed metadata.
// Returns isSponsored=false when batchMetaJSON has no sponsoredEnvelope.
func VerifySponsoredBatchAnchor(
	ctx context.Context,
	rootHex, txID string,
	batchSize int,
	batchMetaJSON []byte,
	upgradedBeef []byte,
	opts CompositeVerifyOptions,
) (isSponsored bool, anchorState string, blockHeight uint32, err error) {
	if len(batchMetaJSON) == 0 {
		return false, "", 0, nil
	}
	var meta sponsoredBatchMetaWire
	if jErr := json.Unmarshal(batchMetaJSON, &meta); jErr != nil || len(meta.SponsoredEnvelope) == 0 || string(meta.SponsoredEnvelope) == "null" {
		return false, "", 0, nil //nolint:nilerr // non-sponsored legacy metadata JSON simply means not a sponsored batch
	}
	var env sponsoredBatchEnvelopeWire
	if jErr := json.Unmarshal(meta.SponsoredEnvelope, &env); jErr != nil {
		return true, "", 0, fmt.Errorf("invalid sponsoredEnvelope JSON: %w", jErr)
	}
	if batchSize <= 0 || env.SpaceBatchSize == 0 || uint64(batchSize) != env.SpaceBatchSize || env.SpaceBatchSize > contracts.MaxMerkleBatchSize {
		return true, "", 0, errors.New("sponsored batch size mismatch or out of bounds")
	}
	digest, dErr := protocol.SponsoredSpaceBatchDigest(rootHex, env.SpaceBatchSize)
	if dErr != nil {
		return true, "", 0, fmt.Errorf("sponsored batch digest: %w", dErr)
	}
	if sErr := core.FastVerifyStrictHex(env.SubmitterPub, env.SpaceBatchSig, digest); sErr != nil {
		return true, "", 0, fmt.Errorf("sponsored spaceBatchSig invalid: %w", sErr)
	}
	hubLeafBytes, hErr := protocol.ComputeHubNotarizeLeaf(rootHex, env.SubmitterPub)
	if hErr != nil {
		return true, "", 0, fmt.Errorf("sponsored hub leaf: %w", hErr)
	}
	hubLeafHex := core.ToHex(hubLeafBytes)
	if env.HubLeaf != "" && !strings.EqualFold(hubLeafHex, strings.TrimSpace(env.HubLeaf)) {
		return true, "", 0, errors.New("sponsored 0x03 hubLeaf mismatch")
	}
	if !strings.EqualFold(hubLeafHex, strings.TrimSpace(env.HubProof.Leaf)) {
		return true, "", 0, errors.New("sponsored 0x03 hubLeaf does not match HubProof.Leaf")
	}
	if txID != "" && !strings.EqualFold(strings.TrimSpace(txID), strings.TrimSpace(env.HubProof.Anchor.TxID)) {
		return true, "", 0, errors.New("sponsored anchor txid mismatches HubProof.Anchor.TxID")
	}
	hubProof, uErr := UpgradeHubProofBEEF(&env.HubProof, upgradedBeef)
	if uErr != nil {
		return true, "", 0, fmt.Errorf("sponsored hub anchor beef: %w", uErr)
	}
	anchorState, spvErr := VerifySPVProofBundle(ctx, &hubProof, opts)
	if spvErr != nil {
		return true, "", 0, fmt.Errorf("sponsored hub anchor: %w", spvErr)
	}
	if env.HubAuthorship == nil {
		return true, "", 0, errors.New("sponsored anchor missing hubAuthorship signature")
	}
	if aErr := VerifyProofAuthorship(&hubProof, env.HubAuthorship); aErr != nil {
		return true, "", 0, fmt.Errorf("sponsored hub authorship: %w", aErr)
	}
	if len(hubProof.AnchorBEEF) > 0 {
		if _, tx, _, pErr := guard.ParseBEEF(hubProof.AnchorBEEF, guard.DefaultBound); pErr == nil && tx != nil && tx.MerklePath != nil {
			blockHeight = tx.MerklePath.BlockHeight
		}
	}
	return true, anchorState, blockHeight, nil
}
