package contracts

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/spv"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/chaintracker"
	"github.com/lightwebinc/bcommon/guard"
	"github.com/lightwebinc/shard-common/pow"

	"github.com/kryptokrates/nektar-core/core"

	"github.com/kryptokrates/nektar-core/merkle"
	"github.com/kryptokrates/nektar-core/protocol"
)

// VerifyFragment performs full offline SPV verification of a ProofBundle using only block headers.
func VerifyFragment(bundle ProofBundle, tracker chaintracker.ChainTracker) VerifyResult {
	return VerifyFragmentCtx(context.Background(), bundle, tracker)
}

// VerifyFragmentCtx performs full offline SPV verification of a ProofBundle using ctx for header verification.
func VerifyFragmentCtx(ctx context.Context, bundle ProofBundle, tracker chaintracker.ChainTracker) VerifyResult {
	return VerifyFragmentWithDepth(ctx, bundle, tracker, 1)
}

// VerifyFragmentWithDepth performs full offline SPV verification of a ProofBundle requiring at least
// minDepth block confirmations against the witnessed header tip before returning OK:true, Settled:true.
func VerifyFragmentWithDepth(ctx context.Context, bundle ProofBundle, tracker chaintracker.ChainTracker, minDepth int) VerifyResult {
	if minDepth <= 0 {
		minDepth = 1
	}
	return verifyFragment(ctx, bundle, tracker, true, minDepth, nil)
}

// VerifyFragmentWithMemo verifies bundle using an optional per-batch memo cache (keyed by caller per batch)
// while still verifying this fragment's individual leaf -> R_n Merkle proof independently.
func VerifyFragmentWithMemo(ctx context.Context, bundle ProofBundle, tracker chaintracker.ChainTracker, minDepth int, memo *AnchorBatchMemo) (VerifyResult, *AnchorBatchMemo) {
	if minDepth <= 0 {
		minDepth = 1
	}
	if memo != nil && memo.State != nil &&
		memo.AnchorTxID != "" && memo.AnchorTxID == bundle.Anchor.TxID &&
		(memo.Result.Depth >= minDepth || (!memo.Result.OK && memo.Result.Reason != "InsufficientDepth")) {
		if vr := verifyFragmentLeafOnly(bundle, memo.State); !vr.OK {
			return vr, memo
		}
		return memo.Result, memo
	}
	var outMemo AnchorBatchMemo
	vr := verifyFragment(ctx, bundle, tracker, true, minDepth, &outMemo)
	if outMemo.State != nil {
		return vr, &outMemo
	}
	return vr, nil
}

// VerifyFragmentStructural verifies all cryptographic commitments in a ProofBundle (AnchorBEEF,
// Rúnar NektarAnchor locking script & state, batch Merkle path, ChainTail R' hash chain, and BUMP
// root computation) WITHOUT checking the BUMP root against a ChainTracker.
// MUST ONLY be used for cross-node tests on isolated ephemeral "memory" testchains; live networks
// MUST always call VerifyFragmentCtx/VerifyFragmentWithDepth with a real witnessed PoW ChainTracker.
func VerifyFragmentStructural(bundle ProofBundle) VerifyResult {
	return verifyFragment(context.Background(), bundle, nil, false, 1, nil)
}

// MaxMerkleBatchSize caps untrusted ProofBundle.Size to prevent integer-overflow or DoS.
const MaxMerkleBatchSize uint64 = 1 << 24

func verifyFragmentLeafOnly(bundle ProofBundle, state *AnchorState) VerifyResult {
	if bundle.Size == 0 || bundle.Size > MaxMerkleBatchSize {
		return VerifyResult{OK: false, Reason: "BadBundle", Detail: "batch size out of bounds"}
	}
	if len(bundle.Path) > merkle.MaxMerkleProofDepth {
		return VerifyResult{OK: false, Reason: "BadBundle", Detail: "merkle proof depth exceeds cap"}
	}
	if bundle.LeafIndex < 0 || uint64(bundle.LeafIndex) >= bundle.Size {
		return VerifyResult{OK: false, Reason: "BadBundle", Detail: "leafIndex outside batch size"}
	}
	if len(bundle.Path) != merkle.HeightForLeafCount(int(bundle.Size)) {
		return VerifyResult{OK: false, Reason: "BadBundle", Detail: "path height does not match committed batch size"}
	}
	leaf, err := hex.DecodeString(bundle.Leaf)
	if err != nil || len(leaf) != 32 {
		return VerifyResult{OK: false, Reason: "BadBundle", Detail: "leaf must be 32-byte hex"}
	}
	sibs := make([][]byte, len(bundle.Path))
	for i, s := range bundle.Path {
		b, err := hex.DecodeString(s)
		if err != nil || len(b) != 32 {
			return VerifyResult{OK: false, Reason: "BadBundle", Detail: "path sibling must be 32-byte hex"}
		}
		sibs[i] = b
	}
	recomputedR, err := merkle.ReconstructRootChecked(leaf, &merkle.MerkleProof{Index: bundle.LeafIndex, Siblings: sibs})
	if err != nil {
		return VerifyResult{OK: false, Reason: "BadBundle", Detail: err.Error()}
	}
	if state.Shard != bundle.Shard || state.N != bundle.N || state.Size != bundle.Size {
		return VerifyResult{OK: false, Reason: "AnchorFieldMismatch", Detail: "shard/n/size mismatch"}
	}
	if !core.EqualBytes(state.R, recomputedR) {
		return VerifyResult{OK: false, Reason: "LeafPathMismatch", Detail: "recomputed R_n != anchor R_n"}
	}
	return VerifyResult{OK: true}
}

func hydrateAnchorInputs(tx *transaction.Transaction, beef *transaction.Beef, visiting map[string]bool) bool {
	if tx == nil || tx.MerklePath != nil {
		return true
	}
	id := tx.TxID().String()
	if visiting[id] {
		return false
	}
	visiting[id] = true
	defer delete(visiting, id)
	for _, in := range tx.Inputs {
		if in == nil || in.SourceTXID == nil {
			return false
		}
		if in.SourceTransaction == nil && beef != nil {
			in.SourceTransaction = beef.FindTransaction(in.SourceTXID.String())
		}
		if in.SourceTransaction == nil {
			return false
		}
		if in.SourceTransaction.MerklePath == nil && !hydrateAnchorInputs(in.SourceTransaction, beef, visiting) {
			return false
		}
	}
	return true
}

func reconstructBundleRoot(leafHex string, leafIndex int, batchSize uint64, pathHex []string) ([]byte, *VerifyResult) {
	if batchSize == 0 || batchSize > MaxMerkleBatchSize {
		return nil, &VerifyResult{OK: false, Reason: "BadBundle", Detail: "batch size out of bounds"}
	}
	if len(pathHex) > merkle.MaxMerkleProofDepth {
		return nil, &VerifyResult{OK: false, Reason: "BadBundle", Detail: "merkle proof depth exceeds cap"}
	}
	if leafIndex < 0 || uint64(leafIndex) >= batchSize {
		return nil, &VerifyResult{OK: false, Reason: "BadBundle", Detail: "leafIndex outside batch size"}
	}
	if len(pathHex) != merkle.HeightForLeafCount(int(batchSize)) {
		return nil, &VerifyResult{OK: false, Reason: "BadBundle", Detail: "path height does not match committed batch size"}
	}
	leaf, err := hex.DecodeString(leafHex)
	if err != nil || len(leaf) != 32 {
		return nil, &VerifyResult{OK: false, Reason: "BadBundle", Detail: "leaf must be 32-byte hex"}
	}
	sibs := make([][]byte, len(pathHex))
	for i, s := range pathHex {
		b, dErr := hex.DecodeString(s)
		if dErr != nil || len(b) != 32 {
			return nil, &VerifyResult{OK: false, Reason: "BadBundle", Detail: "path sibling must be 32-byte hex"}
		}
		sibs[i] = b
	}
	recomputedR, err := merkle.ReconstructRootChecked(leaf, &merkle.MerkleProof{Index: leafIndex, Siblings: sibs})
	if err != nil {
		return nil, &VerifyResult{OK: false, Reason: "BadBundle", Detail: err.Error()}
	}
	return recomputedR, nil
}

func resolveChainTailLinkTx(i int, chainLen int, link AnchorLink, anchorTx *transaction.Transaction, parsedBeef *transaction.Beef) (*transaction.Transaction, *transaction.Beef, *VerifyResult) {
	switch {
	case i == chainLen-1:
		return anchorTx, parsedBeef, nil
	case len(link.AnchorBEEF) > 0:
		bObj, parsedLinkTx, linkHash, lErr := guard.ParseBEEF(link.AnchorBEEF, guard.DefaultBound)
		if lErr != nil || parsedLinkTx == nil || linkHash == nil || linkHash.String() != link.TxID {
			return nil, nil, &VerifyResult{OK: false, Reason: "UTXOLineageBroken", Detail: fmt.Sprintf("invalid chainTail anchorBEEF at n=%d", i)}
		}
		return parsedLinkTx, bObj, nil
	case parsedBeef != nil:
		return parsedBeef.FindTransaction(link.TxID), parsedBeef, nil
	default:
		return nil, nil, nil
	}
}

func verifyChainTailLinkState(i int, link AnchorLink, wantMmrHex, wantStateHex string, curLinkTx *transaction.Transaction, state *AnchorState, rBytes, rpBytes []byte) *VerifyResult {
	if len(curLinkTx.Outputs) == 0 || curLinkTx.Outputs[0] == nil || curLinkTx.Outputs[0].LockingScript == nil {
		return &VerifyResult{OK: false, Reason: "ChainInconsistent", Detail: fmt.Sprintf("chainTail tx at n=%d missing output 0", i)}
	}
	curSt, dErr := DecodeNektarAnchor(*curLinkTx.Outputs[0].LockingScript)
	if dErr != nil {
		return &VerifyResult{OK: false, Reason: "ChainInconsistent", Detail: fmt.Sprintf("chainTail tx at n=%d invalid NektarAnchor: %v", i, dErr)}
	}
	if curSt.Shard != state.Shard || curSt.OwnerPub != state.OwnerPub ||
		curSt.N != link.N || curSt.Size != link.Size ||
		!core.EqualBytes(curSt.R, rBytes) || !core.EqualBytes(curSt.Rp, rpBytes) ||
		(link.StateHash != "" && !strings.EqualFold(hex.EncodeToString(curSt.StateHash), link.StateHash)) ||
		(wantStateHex != "" && !strings.EqualFold(hex.EncodeToString(curSt.StateHash), wantStateHex)) ||
		(link.MmrRoot != "" && !strings.EqualFold(hex.EncodeToString(curSt.MmrRoot), link.MmrRoot)) ||
		(len(curSt.MmrRoot) == 32 && !core.EqualBytes(curSt.MmrRoot, core.Zero32Bytes()) && !strings.EqualFold(hex.EncodeToString(curSt.MmrRoot), wantMmrHex)) {
		return &VerifyResult{OK: false, Reason: "ChainInconsistent", Detail: fmt.Sprintf("chainTail tx at n=%d locking script state mismatches link fields", i)}
	}
	return nil
}

func chainTailCarriesBatchMeta(tail []AnchorLink) bool {
	for _, l := range tail {
		if strings.TrimSpace(l.BatchMetaHash) != "" {
			return true
		}
	}
	return false
}

func verifyChainTailStateQStep(i int, link AnchorLink, requireMeta bool, prevStateQ, rBytes, mmrRoot []byte) ([]byte, string, *VerifyResult) {
	metaTrim := strings.TrimSpace(link.BatchMetaHash)
	if metaTrim == "" {
		if requireMeta {
			return nil, "", &VerifyResult{OK: false, Reason: "ChainInconsistent", Detail: fmt.Sprintf("missing batchMetaHash at n=%d in Q_n chain", i)}
		}
		if link.StateHash != "" {
			stBytes, err := hex.DecodeString(link.StateHash)
			if err != nil || len(stBytes) != 32 {
				return nil, "", &VerifyResult{OK: false, Reason: "ChainInconsistent", Detail: fmt.Sprintf("invalid stateHash hex at n=%d", i)}
			}
			return stBytes, "", nil
		}
		return prevStateQ, "", nil
	}
	metaBytes, err := hex.DecodeString(metaTrim)
	if err != nil || len(metaBytes) != 32 {
		return nil, "", &VerifyResult{OK: false, Reason: "ChainInconsistent", Detail: fmt.Sprintf("invalid batchMetaHash hex at n=%d", i)}
	}
	wantQ := core.ChainStateQ(prevStateQ, rBytes, metaBytes, mmrRoot)
	wantQHex := hex.EncodeToString(wantQ)
	if link.StateHash != "" && !strings.EqualFold(link.StateHash, wantQHex) {
		return nil, "", &VerifyResult{OK: false, Reason: "ChainInconsistent", Detail: fmt.Sprintf("StateHash Q_n link broken at n=%d", i)}
	}
	return wantQ, wantQHex, nil
}

func hasLegacyUpgradeAfter(tail []AnchorLink, idx int) bool {
	for j := idx + 1; j < len(tail); j++ {
		if tail[j].ReanchorReason == protocol.ReanchorLegacyScriptUpgrade {
			return true
		}
	}
	return false
}

func verifyCustodyHandoffBoundary(prevTx, curTx *transaction.Transaction) error {
	if prevTx == nil || curTx == nil || len(prevTx.Outputs) == 0 || len(curTx.Outputs) == 0 ||
		prevTx.Outputs[0] == nil || curTx.Outputs[0] == nil ||
		prevTx.Outputs[0].LockingScript == nil || curTx.Outputs[0].LockingScript == nil {
		return errors.New("custody_handoff requires valid predecessor and successor NektarAnchor outputs")
	}
	prevSt, err := DecodeNektarAnchor(*prevTx.Outputs[0].LockingScript)
	if err != nil {
		return fmt.Errorf("custody_handoff decode prev anchor: %w", err)
	}
	curSt, err := DecodeNektarAnchor(*curTx.Outputs[0].LockingScript)
	if err != nil {
		return fmt.Errorf("custody_handoff decode next anchor: %w", err)
	}
	if curSt.N != prevSt.N+1 {
		return fmt.Errorf("custody_handoff must advance n by 1 (prev=%d next=%d)", prevSt.N, curSt.N)
	}
	if prevSt.Shard != curSt.Shard || prevSt.OwnerPub != curSt.OwnerPub {
		return errors.New("custody_handoff mutated immutable genesis shard/ownerPub")
	}
	if bytes.Equal(prevSt.OwnerPKH, curSt.OwnerPKH) {
		return errors.New("custody_handoff refused: ownerPkh unchanged (strict Append UTXO lineage required)")
	}
	return nil
}

func verifyChainTail(bundle ProofBundle, anchorTx *transaction.Transaction, parsedBeef *transaction.Beef, state *AnchorState) *VerifyResult {
	if len(bundle.ChainTail) == 0 {
		return &VerifyResult{OK: false, Reason: "ChainInconsistent", Detail: "empty chainTail"}
	}
	last := bundle.ChainTail[len(bundle.ChainTail)-1]
	txidStr := anchorTx.TxID().String()
	if last.TxID != bundle.Anchor.TxID || last.TxID != txidStr || last.N != state.N || last.Size != state.Size ||
		!strings.EqualFold(last.R, hex.EncodeToString(state.R)) || !strings.EqualFold(last.Rp, hex.EncodeToString(state.Rp)) ||
		(last.StateHash != "" && !strings.EqualFold(last.StateHash, hex.EncodeToString(state.StateHash))) ||
		(last.MmrRoot != "" && !strings.EqualFold(last.MmrRoot, hex.EncodeToString(state.MmrRoot))) {
		return &VerifyResult{OK: false, Reason: "ChainInconsistent", Detail: "chainTail head mismatches on-chain anchor"}
	}
	requireMeta := chainTailCarriesBatchMeta(bundle.ChainTail) || strings.TrimSpace(bundle.Anchor.BatchMetaHash) != ""
	if strings.TrimSpace(bundle.Anchor.BatchMetaHash) != "" && last.BatchMetaHash != "" &&
		!strings.EqualFold(bundle.Anchor.BatchMetaHash, last.BatchMetaHash) {
		return &VerifyResult{OK: false, Reason: "ChainInconsistent", Detail: "anchor batchMetaHash mismatches chainTail head"}
	}
	prevRp := core.Zero32Bytes()
	prevStateQ := core.Zero32Bytes()
	mmr, _ := merkle.NewMMR(nil)
	var prevLinkTx *transaction.Transaction
	var prevWasSponsored, prevWasLegacy bool
	for i, link := range bundle.ChainTail {
		if link.N != uint64(i) {
			return &VerifyResult{OK: false, Reason: "ChainInconsistent", Detail: fmt.Sprintf("gap at n=%d", i)}
		}
		rBytes, err1 := hex.DecodeString(link.R)
		rpBytes, err2 := hex.DecodeString(link.Rp)
		if err1 != nil || err2 != nil || len(rBytes) != 32 || len(rpBytes) != 32 {
			return &VerifyResult{OK: false, Reason: "ChainInconsistent", Detail: "invalid R/Rp hex in chainTail"}
		}
		if !core.EqualBytes(rpBytes, core.ChainRpWithTag(state.Tag, prevRp, rBytes, link.Size)) {
			return &VerifyResult{OK: false, Reason: "ChainInconsistent", Detail: fmt.Sprintf("R' link broken at n=%d", i)}
		}
		if _, mErr := mmr.Append(rBytes); mErr != nil {
			return &VerifyResult{OK: false, Reason: "ChainInconsistent", Detail: fmt.Sprintf("MMR append failed at n=%d", i)}
		}
		mmrRoot := mmr.Root()
		wantMmrHex := hex.EncodeToString(mmrRoot)
		if link.MmrRoot != "" && !strings.EqualFold(link.MmrRoot, wantMmrHex) {
			return &VerifyResult{OK: false, Reason: "ChainInconsistent", Detail: fmt.Sprintf("MmrRoot link broken at n=%d", i)}
		}
		nextQ, wantStateHex, qFail := verifyChainTailStateQStep(i, link, requireMeta && !hasLegacyUpgradeAfter(bundle.ChainTail, i), prevStateQ, rBytes, mmrRoot)
		if qFail != nil {
			return qFail
		}
		if link.Sponsored {
			if i == len(bundle.ChainTail)-1 {
				return &VerifyResult{OK: false, Reason: "ChainInconsistent", Detail: "direct NektarAnchor head cannot be marked sponsored"}
			}
			prevLinkTx = nil
			prevWasSponsored = true
			prevWasLegacy = false
			prevRp = rpBytes
			prevStateQ = nextQ
			continue
		}
		curLinkTx, curLinkBeef, fail := resolveChainTailLinkTx(i, len(bundle.ChainTail), link, anchorTx, parsedBeef)
		if fail != nil {
			return fail
		}
		if curLinkTx == nil {
			if len(bundle.ChainTail) > 1 {
				return &VerifyResult{OK: false, Reason: "UTXOLineageBroken", Detail: fmt.Sprintf("missing anchor transaction at n=%d to verify intermediate state and UTXO lineage", i)}
			}
		} else {
			isSpendableV4 := len(curLinkTx.Outputs) > 0 && curLinkTx.Outputs[0] != nil &&
				curLinkTx.Outputs[0].LockingScript != nil && IsSpendableNektarAnchorScript(*curLinkTx.Outputs[0].LockingScript)
			if !isSpendableV4 {
				if i == len(bundle.ChainTail)-1 || !hasLegacyUpgradeAfter(bundle.ChainTail, i) {
					return &VerifyResult{OK: false, Reason: "ChainInconsistent", Detail: fmt.Sprintf("chainTail tx at n=%d is not a spendable v4 NektarAnchor", i)}
				}
				prevLinkTx = nil
				prevWasLegacy = true
				prevWasSponsored = false
				prevRp = rpBytes
				prevStateQ = nextQ
				continue
			}
			if i > 0 {
				switch {
				case prevLinkTx != nil && link.ReanchorReason == protocol.ReanchorCustodyHandoff:
					if hErr := verifyCustodyHandoffBoundary(prevLinkTx, curLinkTx); hErr != nil {
						return &VerifyResult{OK: false, Reason: "UTXOLineageBroken", Detail: fmt.Sprintf("anchor n=%d %v", i, hErr)}
					}
				case prevLinkTx != nil:
					if lErr := VerifyAnchorUTXOLineageWithBEEF(prevLinkTx, curLinkTx, curLinkBeef); lErr != nil {
						return &VerifyResult{OK: false, Reason: "UTXOLineageBroken", Detail: fmt.Sprintf("anchor n=%d failed UTXO spend lineage: %v", i, lErr)}
					}
				case prevWasSponsored && (link.ReanchorReason == "" || link.ReanchorReason == protocol.ReanchorSponsoredUpgrade):
					// Valid transition from 0-sat Sponsored Hub batch to first direct v4 NektarAnchor UTXO.
				case prevWasLegacy && link.ReanchorReason == protocol.ReanchorLegacyScriptUpgrade:
					// Valid transition from pre-v4 non-spendable historical anchor to fresh v4 NektarAnchor UTXO.
				default:
					return &VerifyResult{OK: false, Reason: "UTXOLineageBroken", Detail: fmt.Sprintf("missing predecessor anchor transaction at n=%d to verify UTXO spend lineage", i-1)}
				}
			}
			if fail := verifyChainTailLinkState(i, link, wantMmrHex, wantStateHex, curLinkTx, state, rBytes, rpBytes); fail != nil {
				return fail
			}
			prevLinkTx = curLinkTx
			prevWasSponsored = false
			prevWasLegacy = false
		}
		prevRp = rpBytes
		prevStateQ = nextQ
	}
	return nil
}

func checkAnchorUnsettled(ctx context.Context, anchorTx *transaction.Transaction, parsedBeef *transaction.Beef, tracker chaintracker.ChainTracker, detail string) VerifyResult {
	ancestryOK := false
	if tracker != nil && hydrateAnchorInputs(anchorTx, parsedBeef, make(map[string]bool)) {
		if ok, sErr := spv.Verify(ctx, anchorTx, tracker, nil); sErr == nil && ok {
			ancestryOK = true
		}
	}
	return VerifyResult{
		OK:               false,
		Settled:          false,
		AncestryVerified: ancestryOK,
		AnchorState:      "broadcast",
		Reason:           "Unsettled",
		Detail:           detail,
	}
}

func verifyAnchorSettlement(ctx context.Context, anchorTx *transaction.Transaction, parsedBeef *transaction.Beef, tracker chaintracker.ChainTracker, checkHeaders bool, minDepth int) VerifyResult {
	if anchorTx.MerklePath == nil {
		if checkHeaders {
			// Safety invariant: NEVER return OK:true for unmined anchors.
			return checkAnchorUnsettled(ctx, anchorTx, parsedBeef, tracker, "anchor tx has no mined MerklePath (BUMP)")
		}
		return VerifyResult{OK: true, AnchorState: "broadcast"}
	}
	if len(anchorTx.MerklePath.Path) > merkle.MaxMerkleProofDepth {
		return VerifyResult{OK: false, Reason: "BEEFInvalid", Detail: "BUMP merkle path depth exceeds cap"}
	}
	root, err := anchorTx.MerklePath.ComputeRoot(anchorTx.TxID())
	if err != nil {
		return VerifyResult{OK: false, Reason: "BEEFInvalid", Detail: "merkle path compute root: " + err.Error()}
	}
	blockHeight := anchorTx.MerklePath.BlockHeight
	if !checkHeaders {
		return VerifyResult{OK: true, AnchorState: "broadcast", BlockHeight: blockHeight}
	}
	if tracker == nil {
		return VerifyResult{OK: false, Reason: "TrackerUnavailable", Detail: "no chain tracker configured to verify BUMP"}
	}
	valid, err := tracker.IsValidRootForHeight(ctx, root, blockHeight)
	if err != nil {
		return VerifyResult{OK: false, Settled: false, AnchorState: "broadcast", BlockHeight: blockHeight, Reason: "TrackerUnavailable", Detail: "header tracker error: " + err.Error()}
	}
	if !valid {
		return VerifyResult{OK: false, Settled: false, AnchorState: "broadcast", BlockHeight: blockHeight, Reason: "BEEFInvalid", Detail: "BUMP root not valid in header chain"}
	}
	depth, fail := checkConfirmationDepth(ctx, tracker, blockHeight, minDepth)
	if fail != nil {
		return *fail
	}
	return VerifyResult{OK: true, Settled: true, AncestryVerified: true, AnchorState: "mined", BlockHeight: blockHeight, Depth: depth}
}

// VerifyBlockHeaderForMerkleRoot validates a raw 80-byte (160-hex) Bitcoin/BSV block header against
// expectedRoot (bytes [36:68]) and PoW target difficulty (bytes [72:76]), returning its uint32 unix timestamp (bytes [68:72]).
func VerifyBlockHeaderForMerkleRoot(headerHex string, expectedRoot *chainhash.Hash) (int64, error) {
	raw, err := hex.DecodeString(strings.TrimSpace(headerHex))
	if err != nil || len(raw) != 80 {
		return 0, errors.New("block header must be 80 bytes (160 hex chars)")
	}
	if expectedRoot != nil && !bytes.Equal(raw[36:68], expectedRoot[:]) {
		return 0, errors.New("block header MerkleRoot [36:68] mismatches BUMP computed root")
	}
	if !pow.CheckHeader(raw, nil) {
		return 0, errors.New("block header failed PoW target check")
	}
	ts := int64(binary.LittleEndian.Uint32(raw[68:72]))
	if ts <= 0 {
		return 0, errors.New("block header carries non-positive timestamp")
	}
	return ts, nil
}

// VerifyAnchorTxBEEF parses an AtomicBEEF containing a NektarAnchor transaction, decodes output 0's
// on-chain AnchorState, and verifies SPV settlement (or structural validity when checkHeaders is false).
func VerifyAnchorTxBEEF(
	ctx context.Context,
	beef []byte,
	tracker chaintracker.ChainTracker,
	checkHeaders bool,
	minDepth int,
) (*AnchorState, VerifyResult) {
	parsedBeef, anchorTx, _, err := guard.ParseBEEF(beef, guard.DefaultBound)
	if err != nil || anchorTx == nil || len(anchorTx.Outputs) == 0 || anchorTx.Outputs[0] == nil || anchorTx.Outputs[0].LockingScript == nil {
		return nil, VerifyResult{OK: false, Reason: "BEEFInvalid", Detail: "failed to parse anchor AtomicBEEF"}
	}
	st, err := DecodeNektarAnchor(*anchorTx.Outputs[0].LockingScript)
	if err != nil {
		return nil, VerifyResult{OK: false, Reason: "AnchorDecodeInvalid", Detail: err.Error()}
	}
	vr := verifyAnchorSettlement(ctx, anchorTx, parsedBeef, tracker, checkHeaders, minDepth)
	return st, vr
}

func checkConfirmationDepth(ctx context.Context, tracker chaintracker.ChainTracker, blockHeight uint32, minDepth int) (int, *VerifyResult) {
	if minDepth <= 1 {
		return 1, nil
	}
	tip, tErr := tracker.CurrentHeight(ctx)
	if tErr != nil {
		return 0, &VerifyResult{OK: false, Settled: false, AncestryVerified: true, AnchorState: "mined", BlockHeight: blockHeight, Reason: "TrackerUnavailable", Detail: "header tip height error: " + tErr.Error()}
	}
	var depth int
	if tip >= blockHeight {
		depth = int(tip-blockHeight) + 1
	}
	if depth < minDepth {
		return depth, &VerifyResult{
			OK:               false,
			Settled:          false,
			AncestryVerified: true,
			AnchorState:      "mined",
			BlockHeight:      blockHeight,
			Depth:            depth,
			Reason:           "InsufficientDepth",
			Detail:           fmt.Sprintf("anchor confirmation depth %d < required settleDepth %d", depth, minDepth),
		}
	}
	return depth, nil
}

func verifyFragment(ctx context.Context, bundle ProofBundle, tracker chaintracker.ChainTracker, checkHeaders bool, minDepth int, memoOut *AnchorBatchMemo) VerifyResult {
	recomputedR, fail := reconstructBundleRoot(bundle.Leaf, bundle.LeafIndex, bundle.Size, bundle.Path)
	if fail != nil {
		return *fail
	}
	parsedBeef, anchorTx, _, err := guard.ParseBEEF(bundle.AnchorBEEF, guard.DefaultBound)
	if err != nil || anchorTx == nil {
		msg := "empty transaction"
		if err != nil {
			msg = err.Error()
		}
		return VerifyResult{OK: false, Reason: "BadBundle", Detail: "BEEF parse: " + msg}
	}
	outIdx := bundle.Anchor.OutputIndex
	if int(outIdx) >= len(anchorTx.Outputs) || anchorTx.Outputs[outIdx].LockingScript == nil {
		return VerifyResult{OK: false, Reason: "BadBundle", Detail: fmt.Sprintf("anchor tx missing output %d", outIdx)}
	}
	state, err := DecodeNektarAnchor(*anchorTx.Outputs[outIdx].LockingScript)
	if err != nil {
		return VerifyResult{OK: false, Reason: "BadBundle", Detail: err.Error()}
	}
	if state.Shard != bundle.Shard || state.N != bundle.N || state.Size != bundle.Size {
		return VerifyResult{OK: false, Reason: "AnchorFieldMismatch", Detail: "shard/n/size mismatch"}
	}
	if !core.EqualBytes(state.R, recomputedR) {
		return VerifyResult{OK: false, Reason: "LeafPathMismatch", Detail: "recomputed R_n != anchor R_n"}
	}
	// Validate ChainTail continuity BEFORE checking mined/unmined status so a forged unmined
	// ChainTail ALWAYS fails closed as ChainInconsistent (RED) rather than rendering Unsettled (AMBER).
	if fail := verifyChainTail(bundle, anchorTx, parsedBeef, state); fail != nil {
		return *fail
	}

	_ = chainhash.Hash{}
	vr := verifyAnchorSettlement(ctx, anchorTx, parsedBeef, tracker, checkHeaders, minDepth)
	if anchorTx.MerklePath != nil && strings.TrimSpace(bundle.Anchor.BlockHeaderHex) != "" {
		bumpRoot, rErr := anchorTx.MerklePath.ComputeRoot(anchorTx.TxID())
		if rErr != nil {
			return VerifyResult{OK: false, Reason: "BEEFInvalid", Detail: rErr.Error()}
		}
		hdrTime, hErr := VerifyBlockHeaderForMerkleRoot(bundle.Anchor.BlockHeaderHex, bumpRoot)
		if hErr != nil {
			return VerifyResult{OK: false, Reason: "HeaderMismatch", Detail: hErr.Error()}
		}
		if bundle.Anchor.HeaderTimeUnix > 0 && bundle.Anchor.HeaderTimeUnix != hdrTime {
			return VerifyResult{OK: false, Reason: "HeaderMismatch", Detail: "anchor headerTimeUnix mismatches 80-byte block header"}
		}
		vr.HeaderTimeUnix = hdrTime
	}
	if memoOut != nil {
		memoOut.State = state
		memoOut.AnchorTxID = anchorTx.TxID().String()
		memoOut.Result = vr
	}
	return vr
}

// LeafGovernanceMeta carries the governance/epistemic fragment fields bound into core.ComputeLeaf.
type LeafGovernanceMeta struct {
	RecordClass    string
	Level          int
	Public         bool
	Tainted        bool
	Distilled      bool
	DeltaPatchHash string
	OriginHash     string // optional 64-hex SHA-256(canonical origin_json)
}

// VerifyAnchoredMPEProof verifies a complete L1-bound selective-disclosure proof offline:
//  1. Verifies every disclosed field inside proof against mpeRootHex (WO 2022/100946 MPE).
//  2. Recomputes core.ComputeLeaf (binding HDP, CiphertextHash, MPERoot, ContentSHA256,
//     CommitHash, TransitionHash, and governance/epistemic metadata) and confirms bundle.Leaf.
//  3. Runs full SPV VerifyFragmentCtx(bundle, tracker) proving bundle.Leaf -> R_n -> NektarAnchor UTXO -> BUMP -> headers.
//
//nolint:revive // exported API signature
func VerifyAnchoredMPEProof(
	ctx context.Context,
	hdpHex string,
	ciphertextHashHex string,
	contentSHA256Hex string,
	mpeRootHex string,
	commitHashHex string,
	transitionHashHex string,
	proof *merkle.SelectiveDisclosureProof,
	bundle ProofBundle,
	tracker chaintracker.ChainTracker,
	meta LeafGovernanceMeta,
) VerifyResult {
	if err := merkle.VerifySelectiveDisclosure(mpeRootHex, proof); err != nil {
		return VerifyResult{OK: false, Reason: "MPEInvalid", Detail: err.Error()}
	}
	hdp, err := hex.DecodeString(strings.TrimSpace(hdpHex))
	if err != nil || len(hdp) != 32 {
		return VerifyResult{OK: false, Reason: "BadBundle", Detail: "hdpHex must be 32-byte hex"}
	}
	mpeRoot, err := hex.DecodeString(strings.TrimSpace(mpeRootHex))
	if err != nil || len(mpeRoot) != 32 {
		return VerifyResult{OK: false, Reason: "BadBundle", Detail: "mpeRootHex must be 32-byte hex"}
	}
	eh := core.ComputeEH(nil)
	if s := strings.TrimSpace(ciphertextHashHex); s != "" {
		b, dErr := hex.DecodeString(s)
		if dErr != nil || len(b) != 32 {
			return VerifyResult{OK: false, Reason: "BadBundle", Detail: "ciphertextHashHex must be 32-byte hex"}
		}
		eh = b
	}
	contentHash := core.Zero32Bytes()
	if s := strings.TrimSpace(contentSHA256Hex); s != "" {
		b, dErr := hex.DecodeString(s)
		if dErr != nil || len(b) != 32 {
			return VerifyResult{OK: false, Reason: "BadBundle", Detail: "contentSHA256Hex must be 32-byte hex"}
		}
		contentHash = b
	}
	commitHash := core.Zero32Bytes()
	if s := strings.TrimSpace(commitHashHex); s != "" {
		b, dErr := hex.DecodeString(s)
		if dErr != nil || len(b) != 32 {
			return VerifyResult{OK: false, Reason: "BadBundle", Detail: "commitHashHex must be 32-byte hex"}
		}
		commitHash = b
	}
	transHash := core.Zero32Bytes()
	if s := strings.TrimSpace(transitionHashHex); s != "" {
		b, dErr := hex.DecodeString(s)
		if dErr != nil || len(b) != 32 {
			return VerifyResult{OK: false, Reason: "BadBundle", Detail: "transitionHashHex must be 32-byte hex"}
		}
		transHash = b
	}
	deltaHash := core.Zero32Bytes()
	if s := strings.TrimSpace(meta.DeltaPatchHash); s != "" {
		b, dErr := hex.DecodeString(s)
		if dErr != nil || len(b) != 32 {
			return VerifyResult{OK: false, Reason: "BadBundle", Detail: "deltaPatchHash must be 32-byte hex"}
		}
		deltaHash = b
	}
	var originHash []byte
	if s := strings.TrimSpace(meta.OriginHash); s != "" {
		b, dErr := hex.DecodeString(s)
		if dErr != nil || len(b) != 32 {
			return VerifyResult{OK: false, Reason: "BadBundle", Detail: "originHash must be 32-byte hex"}
		}
		originHash = b
	}
	expectedLeaf := core.ComputeLeafWithEH(core.Fragment{
		HDP:            hdp,
		MPERoot:        mpeRoot,
		ContentSHA256:  contentHash,
		CommitHash:     commitHash,
		TransitionHash: transHash,
		RecordClass:    meta.RecordClass,
		Level:          meta.Level,
		Public:         meta.Public,
		Tainted:        meta.Tainted,
		Distilled:      meta.Distilled,
		DeltaPatchHash: deltaHash,
		OriginHash:     originHash,
	}, eh)
	if !strings.EqualFold(bundle.Leaf, hex.EncodeToString(expectedLeaf)) {
		return VerifyResult{OK: false, Reason: "MPELeafMismatch", Detail: "MPE/commit/transition root is not committed inside anchored leaf"}
	}
	return VerifyFragmentCtx(ctx, bundle, tracker)
}

// VerifyFragmentCompact verifies any historical fragment against the shard's HEAD NektarAnchor
// in O(log N) bytes via: Leaf -> BatchR -> MMRInclusionProof -> HeadAnchor.MmrRoot -> BUMP -> BlockHeaders.
func VerifyFragmentCompact(ctx context.Context, bundle CompactProofBundle, tracker chaintracker.ChainTracker, minDepth int) VerifyResult {
	if minDepth <= 0 {
		minDepth = 1
	}
	recomputedR, fail := reconstructBundleRoot(bundle.Leaf, bundle.LeafIndex, bundle.BatchSize, bundle.BatchPath)
	if fail != nil {
		return *fail
	}
	if bundle.BatchRoot != "" && !strings.EqualFold(bundle.BatchRoot, hex.EncodeToString(recomputedR)) {
		return VerifyResult{OK: false, Reason: "LeafPathMismatch", Detail: "recomputed batch R mismatches batchRoot"}
	}

	parsedBeef, headTx, _, err := guard.ParseBEEF(bundle.HeadAnchorBEEF, guard.DefaultBound)
	if err != nil || headTx == nil {
		return VerifyResult{OK: false, Reason: "BadBundle", Detail: "invalid headAnchorBEEF"}
	}
	outIdx := bundle.HeadAnchor.OutputIndex
	if int(outIdx) >= len(headTx.Outputs) || headTx.Outputs[outIdx] == nil || headTx.Outputs[outIdx].LockingScript == nil {
		return VerifyResult{OK: false, Reason: "BadBundle", Detail: "headAnchor missing output"}
	}
	headState, err := DecodeNektarAnchor(*headTx.Outputs[outIdx].LockingScript)
	if err != nil {
		return VerifyResult{OK: false, Reason: "BadBundle", Detail: err.Error()}
	}
	if headState.Shard != bundle.Shard || headState.N != bundle.HeadAnchor.N || headTx.TxID().String() != bundle.HeadAnchor.TxID {
		return VerifyResult{OK: false, Reason: "AnchorFieldMismatch", Detail: "headAnchor shard/n/txid mismatch"}
	}
	if bundle.MMRProof == nil || bundle.MMRProof.LeafIndex != bundle.BatchN || bundle.MMRProof.LeafCount != headState.N+1 {
		return VerifyResult{OK: false, Reason: "MMRInvalid", Detail: "MMR proof index/count does not match headAnchor N+1"}
	}
	if err := merkle.VerifyMMRInclusion(recomputedR, bundle.MMRProof, headState.MmrRoot); err != nil {
		return VerifyResult{OK: false, Reason: "MMRInvalid", Detail: err.Error()}
	}
	return verifyAnchorSettlement(ctx, headTx, parsedBeef, tracker, true, minDepth)
}
