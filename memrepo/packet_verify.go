package memrepo

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/lightwebinc/bcommon/guard"

	verifycore "github.com/kryptokrates/nektar-core/archive"
	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/chain"
	"github.com/kryptokrates/nektar-core/contracts"
	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/store"

	"github.com/kryptokrates/nektar-core/merkle"
)

func verifyPlaintextBlobContent(b BlobObject, opts PacketVerifyOpts, rep *PacketVerifyReport) bool {
	if len(b.Inline) > 0 {
		sum := sha256.Sum256(b.Inline)
		if !strings.EqualFold(hex.EncodeToString(sum[:]), b.ContentSHA256) && !core.VerifySegmentedBlobInline(b.Inline, b.ContentSHA256) {
			rep.OK = false
			rep.Reason = fmt.Sprintf("inline blob content sha256 mismatch for %q", b.Path)
			return false
		}
		return true
	}
	if b.ChirpURL == "" {
		return true
	}
	if opts.Objects == nil {
		if !opts.AllowMissingExternal {
			rep.OK = false
			rep.Reason = fmt.Sprintf("external CHIRP blob %q (%s) missing (no ObjectStore)", b.Path, b.ChirpURL)
			return false
		}
		rep.BlobsMissingExternal++
		return true
	}
	resolved, err := bstack.ResolveChirp(opts.Objects, b.ChirpURL)
	if err != nil {
		if opts.AllowMissingExternal && (errors.Is(err, os.ErrNotExist) || errors.Is(err, bstack.ErrChirpObjectMissing)) {
			rep.BlobsMissingExternal++
			return true
		}
		rep.OK = false
		rep.Reason = fmt.Sprintf("CHIRP blob %q missing or corrupt: %v", b.Path, err)
		return false
	}
	sum := sha256.Sum256(resolved)
	if !strings.EqualFold(hex.EncodeToString(sum[:]), b.ContentSHA256) {
		rep.OK = false
		rep.Reason = fmt.Sprintf("CHIRP blob content sha256 mismatch for %q", b.Path)
		return false
	}
	return true
}

func verifyPacketBlobs(cap *MemoryPacket, opts PacketVerifyOpts, rep *PacketVerifyReport) bool {
	for k, b := range cap.Blobs {
		wantH, err := ComputeBlobHash(b)
		if err != nil || !strings.EqualFold(wantH, b.BlobHash) || !strings.EqualFold(k, b.BlobHash) {
			rep.OK = false
			rep.Reason = fmt.Sprintf("blob hash mismatch for %q", b.Path)
			return false
		}
		if b.Redacted {
			// Hash-preserving erased/Cedar-redacted stub: verified by ComputeBlobHash above, tracked separately.
			rep.BlobsRedacted++
			continue
		}
		if !b.Encrypted {
			prevMissing := rep.BlobsMissingExternal
			if !verifyPlaintextBlobContent(b, opts, rep) {
				return false
			}
			if rep.BlobsMissingExternal > prevMissing {
				continue
			}
		}
		rep.BlobsVerified++
	}
	return true
}

func verifyPacketTrees(cap *MemoryPacket, rep *PacketVerifyReport) bool {
	for k, tr := range cap.Trees {
		if !strings.EqualFold(k, tr.TreeHash) {
			rep.OK = false
			rep.Reason = fmt.Sprintf("tree hash key mismatch for %s", k)
			return false
		}
		if err := VerifyTreeObject(tr); err != nil {
			rep.OK = false
			rep.Reason = fmt.Sprintf("tree hash mismatch for %s: %v", k, err)
			return false
		}
		if !verifyShardedSubtrees(k, tr, cap.Trees, rep) {
			return false
		}
		rep.TreesVerified++
	}
	return true
}

func verifyShardedSubtrees(treeHash string, tr TreeObject, allTrees map[string]TreeObject, rep *PacketVerifyReport) bool {
	for bk, subHash := range tr.Subtrees {
		sub, ok := allTrees[subHash]
		if !ok {
			rep.OK = false
			rep.Reason = fmt.Sprintf("sharded tree %s missing bucket %s (%s)", treeHash, bk, subHash)
			return false
		}
		if len(sub.Subtrees) > 0 {
			rep.OK = false
			rep.Reason = fmt.Sprintf("sharded tree %s bucket %s has nested subtrees", treeHash, bk)
			return false
		}
		for _, se := range sub.Entries {
			if TreeBucketKeyForVersion(tr.TreeVersion, se.Path) != bk {
				rep.OK = false
				rep.Reason = fmt.Sprintf("sharded tree %s entry %q placed in wrong bucket %s", treeHash, se.Path, bk)
				return false
			}
		}
	}
	return true
}

func verifyPacketTreeBindings(cap *MemoryPacket, _ bstack.ObjectStore, rep *PacketVerifyReport) bool {
	checkedRoots := make(map[string]bool, len(cap.Commits))
	rootHashes := make([]string, 0, len(cap.Commits)+len(cap.Trees))
	for _, c := range cap.Commits {
		if c.TreeHash != "" && !checkedRoots[c.TreeHash] {
			checkedRoots[c.TreeHash] = true
			rootHashes = append(rootHashes, c.TreeHash)
		}
	}
	for k, tr := range cap.Trees {
		if len(tr.Subtrees) == 0 && !checkedRoots[k] {
			rootHashes = append(rootHashes, k)
		}
	}
	for _, rootH := range rootHashes {
		entries, fErr := FlattenTreeFromMap(rootH, cap.Trees)
		if fErr != nil {
			rep.OK = false
			rep.Reason = fmt.Sprintf("flatten tree %s failed: %v", rootH, fErr)
			return false
		}
		for _, e := range entries {
			if b, ok := cap.Blobs[e.BlobHash]; ok && !strings.EqualFold(b.ContentSHA256, e.ContentSHA256) {
				rep.OK = false
				rep.Reason = fmt.Sprintf("tree entry %q contentSha256 mismatches blob", e.Path)
				return false
			}
		}
	}
	return true
}

func verifyPacketCommits(cap *MemoryPacket, rep *PacketVerifyReport) bool {
	seenCommits := make(map[string]bool, len(cap.Commits))
	if cap.BaseCommit != "" {
		seenCommits[cap.BaseCommit] = true
	}
	for _, c := range cap.Commits {
		if err := VerifyCommitObject(c); err != nil {
			rep.OK = false
			rep.Reason = fmt.Sprintf("commit %s invalid: %v", c.CommitHash, err)
			return false
		}
		if _, ok := cap.Trees[c.TreeHash]; !ok {
			rep.OK = false
			rep.Reason = fmt.Sprintf("commit %s references missing tree %s", c.CommitHash, c.TreeHash)
			return false
		}
		for _, p := range c.Parents {
			// Primary parent inside a full capsule must exist earlier in topological order (cross-repo
			// market parents carry RepoGenesis and may live in the seller's external repo).
			if p.RepoGenesis == "" && cap.BaseCommit == "" && !seenCommits[p.CommitHash] {
				rep.OK = false
				rep.Reason = fmt.Sprintf("commit %s references unknown parent %s", c.CommitHash, p.CommitHash)
				return false
			}
		}
		seenCommits[c.CommitHash] = true
		rep.CommitsVerified++
	}
	if cap.HeadCommit != "" && len(cap.Commits) > 0 && !seenCommits[cap.HeadCommit] {
		rep.OK = false
		rep.Reason = fmt.Sprintf("headCommit %s missing from capsule commits", cap.HeadCommit)
		return false
	}
	return true
}

func verifyPacketObjects(cap *MemoryPacket, opts PacketVerifyOpts, rep *PacketVerifyReport) bool {
	if !verifyPacketBlobs(cap, opts, rep) {
		return false
	}
	if !verifyPacketTrees(cap, rep) {
		return false
	}
	if !verifyPacketTreeBindings(cap, opts.Objects, rep) {
		return false
	}
	return verifyPacketCommits(cap, rep)
}

func verifyPacketTransitions(cap *MemoryPacket, rep *PacketVerifyReport) bool {
	return verifyPacketAutomaton(cap, rep)
}

type anchorChainCursor struct {
	prevRp        []byte
	prevStateQ    []byte
	hasPrevStateQ bool
	prevAnchorTx  *transaction.Transaction
	expectedN     int64
	isIncremental bool
}

func initAnchorChainCursor(cap *MemoryPacket, opts PacketVerifyOpts, rep *PacketVerifyReport) (anchorChainCursor, bool) {
	cur := anchorChainCursor{
		prevRp:        core.Zero32Bytes(),
		prevStateQ:    core.Zero32Bytes(),
		hasPrevStateQ: true,
		isIncremental: cap.BaseAnchorN >= 0 && len(cap.Anchors) > 0 && cap.Anchors[0].N == cap.BaseAnchorN+1,
	}
	if !cur.isIncremental {
		return cur, true
	}
	cur.hasPrevStateQ = false
	cur.expectedN = cap.BaseAnchorN + 1
	if opts.LocalBaseAnchor != nil && opts.LocalBaseAnchor.N == cap.BaseAnchorN {
		applyLocalBaseAnchorToCursor(opts.LocalBaseAnchor, &cur)
		return cur, true
	}
	if cap.AnchorConsistency == nil || len(cap.BaseMmrRoot) != 32 {
		rep.OK = false
		rep.Reason = fmt.Sprintf("incremental capsule starting at anchor n=%d requires LocalBaseAnchor(%d) or MMRConsistencyProof", cur.expectedN, cap.BaseAnchorN)
		return cur, false
	}
	return cur, true
}

func applyLocalBaseAnchorToCursor(base *store.BatchAnchor, cur *anchorChainCursor) {
	if rpBytes, err := hex.DecodeString(strings.TrimSpace(base.ChainedHex)); err == nil && len(rpBytes) == 32 {
		cur.prevRp = rpBytes
	}
	if qBytes, err := hex.DecodeString(strings.TrimSpace(base.StateHash)); err == nil && len(qBytes) == 32 {
		cur.prevStateQ = qBytes
		cur.hasPrevStateQ = true
	}
	if len(base.Beef) == 0 {
		return
	}
	if _, baseTx, _, err := guard.ParseBEEF(base.Beef, guard.DefaultBound); err == nil && baseTx != nil {
		cur.prevAnchorTx = baseTx
	}
}

func verifyAnchorStateFields(a store.BatchAnchor, st contracts.AnchorState, txID string, rep *PacketVerifyReport) bool {
	if rep.GenesisShardID == "" {
		rep.GenesisShardID = st.Shard
	} else if !strings.EqualFold(rep.GenesisShardID, st.Shard) {
		rep.OK = false
		rep.Reason = fmt.Sprintf("anchor n=%d shardId %s != genesis %s", a.N, st.Shard, rep.GenesisShardID)
		return false
	}
	if a.N < 0 || a.Size < 0 || st.N != uint64(a.N) || st.Size != uint64(a.Size) ||
		!strings.EqualFold(hex.EncodeToString(st.R), a.RootHex) ||
		!strings.EqualFold(hex.EncodeToString(st.Rp), a.ChainedHex) ||
		(a.StateHash != "" && !strings.EqualFold(hex.EncodeToString(st.StateHash), a.StateHash)) ||
		(a.MmrRoot != "" && !strings.EqualFold(hex.EncodeToString(st.MmrRoot), a.MmrRoot)) ||
		(txID != "" && txID != a.TxID) {
		rep.OK = false
		rep.Reason = fmt.Sprintf("anchor n=%d state mismatch vs NektarAnchor output", a.N)
		return false
	}
	return true
}

func recordSettledAnchor(rep *PacketVerifyReport, n int64, blockHeight uint32) {
	rep.SettledAnchors++
	rep.SettledByN[n] = true
	if rep.BlockHeightByN == nil {
		rep.BlockHeightByN = make(map[int64]int64)
	}
	rep.BlockHeightByN[n] = int64(blockHeight)
}

func matchesPreverifiedSingleAnchor(cap *MemoryPacket, isIncremental bool, a store.BatchAnchor, opts PacketVerifyOpts) bool {
	return len(cap.Anchors) == 1 && !isIncremental && opts.PreverifiedAnchor != nil &&
		opts.PreverifiedAnchor.State != nil && a.TxID == opts.PreverifiedAnchor.TxID &&
		sha256.Sum256(a.Beef) == opts.PreverifiedAnchor.BeefSHA256
}

func verifyPreverifiedSingleAnchor(a store.BatchAnchor, cur *anchorChainCursor, pre *PreverifiedAnchorHint, rep *PacketVerifyReport) bool {
	st := *pre.State
	if !verifyAnchorStateFields(a, st, "", rep) {
		return false
	}
	wantRp := core.ChainRpWithTag(st.Tag, cur.prevRp, st.R, st.Size)
	if !core.EqualBytes(wantRp, st.Rp) {
		rep.OK = false
		rep.Reason = fmt.Sprintf("anchor n=%d R' chain link broken", a.N)
		return false
	}
	if pre.Settled {
		recordSettledAnchor(rep, a.N, pre.BlockHeight)
	}
	cur.prevRp = st.Rp
	cur.expectedN++
	rep.AnchorsVerified++
	return true
}

func (cur *anchorChainCursor) verifyLink(
	idx int,
	cap *MemoryPacket,
	a store.BatchAnchor,
	st contracts.AnchorState,
	tx *transaction.Transaction,
	parsedBeef *transaction.Beef,
) string {
	if idx == 0 && cur.isIncremental && cur.prevAnchorTx == nil {
		// Standalone incremental checkpoint: verify MMR append-only consistency from BaseMmrRoot -> st.MmrRoot.
		if err := merkle.VerifyMMRConsistency(cap.BaseMmrRoot, st.MmrRoot, cap.AnchorConsistency); err != nil {
			return fmt.Sprintf("anchor n=%d MMR consistency proof invalid: %v", a.N, err)
		}
		return ""
	}
	wantRp := core.ChainRpWithTag(st.Tag, cur.prevRp, st.R, st.Size)
	if !core.EqualBytes(wantRp, st.Rp) {
		return fmt.Sprintf("anchor n=%d R' chain link broken", a.N)
	}
	if cur.hasPrevStateQ && len(a.BatchMetaJSON) > 0 {
		metaHash, ok := store.RecomputeBatchMetaHash(a.BatchMetaJSON)
		if !ok {
			return fmt.Sprintf("anchor n=%d malformed BatchMetaJSON", a.N)
		}
		wantQ := core.ChainStateQ(cur.prevStateQ, st.R, metaHash, st.MmrRoot)
		if !core.EqualBytes(wantQ, st.StateHash) {
			return fmt.Sprintf("anchor n=%d StateHash Q_n link broken", a.N)
		}
	}
	if cur.prevAnchorTx != nil {
		if lErr := contracts.VerifyAnchorUTXOLineageWithBEEF(cur.prevAnchorTx, tx, parsedBeef); lErr != nil {
			return fmt.Sprintf("anchor n=%d UTXO lineage broken: %v", a.N, lErr)
		}
	}
	return ""
}

func verifyAnchorMinedBUMP(
	ctx context.Context,
	a store.BatchAnchor,
	tx *transaction.Transaction,
	opts PacketVerifyOpts,
	rep *PacketVerifyReport,
) error {
	root, rErr := tx.MerklePath.ComputeRoot(tx.TxID())
	if rErr != nil || root == nil {
		rep.OK = false
		rep.Reason = fmt.Sprintf("anchor n=%d invalid BUMP", a.N)
		return nil //nolint:nilerr // verification failure is reported via PacketVerifyReport
	}
	if !opts.MemoryMode {
		if opts.Tracker == nil {
			return fmt.Errorf("memrepo: tracker required verifying capsule anchor %d: %w", a.N, chain.ErrTrackerUnavailable)
		}
		valid, vErr := opts.Tracker.IsValidRootForHeight(ctx, root, tx.MerklePath.BlockHeight)
		if vErr != nil {
			return fmt.Errorf("memrepo: header tracker error on anchor %d: %w", a.N, vErr)
		}
		if !valid {
			rep.OK = false
			rep.Reason = fmt.Sprintf("anchor n=%d BUMP root rejected by headers", a.N)
			return nil
		}
	}
	recordSettledAnchor(rep, a.N, tx.MerklePath.BlockHeight)
	return nil
}

func verifyAnchorBUMPOrSPV(
	ctx context.Context,
	a store.BatchAnchor,
	tx *transaction.Transaction,
	parsedBeef *transaction.Beef,
	opts PacketVerifyOpts,
	rep *PacketVerifyReport,
) error {
	if tx.MerklePath != nil {
		return verifyAnchorMinedBUMP(ctx, a, tx, opts, rep)
	}
	if opts.MemoryMode {
		return nil
	}
	if opts.Tracker == nil {
		return fmt.Errorf("memrepo: tracker required verifying unmined capsule anchor %d: %w", a.N, chain.ErrTrackerUnavailable)
	}
	if sErr := chain.VerifyTransactionSPV(ctx, tx, parsedBeef, opts.Tracker); sErr != nil {
		if errors.Is(sErr, chain.ErrTrackerUnavailable) {
			return sErr
		}
		rep.OK = false
		rep.Reason = fmt.Sprintf("unmined anchor n=%d failed carried-ancestry SPV: %v", a.N, sErr)
		return nil
	}
	return nil
}

func verifyPacketAnchors( //nolint:gocognit // linear anchor-chain UTXO + SPV + sponsored batch state machine
	ctx context.Context,
	cap *MemoryPacket,
	opts PacketVerifyOpts,
	rep *PacketVerifyReport,
) error {
	// 4. Verify contiguous BSV NektarAnchor AtomicBEEF + Rúnar state + STRICT UTXO SPEND LINEAGE
	//    (every successor spends prevTx:0 via NektarAnchor.Append() & passes post-Chronicle Script VM)
	//    + ChainRp + BUMP/SPV header proofs.
	cur, ok := initAnchorChainCursor(cap, opts, rep)
	if !ok {
		return nil
	}

	for idx, a := range cap.Anchors {
		if len(a.Beef) == 0 {
			rep.OK = false
			rep.Reason = fmt.Sprintf("anchor n=%d missing BEEF", a.N)
			return nil
		}
		if a.N != cur.expectedN {
			rep.OK = false
			rep.Reason = fmt.Sprintf("anchor batch gap: expected n=%d got %d", cur.expectedN, a.N)
			return nil
		}
		if isSponsored, _, bh, sErr := verifycore.VerifySponsoredBatchAnchor(ctx, a.RootHex, a.TxID, a.Size, a.BatchMetaJSON, a.Beef, verifycore.CompositeVerifyOptions{
			Tracker:           opts.Tracker,
			OfflineStructural: opts.MemoryMode || opts.Tracker == nil,
			AllowUnsettled:    true,
		}); isSponsored {
			if !applySponsoredPacketAnchor(idx == 0, a, bh, sErr, cap, &cur, rep) {
				return nil
			}
			continue
		}
		if matchesPreverifiedSingleAnchor(cap, cur.isIncremental, a, opts) {
			if !verifyPreverifiedSingleAnchor(a, &cur, opts.PreverifiedAnchor, rep) {
				return nil
			}
			continue
		}
		parsedBeef, tx, txHash, err := guard.ParseBEEF(a.Beef, guard.DefaultBound)
		if err != nil || tx == nil || txHash == nil || len(tx.Outputs) == 0 || tx.Outputs[0].LockingScript == nil {
			rep.OK = false
			rep.Reason = fmt.Sprintf("anchor n=%d invalid BEEF", a.N)
			return nil //nolint:nilerr // verification failure is reported via PacketVerifyReport
		}
		st, err := contracts.DecodeNektarAnchor(*tx.Outputs[0].LockingScript)
		if err != nil {
			rep.OK = false
			rep.Reason = fmt.Sprintf("anchor n=%d invalid NektarAnchor script: %v", a.N, err)
			return nil //nolint:nilerr // verification failure is reported via PacketVerifyReport
		}
		if !verifyAnchorStateFields(a, *st, txHash.String(), rep) {
			return nil
		}
		if reason := cur.verifyLink(idx, cap, a, *st, tx, parsedBeef); reason != "" {
			rep.OK = false
			rep.Reason = reason
			return nil
		}
		if err := verifyAnchorBUMPOrSPV(ctx, a, tx, parsedBeef, opts, rep); err != nil || !rep.OK {
			return err
		}
		cur.prevAnchorTx = tx
		cur.prevRp = st.Rp
		cur.prevStateQ = append([]byte(nil), st.StateHash...)
		cur.hasPrevStateQ = true
		cur.expectedN++
		rep.AnchorsVerified++
	}
	return nil
}

func indexFragmentInBatch(
	f store.FragmentRecord,
	wantLeaf string,
	anchorByN map[int64]store.BatchAnchor,
	fragsByBatch map[int64]map[int]string,
	rep *PacketVerifyReport,
) bool {
	if f.BatchN < 0 {
		return true
	}
	anc, ok := anchorByN[f.BatchN]
	if !ok {
		rep.OK = false
		rep.Reason = fmt.Sprintf("fragment seq=%d claims anchor batch n=%d missing from capsule", f.Seq, f.BatchN)
		return false
	}
	if f.AnchorTxID != "" && !strings.EqualFold(f.AnchorTxID, anc.TxID) {
		rep.OK = false
		rep.Reason = fmt.Sprintf("fragment seq=%d anchorTxid %s mismatches anchor n=%d (%s)", f.Seq, f.AnchorTxID, anc.N, anc.TxID)
		return false
	}
	if f.LeafIndex < 0 || f.LeafIndex >= anc.Size {
		rep.OK = false
		rep.Reason = fmt.Sprintf("fragment seq=%d leafIndex %d outside anchor n=%d size %d", f.Seq, f.LeafIndex, anc.N, anc.Size)
		return false
	}
	if fragsByBatch[f.BatchN] == nil {
		fragsByBatch[f.BatchN] = make(map[int]string)
	}
	if prevLeaf, dup := fragsByBatch[f.BatchN][f.LeafIndex]; dup && !strings.EqualFold(prevLeaf, wantLeaf) {
		rep.OK = false
		rep.Reason = fmt.Sprintf("duplicate conflicting fragment at batch n=%d leafIndex=%d", f.BatchN, f.LeafIndex)
		return false
	}
	fragsByBatch[f.BatchN][f.LeafIndex] = strings.ToLower(wantLeaf)
	return true
}

func verifyBatchSubsetProof(n int64, anc store.BatchAnchor, sp *SubsetDisclosureProof, batchFrags map[int]string, verifiedLeaves map[string]bool, rep *PacketVerifyReport) bool {
	if err := VerifySubsetProof(anc.RootHex, anc.Size, sp); err != nil {
		rep.OK = false
		rep.Reason = fmt.Sprintf("batch n=%d subset Merkle proof invalid: %v", n, err)
		return false
	}
	proofByIdx := make(map[int]string, len(sp.Leaves))
	for _, lp := range sp.Leaves {
		lHex := strings.ToLower(lp.Leaf)
		proofByIdx[lp.Index] = lHex
		verifiedLeaves[lHex] = true
	}
	for idx, leafHex := range batchFrags {
		if pLeaf, exists := proofByIdx[idx]; !exists || pLeaf != leafHex {
			rep.OK = false
			rep.Reason = fmt.Sprintf("fragment batch n=%d leafIndex=%d not proven in subset proof", n, idx)
			return false
		}
	}
	return true
}

func verifyBatchFullLeaves(n int64, anc store.BatchAnchor, batchMap map[int]string, verifiedLeaves map[string]bool, rep *PacketVerifyReport) bool {
	if len(batchMap) != anc.Size {
		rep.OK = false
		rep.Reason = fmt.Sprintf("batch n=%d has %d/%d leaves and no subset proof to verify Merkle root R", n, len(batchMap), anc.Size)
		return false
	}
	ordered := make([][]byte, anc.Size)
	for idx := 0; idx < anc.Size; idx++ {
		lHex, ok := batchMap[idx]
		if !ok {
			rep.OK = false
			rep.Reason = fmt.Sprintf("batch n=%d missing leafIndex %d for Merkle root R verification", n, idx)
			return false
		}
		lb, err := hex.DecodeString(lHex)
		if err != nil || len(lb) != 32 {
			rep.OK = false
			rep.Reason = fmt.Sprintf("batch n=%d invalid leaf hex at index %d", n, idx)
			return false
		}
		ordered[idx] = lb
		verifiedLeaves[lHex] = true
	}
	rebuiltRoot, err := merkle.MerkleRoot(ordered)
	if err != nil || !strings.EqualFold(hex.EncodeToString(rebuiltRoot), anc.RootHex) {
		rep.OK = false
		rep.Reason = fmt.Sprintf("batch n=%d fragment leaves Merkle root mismatches anchor R", n)
		return false
	}
	return true
}

func applySponsoredPacketAnchor(isFirst bool, a store.BatchAnchor, bh uint32, sErr error, cap *MemoryPacket, cur *anchorChainCursor, rep *PacketVerifyReport) bool { //nolint:revive // internal anchor-loop helper
	if sErr != nil {
		rep.OK = false
		rep.Reason = fmt.Sprintf("anchor n=%d sponsored verification failed: %v", a.N, sErr)
		return false
	}
	if a.Size < 0 {
		rep.OK = false
		rep.Reason = fmt.Sprintf("anchor n=%d invalid negative batch size %d", a.N, a.Size)
		return false
	}
	rBytes, err1 := hex.DecodeString(strings.TrimSpace(a.RootHex))
	rpBytes, err2 := hex.DecodeString(strings.TrimSpace(a.ChainedHex))
	if err1 != nil || err2 != nil || len(rBytes) != 32 || len(rpBytes) != 32 {
		rep.OK = false
		rep.Reason = fmt.Sprintf("anchor n=%d sponsored anchor invalid R/Rp hex", a.N)
		return false
	}
	if isFirst && cur.isIncremental && cur.prevAnchorTx == nil {
		mmrBytes, err3 := hex.DecodeString(strings.TrimSpace(a.MmrRoot))
		if err3 != nil || len(mmrBytes) != 32 || cap.AnchorConsistency == nil || len(cap.BaseMmrRoot) != 32 {
			rep.OK = false
			rep.Reason = fmt.Sprintf("incremental sponsored capsule at anchor n=%d missing MMR consistency proof", a.N)
			return false
		}
		if cErr := merkle.VerifyMMRConsistency(cap.BaseMmrRoot, mmrBytes, cap.AnchorConsistency); cErr != nil {
			rep.OK = false
			rep.Reason = fmt.Sprintf("anchor n=%d sponsored MMR consistency proof invalid: %v", a.N, cErr)
			return false
		}
	} else {
		wantRp := core.ChainRp(cur.prevRp, rBytes, uint64(a.Size))
		if !core.EqualBytes(wantRp, rpBytes) {
			rep.OK = false
			rep.Reason = fmt.Sprintf("anchor n=%d sponsored R' chain link broken", a.N)
			return false
		}
	}
	if bh > 0 {
		recordSettledAnchor(rep, a.N, bh)
	}
	cur.prevAnchorTx = nil
	cur.prevRp = rpBytes
	if sh, hErr := hex.DecodeString(strings.TrimSpace(a.StateHash)); hErr == nil && len(sh) == 32 {
		cur.prevStateQ = sh
		cur.hasPrevStateQ = true
	}
	cur.expectedN++
	rep.AnchorsVerified++
	return true
}

func verifyPacketFragmentsAndBatches(cap *MemoryPacket, rep *PacketVerifyReport) { //nolint:gocognit // sequential fragment commitment + batch Merkle inclusion pass
	// 5. Verify every fragment record in cap.Fragments: framed v2 HDP, mandatory provenance on plaintext,
	//    L1-bound TagLeaf commitment, AND cryptographic Merkle inclusion against verified NektarAnchor R_n / Size!
	anchorByN := make(map[int64]store.BatchAnchor, len(cap.Anchors))
	for _, a := range cap.Anchors {
		anchorByN[a.N] = a
	}
	fragsByBatch := make(map[int64]map[int]string)
	for _, f := range cap.Fragments {
		if f.Forgotten {
			if len(f.Data) > 0 || len(f.Ciphertext) > 0 || len(f.KeyedMeta) > 0 {
				rep.OK = false
				rep.Reason = fmt.Sprintf("forgotten fragment seq=%d retains unredacted payload bytes", f.Seq)
				return
			}
			lHex := strings.ToLower(strings.TrimSpace(f.Leaf))
			if b, dErr := hex.DecodeString(lHex); dErr != nil || len(b) != 32 {
				rep.OK = false
				rep.Reason = fmt.Sprintf("forgotten fragment seq=%d has invalid 32-byte leaf digest", f.Seq)
				return
			}
			if !indexFragmentInBatch(f, lHex, anchorByN, fragsByBatch, rep) {
				return
			}
			continue
		}
		wantLeaf, ok := verifyFragmentCommitment(f, rep)
		if !ok {
			return
		}
		if !indexFragmentInBatch(f, wantLeaf, anchorByN, fragsByBatch, rep) {
			return
		}
	}

	// 5b. Cryptographically verify Merkle inclusion of every anchored batch's disclosed leaves.
	verifiedLeavesByBatch := make(map[int64]map[string]bool)
	batchesToCheck := make(map[int64]bool)
	for n := range fragsByBatch {
		batchesToCheck[n] = true
	}
	for n := range cap.BatchProofs {
		batchesToCheck[n] = true
	}
	for n := range batchesToCheck {
		anc, ok := anchorByN[n]
		if !ok {
			rep.OK = false
			rep.Reason = fmt.Sprintf("batch proof or fragment references missing anchor n=%d", n)
			return
		}
		verifiedLeaves := make(map[string]bool)
		verifiedLeavesByBatch[n] = verifiedLeaves
		if sp := cap.BatchProofs[n]; sp != nil {
			if !verifyBatchSubsetProof(n, anc, sp, fragsByBatch[n], verifiedLeaves, rep) {
				return
			}
			continue
		}
		if !verifyBatchFullLeaves(n, anc, fragsByBatch[n], verifiedLeaves, rep) {
			return
		}
	}

	// 5c. Bind every anchored CommitObject to a verified anchor txid and Merkle-verified batch leaf.
	verifyCommitAnchorBindings(cap.Commits, anchorByN, verifiedLeavesByBatch, rep)
}

func verifyCommitAnchorBindings(
	commits []CommitObject,
	anchorByN map[int64]store.BatchAnchor,
	verifiedLeavesByBatch map[int64]map[string]bool,
	rep *PacketVerifyReport,
) {
	for _, c := range commits {
		if c.AnchorN < 0 && strings.TrimSpace(c.AnchorTxID) == "" {
			continue
		}
		anc, ok := anchorByN[c.AnchorN]
		if !ok {
			rep.OK = false
			rep.Reason = fmt.Sprintf("commit %s claims missing anchor batch n=%d", c.CommitHash, c.AnchorN)
			return
		}
		if c.AnchorTxID != "" && !strings.EqualFold(c.AnchorTxID, anc.TxID) {
			rep.OK = false
			rep.Reason = fmt.Sprintf("commit %s anchorTxid %s mismatches anchor n=%d (%s)", c.CommitHash, c.AnchorTxID, anc.N, anc.TxID)
			return
		}
		if strings.TrimSpace(c.FragmentLeaf) == "" || !verifiedLeavesByBatch[c.AnchorN][strings.ToLower(c.FragmentLeaf)] {
			rep.OK = false
			rep.Reason = fmt.Sprintf("commit %s fragmentLeaf is not Merkle-proven under anchor batch n=%d", c.CommitHash, c.AnchorN)
			return
		}
	}
}
