package memengine

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/lightwebinc/bcommon/guard"

	"github.com/kryptokrates/nektar-core/chain"
	"github.com/kryptokrates/nektar-core/contracts"
	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/memrepo"
	policy "github.com/kryptokrates/nektar-core/guard"
	"github.com/kryptokrates/nektar-core/store"
	nwallet "github.com/kryptokrates/nektar-core/wallet"
)

func decodeHex32(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		return nil
	}
	return b
}

func (s *Service) resolveAnchorOwnerPKH(ctx context.Context) []byte {
	ownerPKH := core.Hash160(s.port.Signer().IdentityKey().Compressed())
	if fpkh, fErr := s.port.FundPKH(ctx); fErr == nil && len(fpkh) == 20 {
		ownerPKH = fpkh
	}
	return ownerPKH
}

type anchorDeployPlan struct {
	useFreshDeploy   bool
	reanchorReason   string
	reanchorFromTxID string
}

// planAnchorDeployment determines whether the next batch anchor must strictly spend the prior
// v4 NektarAnchor singleton UTXO via Append(), or legitimately deploy a fresh v4 NektarAnchor UTXO
// at N = nextN carrying the accumulated Rp / StateHash / MmrRoot across a verified boundary:
//   - empty anchor history (true genesis N = 0)
//   - prior batch was a 0-sat Sponsored Hub anchor (sponsored_upgrade)
//   - prior batch output 0 is not a spendable v4 NektarAnchor script or has legacy N/shard mismatch (legacy_script_upgrade)
//   - custody handoff in either direction (--wallet embedded <-> --wallet client BSV Desktop) when the active wallet has a distinct OwnerPKH and cannot sign the prior OwnerPKH (custody_handoff)
func (s *Service) planAnchorDeployment(ctx context.Context, anchors []store.BatchAnchor, shardID string) (anchorDeployPlan, error) {
	if len(anchors) == 0 {
		return anchorDeployPlan{useFreshDeploy: true}, nil
	}
	last := anchors[len(anchors)-1]
	if _, sponsored := decodeSponsoredBatchEnvelope(last.BatchMetaJSON); sponsored {
		return anchorDeployPlan{
			useFreshDeploy:   true,
			reanchorReason:   core.ReanchorSponsoredUpgrade,
			reanchorFromTxID: last.TxID,
		}, nil
	}
	prevTx := s.resolvePriorAnchorTx(last)
	if prevTx == nil || len(prevTx.Outputs) == 0 || prevTx.Outputs[0] == nil || prevTx.Outputs[0].LockingScript == nil {
		return anchorDeployPlan{}, fmt.Errorf("memory: cannot append anchor (%s, n=%d): prior NektarAnchor UTXO %s:0 unavailable", last.Shard, last.N+1, last.TxID)
	}
	if !contracts.IsSpendableNektarAnchorScript(*prevTx.Outputs[0].LockingScript) {
		return anchorDeployPlan{
			useFreshDeploy:   true,
			reanchorReason:   core.ReanchorLegacyScriptUpgrade,
			reanchorFromTxID: last.TxID,
		}, nil
	}
	prevSt, dErr := contracts.DecodeNektarAnchor(*prevTx.Outputs[0].LockingScript)
	if dErr != nil || prevSt.Shard != shardID || prevSt.N != uint64(max(last.N, 0)) {
		return anchorDeployPlan{ //nolint:nilerr // undecodable legacy anchor script intentionally triggers fresh covenant deploy
			useFreshDeploy:   true,
			reanchorReason:   core.ReanchorLegacyScriptUpgrade,
			reanchorFromTxID: last.TxID,
		}, nil
	}
	if s.port != nil && !s.port.CanSignCovenantPKH(ctx, prevSt.OwnerPKH) {
		curOwnerPKH := s.resolveAnchorOwnerPKH(ctx)
		rotatedAway := s.wasAnchorRotatedToPKH(last, prevTx, prevSt)
		if !rotatedAway && len(curOwnerPKH) == 20 && !bytes.Equal(prevSt.OwnerPKH, curOwnerPKH) {
			return anchorDeployPlan{
				useFreshDeploy:   true,
				reanchorReason:   core.ReanchorCustodyHandoff,
				reanchorFromTxID: last.TxID,
			}, nil
		}
		return anchorDeployPlan{}, fmt.Errorf("memory: cannot append anchor (%s, n=%d): local wallet cannot sign prior NektarAnchor ownerPKH %x", last.Shard, last.N+1, prevSt.OwnerPKH)
	}
	return anchorDeployPlan{useFreshDeploy: false}, nil
}

// wasAnchorRotatedToPKH reports whether the prior anchor transaction explicitly rotated
// ownership to a different OwnerPKH via NektarAnchor.Rotate (preserving N and Shard).
// Such explicit rotations must fail closed rather than silently re-deploying under custody_handoff.
func (s *Service) wasAnchorRotatedToPKH(last store.BatchAnchor, prevTx *transaction.Transaction, prevSt *contracts.AnchorState) bool {
	if prevTx == nil || prevSt == nil || len(last.Beef) == 0 || len(prevTx.Inputs) == 0 {
		return false
	}
	beef, err := transaction.NewBeefFromBytes(last.Beef)
	if err != nil {
		return false
	}
	in0 := prevTx.Inputs[0]
	if in0 == nil || in0.SourceTXID == nil {
		return false
	}
	srcTx := beef.FindTransaction(in0.SourceTXID.String())
	if srcTx == nil || int(in0.SourceTxOutIndex) >= len(srcTx.Outputs) {
		return false
	}
	srcOut := srcTx.Outputs[in0.SourceTxOutIndex]
	if srcOut == nil || srcOut.LockingScript == nil || !contracts.IsSpendableNektarAnchorScript(*srcOut.LockingScript) {
		return false
	}
	srcSt, err := contracts.DecodeNektarAnchor(*srcOut.LockingScript)
	if err != nil || srcSt == nil {
		return false
	}
	return srcSt.Shard == prevSt.Shard && srcSt.N == prevSt.N && !bytes.Equal(srcSt.OwnerPKH, prevSt.OwnerPKH)
}

func (s *Service) buildAnchorTx(ctx context.Context, anchors []store.BatchAnchor, plan anchorDeployPlan, params anchorTxParams) (*builtAnchorTx, error) {
	if !plan.useFreshDeploy && len(anchors) > 0 {
		return s.buildAppendAnchorTx(ctx, anchors[len(anchors)-1], params)
	}
	return s.buildGenesisAnchorTx(ctx, params)
}

func (s *Service) checkExistingPendingAnchor(ctx context.Context, shard string, nextN int64, shardID string) (*store.BatchAnchor, error) {
	existingPending, _ := s.db.ListPendingAnchors()
	for _, p := range existingPending {
		if p.Shard != shard || p.N != nextN {
			continue
		}
		if p.TxID == "" {
			if dErr := s.db.DeletePendingAnchor(p.Shard, p.N); dErr != nil {
				return nil, fmt.Errorf("memory: delete empty pending anchor (%s, n=%d): %w", p.Shard, p.N, dErr)
			}
			return nil, nil
		}
		recBatch, cleaned, wStatus, recErr := s.reconcilePendingAnchorLocked(ctx, p, shardID)
		if recErr != nil {
			return nil, recErr
		}
		if recBatch != nil {
			return recBatch, nil
		}
		if cleaned {
			return nil, nil
		}
		return nil, fmt.Errorf("memory: pending anchor (%s, n=%d, txid=%s, walletStatus=%q) still awaiting reconciliation", shard, nextN, p.TxID, wStatus)
	}
	return nil, nil
}

func (s *Service) resolvePriorAnchorTx(last store.BatchAnchor) *transaction.Transaction {
	if len(last.Beef) > 0 {
		if _, parsed, _, pErr := guard.ParseBEEF(last.Beef, guard.DefaultBound); pErr == nil && parsed != nil {
			return parsed
		}
	}
	if last.TxID != "" {
		return s.port.Tx(last.TxID)
	}
	return nil
}

type anchorTxParams struct {
	shard         string
	shardID       string
	genesisPubHex string
	ownerPKH      []byte
	nextN         int64
	leafCount     int
	root          []byte
	rp            []byte
	nextStateQ    []byte
	batchMetaHash []byte
	mmrRoot       []byte
}

type builtAnchorTx struct {
	tx         *transaction.Transaction
	beef       []byte
	fee        uint64
	spend      uint64
	nextStateQ []byte
}

func (s *Service) buildAppendAnchorTx(ctx context.Context, last store.BatchAnchor, p anchorTxParams) (*builtAnchorTx, error) {
	prevTx := s.resolvePriorAnchorTx(last)
	if prevTx == nil || len(prevTx.Outputs) == 0 || prevTx.Outputs[0] == nil || prevTx.Outputs[0].LockingScript == nil {
		return nil, fmt.Errorf("memory: cannot append anchor (%s, n=%d): prior NektarAnchor UTXO %s:0 unavailable", p.shard, p.nextN, last.TxID)
	}
	if !contracts.IsSpendableNektarAnchorScript(*prevTx.Outputs[0].LockingScript) {
		return nil, fmt.Errorf("memory: cannot append anchor (%s, n=%d): prior output %s:0 is not a spendable NektarAnchor UTXO", p.shard, p.nextN, last.TxID)
	}
	prevSt, dErr := contracts.DecodeNektarAnchor(*prevTx.Outputs[0].LockingScript)
	if dErr != nil {
		return nil, fmt.Errorf("memory: decode prior anchor (%s, n=%d): %w", p.shard, p.nextN, dErr)
	}
	if prevSt.Shard != p.shardID || prevSt.N != uint64(last.N) {
		return nil, fmt.Errorf("memory: prior anchor state mismatch (%s, got shard=%s n=%d want shard=%s n=%d)", p.shard, prevSt.Shard, prevSt.N, p.shardID, last.N)
	}
	// Compute nextStateQ directly from the on-chain prevSt.StateHash so script consensus always matches.
	nextSt, nErr := contracts.NextAnchorState(*prevSt, p.root, uint64(p.leafCount), p.batchMetaHash, p.mmrRoot)
	if nErr != nil {
		return nil, nErr
	}
	lockScript, eErr := contracts.EncodeAnchorLockingScript(nextSt)
	if eErr != nil {
		return nil, eErr
	}
	anchorSpec := &nwallet.OutputTagSpec{
		Basket: nwallet.BasketAnchors,
		Tags:   []string{"anchor", "shard:" + p.shard, fmt.Sprintf("batch:%d", p.nextN)},
		CustomInstructions: fmt.Sprintf(`{"v":1,"kind":"anchor","shard":%q,"shardId":%q,"n":%d,"size":%d,"R":%q,"Rp":%q,"Q":%q,"mmr":%q}`,
			p.shard, p.shardID, p.nextN, p.leafCount, hex.EncodeToString(p.root), hex.EncodeToString(p.rp), hex.EncodeToString(nextSt.StateHash), hex.EncodeToString(p.mmrRoot)),
	}
	meta := nwallet.ActionAnchorAppend(p.shard, p.nextN, p.leafCount)
	cRes, cErr := s.port.BuildCovenantSpendTx(ctx, chain.CovenantSpendRequest{
		InputTx:               prevTx,
		InputBEEF:             last.Beef,
		InputVout:             0,
		Outputs:               []*transaction.TransactionOutput{chain.AnchorOutput(lockScript)},
		UnlockingScriptLength: 5600,
		FuelFromWallet:        true,
		Description:           meta.Description,
		Labels:                meta.Labels,
		OutputSpec:            anchorSpec,
		BuildUnlock: func(spendTx *transaction.Transaction, changePKH []byte, changeSats uint64) (*script.Script, error) {
			return contracts.BuildAnchorAppendUnlock(
				ctx, spendTx, 0, prevTx.Outputs[0], p.root, uint64(p.leafCount),
				p.batchMetaHash, p.mmrRoot,
				changePKH, changeSats, s.port.SignCovenantSighash,
			)
		},
	})
	if cErr != nil {
		return nil, fmt.Errorf("memory: NektarAnchor.Append (%s, n=%d): %w", p.shard, p.nextN, cErr)
	}
	return &builtAnchorTx{
		tx:         cRes.Tx,
		beef:       cRes.BEEF,
		fee:        cRes.FeeSats,
		spend:      cRes.SpendSats,
		nextStateQ: nextSt.StateHash,
	}, nil
}

func (s *Service) buildGenesisAnchorTx(ctx context.Context, p anchorTxParams) (*builtAnchorTx, error) {
	batchN := uint64(max(p.nextN, int64(0))) //nolint:gosec // clamped non-negative batch index
	state := contracts.AnchorState{
		Shard:     p.shardID,
		OwnerPub:  p.genesisPubHex,
		OwnerPKH:  p.ownerPKH,
		N:         batchN,
		Size:      uint64(p.leafCount),
		R:         p.root,
		Rp:        p.rp,
		StateHash: p.nextStateQ,
		MmrRoot:   p.mmrRoot,
		Tag:       core.TagRPrime,
		Metanet:   true,
	}
	lockScript, err := contracts.EncodeAnchorLockingScript(state)
	if err != nil {
		return nil, err
	}
	anchorSpec := &nwallet.OutputTagSpec{
		Basket: nwallet.BasketAnchors,
		Tags:   []string{"anchor", "shard:" + p.shard, fmt.Sprintf("batch:%d", p.nextN)},
		CustomInstructions: fmt.Sprintf(`{"v":1,"kind":"anchor","shard":%q,"shardId":%q,"n":%d,"size":%d,"R":%q,"Rp":%q,"Q":%q,"mmr":%q}`,
			p.shard, p.shardID, p.nextN, p.leafCount, hex.EncodeToString(p.root), hex.EncodeToString(p.rp), hex.EncodeToString(p.nextStateQ), hex.EncodeToString(p.mmrRoot)),
	}
	meta := nwallet.ActionAnchorShard(p.shard, p.nextN, p.leafCount)
	tx, beef, fee, spend, err := s.port.BuildFundedTxWithBasket(ctx, []*transaction.TransactionOutput{chain.AnchorOutput(lockScript)}, meta.Description, meta.Labels, anchorSpec)
	if err != nil {
		return nil, err
	}
	return &builtAnchorTx{
		tx:         tx,
		beef:       beef,
		fee:        fee,
		spend:      spend,
		nextStateQ: p.nextStateQ,
	}, nil
}

func (s *Service) finalizeAnchorBEEF(ctx context.Context, txid string, beef []byte, tx *transaction.Transaction) ([]byte, bool, int64, error) {
	var settled bool
	var height int64
	if tx.MerklePath != nil {
		beef, settled, height = s.embedVerifiedAnchorBUMP(ctx, txid, beef, tx, tx.MerklePath, tx.MerklePath.BlockHeight)
	} else if s.port.Network() == "memory" {
		if mp, h, ok := s.port.Proof(ctx, txid); ok && mp != nil {
			beef, settled, height = s.embedVerifiedAnchorBUMP(ctx, txid, beef, tx, mp, h)
		}
	}
	if len(beef) == 0 {
		var bErr error
		beef, bErr = chain.SafeAtomicBEEF(tx)
		if bErr != nil {
			return nil, false, 0, fmt.Errorf("memory: encode AtomicBEEF: %w", bErr)
		}
	}
	return beef, settled, height, nil
}

func (s *Service) resolveSettledAnchorHeader(ctx context.Context, beef []byte, settled bool, height int64) (string, int64, int64) {
	if !settled || height <= 0 || len(beef) == 0 || s == nil || s.port == nil {
		return "", 0, 0
	}
	_, parsedTx, _, err := guard.ParseBEEF(beef, guard.DefaultBound)
	if err != nil || parsedTx == nil || parsedTx.MerklePath == nil {
		return "", 0, 0
	}
	bumpRoot, rErr := parsedTx.MerklePath.ComputeRoot(parsedTx.TxID())
	if rErr != nil || bumpRoot == nil {
		return "", 0, 0
	}
	raw80, hdrUnix, mtpUnix, hErr := s.port.BlockHeaderForRoot(ctx, uint32(height), bumpRoot) //nolint:gosec // consensus height fits uint32
	if hErr != nil || len(raw80) != 80 {
		return "", 0, 0
	}
	return hex.EncodeToString(raw80), hdrUnix, mtpUnix
}

func (s *Service) attachAnchorBlockHeaderMeta(ctx context.Context, metaJSON, beef []byte, settled bool, height int64) []byte {
	if len(metaJSON) == 0 {
		return metaJSON
	}
	var meta store.BatchAnchorMeta
	if json.Unmarshal(metaJSON, &meta) != nil {
		return metaJSON
	}
	meta.BlockHeaderHex, meta.HeaderTimeUnix, meta.MedianTimePast = s.resolveSettledAnchorHeader(ctx, beef, settled, height)
	updated, mErr := json.Marshal(meta)
	if mErr != nil {
		return metaJSON
	}
	return updated
}

func extractAnchorHeaderFields(metaJSON []byte) (headerHex string, headerTime int64) {
	if len(metaJSON) == 0 {
		return "", 0
	}
	var meta store.BatchAnchorMeta
	if json.Unmarshal(metaJSON, &meta) != nil {
		return "", 0
	}
	return meta.BlockHeaderHex, meta.HeaderTimeUnix
}

func (s *Service) buildAnchorBatchMetaStruct(shard string, prevStateQ, mmrRoot []byte) ([]byte, store.BatchAnchorMeta) {
	var treeHashBytes, policyHashBytes, ontologyHashBytes, stepQBytes []byte
	var treeHex, policyHex, ontologyHex, stepQHex, identityRootHex string
	if latestCommits, cErr := s.db.ListMemCommits(shard, "", 1); cErr == nil && len(latestCommits) > 0 && latestCommits[0].TreeHash != "" {
		treeHex = latestCommits[0].TreeHash
		treeHashBytes = decodeHex32(treeHex)
	}
	if pc := s.PolicyCommit(); pc != nil && pc.Hash != "" {
		policyHex = pc.Hash
		policyHashBytes = decodeHex32(policyHex)
	}
	if oh := s.OntologyHead(); oh != "" {
		ontologyHex = oh
		ontologyHashBytes = decodeHex32(ontologyHex)
	}
	if adjQ, _, adjErr := s.db.LatestAdjudicationPostStateRoot(shard); adjErr == nil && adjQ != "" {
		if b := decodeHex32(adjQ); b != nil && !core.EqualBytes(b, core.Zero32Bytes()) {
			stepQHex = adjQ
			stepQBytes = b
		}
	}
	if len(stepQBytes) == 0 {
		if trRow, qErr := s.db.GetLatestTransition(shard); qErr == nil && trRow.NextQ != "" {
			if b := decodeHex32(trRow.NextQ); b != nil && !core.EqualBytes(b, core.Zero32Bytes()) {
				stepQHex = trRow.NextQ
				stepQBytes = b
			}
		}
	}
	if idAnchors, iErr := s.db.ListAnchorSummaries(IdentityShard); iErr == nil && len(idAnchors) > 0 {
		identityRootHex = idAnchors[len(idAnchors)-1].RootHex
	}
	smtRootHex := s.RevocationSMTRoot()
	smtRootBytes := decodeHex32(smtRootHex)
	metaHash := core.ComputeBatchMetaHashWithState(treeHashBytes, policyHashBytes, ontologyHashBytes, stepQBytes, smtRootBytes)
	meta := store.BatchAnchorMeta{
		Version:           3,
		TreeHash:          treeHex,
		PolicyHash:        policyHex,
		OntologyHash:      ontologyHex,
		HeadStepStateQ:    stepQHex,
		RevocationSMTRoot: smtRootHex,
		IdentityRootHex:   identityRootHex,
		PrevStateQ:        core.ToHex(prevStateQ),
		MmrRoot:           core.ToHex(mmrRoot),
	}
	return metaHash, meta
}

type batchAuthSignInput struct {
	shard      string
	shardID    string
	nextN      int64
	nowUnix    int64
	batchSize  int
	root       []byte
	rp         []byte
	nextStateQ []byte
}

func (s *Service) finalizeSignedBatchMetaJSON(ctx context.Context, meta store.BatchAnchorMeta, in batchAuthSignInput) ([]byte, error) {
	meta.RootHex = core.ToHex(in.root)
	meta.RpHex = core.ToHex(in.rp)
	meta.StateHash = core.ToHex(in.nextStateQ)
	meta.BatchSize = in.batchSize
	if s.port == nil || in.shardID == "" {
		return json.Marshal(meta)
	}
	ownerPub := strings.ToLower(strings.TrimSpace(s.commitAuthorPubHex(ctx)))
	if ownerPub == "" {
		return json.Marshal(meta)
	}
	ts := max(in.nowUnix, int64(1))
	auth, err := contracts.SignBatchAuthorship(contracts.BatchAuthorshipSpec{
		Shard:         in.shardID,
		N:             uint64(max(in.nextN, int64(0))), //nolint:gosec // G115: clamped non-negative anchor sequence
		TimestampUnix: ts,
		RHex:          meta.RootHex,
		RpHex:         meta.RpHex,
		StateHashHex:  meta.StateHash,
	}, ownerPub, func(d []byte) ([]byte, error) {
		return s.port.SignDigest(ctx, d)
	})
	if err != nil {
		return nil, err
	}
	meta.AuthorPubHex = auth.OwnerPubHex
	meta.AuthorSigHex = auth.SigDERHex
	meta.AuthorTimeUnix = auth.TimestampUnix
	return json.Marshal(meta)
}

type anchorChainStep struct {
	nextN      int64
	rp         []byte
	prevStateQ []byte
	mmrRoot    []byte
}

func computeAnchorChainStep(anchors []store.BatchAnchor, root []byte, leafCount int) (anchorChainStep, error) {
	prevRp := core.Zero32Bytes()
	prevStateQ := core.Zero32Bytes()
	var nextN int64
	mmr, _ := core.NewMMR(nil)
	for _, a := range anchors {
		if rb := decodeHex32(a.RootHex); rb != nil {
			_, _ = mmr.Append(rb)
		}
	}
	_, _ = mmr.Append(root)
	mmrRoot := mmr.Root()

	if len(anchors) > 0 {
		last := anchors[len(anchors)-1]
		nextN = last.N + 1
		var err error
		prevRp, err = hex.DecodeString(last.ChainedHex)
		if err != nil {
			return anchorChainStep{}, err
		}
		if sq := decodeHex32(last.StateHash); sq != nil {
			prevStateQ = sq
		}
	}
	return anchorChainStep{
		nextN:      nextN,
		rp:         core.ChainRp(prevRp, root, uint64(leafCount)),
		prevStateQ: prevStateQ,
		mmrRoot:    mmrRoot,
	}, nil
}

func decodeUnanchoredLeaves(unanchored []store.FragmentRecord) ([][]byte, []int64, []byte, error) {
	leaves := make([][]byte, len(unanchored))
	seqs := make([]int64, len(unanchored))
	for i, f := range unanchored {
		lb, dErr := hex.DecodeString(f.Leaf)
		if dErr != nil {
			return nil, nil, nil, fmt.Errorf("memory: decode leaf seq=%d: %w", f.Seq, dErr)
		}
		leaves[i] = lb
		seqs[i] = f.Seq
	}
	root, err := core.MerkleRoot(leaves)
	if err != nil {
		return nil, nil, nil, err
	}
	return leaves, seqs, root, nil
}

// SetAnchorHoldCheck installs an optional predicate holding newly auto-captured fragments
// inside their 5-minute Undo grace window out of BSV batch notarization until the window matures.
func (s *Service) SetAnchorHoldCheck(fn func(space string, seq int64) bool) {
	if s == nil {
		return
	}
	s.anchorHoldMu.Lock()
	s.anchorHoldFn = fn
	s.anchorHoldMu.Unlock()
}

func (s *Service) filterAnchorableFragments(shard string, unanchored []store.FragmentRecord) []store.FragmentRecord {
	s.anchorHoldMu.RLock()
	holdFn := s.anchorHoldFn
	s.anchorHoldMu.RUnlock()
	if holdFn == nil || len(unanchored) == 0 {
		return unanchored
	}
	ready := make([]store.FragmentRecord, 0, len(unanchored))
	for _, f := range unanchored {
		if !holdFn(shard, f.Seq) {
			ready = append(ready, f)
		}
	}
	return ready
}

func (s *Service) ensureAdjudicationCheckpointFragmentLocked(ctx context.Context, shard string) error {
	unanchoredAdj, hasAdj, err := s.db.LatestUnanchoredAdjudicationTransition(shard)
	if err != nil || !hasAdj {
		return err
	}
	var tr core.AdjudicationTransition
	if err := json.Unmarshal(unanchoredAdj.BodyJSON, &tr); err != nil {
		return err
	}
	postQBytes := decodeHex32(tr.PostStateRoot)
	if len(postQBytes) != 32 {
		return fmt.Errorf("memory: invalid adjudication PostStateRoot %q", tr.PostStateRoot)
	}
	now := time.Now().Unix()
	authorPub := strings.ToLower(strings.TrimSpace(s.commitAuthorPubHex(ctx)))
	prov := core.Provenance{
		Source:      "adjudication",
		Time:        now,
		ModelID:     "nektar-robot-judge/mangle-go",
		SignerPub:   authorPub,
		SignerEpoch: s.SignerEpochForPub(authorPub),
	}
	if s.port != nil {
		if sig, sErr := s.port.SignDigest(ctx, core.ProvenanceDigest(unanchoredAdj.BodyJSON, prov)); sErr == nil {
			prov.Signature = sig
		}
	}
	hdp := core.ComputeHDPV2(unanchoredAdj.BodyJSON, prov)
	contentSHA := core.SHA256(unanchoredAdj.BodyJSON)
	leaf := core.ComputeTraceLeafEnvelope(hdp, contentSHA, postQBytes)
	return s.db.RunRepoTx(func(rt *store.RepoTx) error {
		_, _, aErr := rt.AppendFragment(store.FragmentRecord{
			Shard:          shard,
			RecordClass:    string(core.RecordClassTrace),
			Level:          0,
			Class:          ClassAdjudicationCheckpoint,
			Public:         true,
			HDP:            core.ToHex(hdp),
			Leaf:           core.ToHex(leaf),
			MPERoot:        core.ToHex(core.Zero32Bytes()),
			ContentSHA256:  core.ToHex(contentSHA),
			TransitionHash: tr.PostStateRoot,
			Ciphertext:     unanchoredAdj.BodyJSON,
			Data:           unanchoredAdj.BodyJSON,
			Provenance:     core.SerializeProvenance(prov),
			CreatedAt:      now,
		})
		return aErr
	})
}

// AnchorShard commits all unanchored fragments in shard into a real NektarAnchor BSV transaction,
// enforcing Merkle Automaton StateHash (Q_n) chaining and O(log N) MmrRoot accumulation on-chain,
// serialized per-shard with durable pre-broadcast pending_anchors persistence, guarded by SpendGuard.
func (s *Service) AnchorShard(ctx context.Context, shard string) (retBatch *store.BatchAnchor, retErr error) {
	// Serialize concurrent AnchorShard calls for the same shard on a dedicated anchor lock so
	// slow network I/O (15-45s Sponsored Notarization Hub calls) NEVER holds shardLocks and
	// NEVER starves concurrent Adjudicate / nektar gate / Remember calls.
	unlockAnchor := s.lockAnchor(shard)
	defer unlockAnchor()

	unlockShard := s.lockShard(shard)
	shardLocked := true
	releaseShard := func() {
		if shardLocked {
			unlockShard()
			shardLocked = false
		}
	}
	defer releaseShard()

	unanchored, err := s.db.ListUnanchored(shard)
	if err != nil {
		return nil, err
	}
	if len(unanchored) == 0 {
		if cErr := s.ensureAdjudicationCheckpointFragmentLocked(ctx, shard); cErr != nil {
			return nil, cErr
		}
		unanchored, err = s.db.ListUnanchored(shard)
		if err != nil || len(unanchored) == 0 {
			return nil, err
		}
	}
	unanchored = s.filterAnchorableFragments(shard, unanchored)
	if len(unanchored) == 0 {
		return nil, nil
	}
	leaves, seqs, root, err := decodeUnanchoredLeaves(unanchored)
	if err != nil {
		return nil, err
	}

	anchors, err := s.db.ListAnchors(shard)
	if err != nil {
		return nil, err
	}
	step, err := computeAnchorChainStep(anchors, root, len(leaves))
	if err != nil {
		return nil, err
	}
	batchMetaHash, batchMetaStruct := s.buildAnchorBatchMetaStruct(shard, step.prevStateQ, step.mmrRoot)
	nextStateQ := core.ChainStateQ(step.prevStateQ, root, batchMetaHash, step.mmrRoot)

	genesisPubHex, shardID, err := s.resolveRepoGenesis(ctx, shard, anchors)
	if err != nil {
		return nil, err
	}
	if recBatch, pErr := s.checkExistingPendingAnchor(ctx, shard, step.nextN, shardID); pErr != nil || recBatch != nil {
		return recBatch, pErr
	}

	now := time.Now().Unix()
	_, maxAdjSeq, _ := s.db.LatestAdjudicationPostStateRoot(shard)
	sponsorSpec := sponsorBatchIn{
		shard: shard, shardID: shardID, nextN: step.nextN, nowUnix: now,
		leaves: leaves, seqs: seqs, root: root, rp: step.rp,
		nextStateQ: nextStateQ, mmrRoot: step.mmrRoot, maxAdjSeq: maxAdjSeq, baseMetaStruct: batchMetaStruct,
	}
	if s.shouldSponsorZeroWalletSpace(shard) {
		releaseShard()
		return s.anchorShardViaSponsorRelay(ctx, sponsorSpec)
	}

	deployPlan, err := s.planAnchorDeployment(ctx, anchors, shardID)
	if err != nil {
		return nil, err
	}
	if deployPlan.reanchorReason != "" {
		batchMetaStruct.ReanchorReason = deployPlan.reanchorReason
		batchMetaStruct.ReanchorFromTxID = deployPlan.reanchorFromTxID
	}

	// Persist pending_anchors intent BEFORE building/broadcasting so a crash after broadcast is recoverable!
	batchMetaJSON, err := s.finalizeSignedBatchMetaJSON(ctx, batchMetaStruct, batchAuthSignInput{
		shard: shard, shardID: shardID, nextN: step.nextN, nowUnix: now, batchSize: len(leaves),
		root: root, rp: step.rp, nextStateQ: nextStateQ,
	})
	if err != nil {
		return nil, fmt.Errorf("memory: sign batch authorship (%s, n=%d): %w", shard, step.nextN, err)
	}
	if err := s.db.SavePendingAnchor(store.PendingAnchor{
		Shard:         shard,
		N:             step.nextN,
		Seqs:          seqs,
		RootHex:       core.ToHex(root),
		ChainedHex:    core.ToHex(step.rp),
		StateHash:     core.ToHex(nextStateQ),
		MmrRoot:       core.ToHex(step.mmrRoot),
		BatchMetaJSON: batchMetaJSON,
		CreatedAt:     now,
	}); err != nil {
		return nil, fmt.Errorf("memory: persist pending anchor: %w", err)
	}
	cleanupPending := true
	defer func() {
		if !cleanupPending {
			return
		}
		if dErr := s.db.DeletePendingAnchor(shard, step.nextN); dErr != nil {
			retErr = errors.Join(retErr, fmt.Errorf("memory: delete pending anchor (%s, n=%d): %w", shard, step.nextN, dErr))
		}
	}()

	params := anchorTxParams{
		shard: shard, shardID: shardID, genesisPubHex: genesisPubHex, ownerPKH: s.resolveAnchorOwnerPKH(ctx),
		nextN: step.nextN, leafCount: len(leaves), root: root, rp: step.rp,
		nextStateQ: nextStateQ, batchMetaHash: batchMetaHash, mmrRoot: step.mmrRoot,
	}
	built, err := s.buildAnchorTx(ctx, anchors, deployPlan, params)
	if err != nil {
		if !IsSystemShard(shard) && isInsufficientFundsAnchorErr(err) {
			if u, _ := s.activeSponsorRelay(); u != "" {
				// Clean up pending_anchors row under shard lock, then release shard lock before network relay.
				if dErr := s.db.DeletePendingAnchor(shard, step.nextN); dErr != nil {
					return nil, fmt.Errorf("memory: delete pending anchor before sponsor fallback: %w", dErr)
				}
				cleanupPending = false
				releaseShard()
				return s.anchorShardViaSponsorRelay(ctx, sponsorSpec)
			}
		}
		if errors.Is(err, nwallet.ErrBroadcastUnknown) {
			cleanupPending = false
		}
		return nil, err
	}

	if uErr := s.db.UpdatePendingAnchorTx(shard, step.nextN, built.tx.TxID().String(), built.beef); uErr != nil {
		cleanupPending = false
		return nil, fmt.Errorf("memory: persist pending anchor txid: %w", uErr)
	}
	// Release shardLocks before ARC broadcast & header/BEEF network I/O while keeping anchorLocks
	// held so concurrent Adjudicate / Remember / nektar gate calls NEVER stall on network latency.
	releaseShard()

	txid, err := s.port.Broadcast(ctx, built.tx, built.fee, built.spend)
	if err != nil {
		if !errors.Is(err, nwallet.ErrSpendRejected) {
			cleanupPending = false
		}
		return nil, err
	}
	cleanupPending = false

	beef, settled, height, err := s.finalizeAnchorBEEF(ctx, txid, built.beef, built.tx)
	if err != nil {
		return nil, err
	}
	batchMetaJSON = s.attachAnchorBlockHeaderMeta(ctx, batchMetaJSON, beef, settled, height)
	batch := store.BatchAnchor{
		Shard:         shard,
		ShardID:       shardID,
		N:             step.nextN,
		Size:          len(leaves),
		RootHex:       core.ToHex(root),
		ChainedHex:    core.ToHex(step.rp),
		StateHash:     core.ToHex(built.nextStateQ),
		MmrRoot:       core.ToHex(step.mmrRoot),
		BatchMetaJSON: batchMetaJSON,
		TxID:          txid,
		Beef:          beef,
		Settled:       settled,
		BlockHeight:   height,
		CreatedAt:     now,
	}
	unlockCommit := s.lockShard(shard)
	defer unlockCommit()
	if err := s.db.RecordBatchAnchor(batch, seqs); err != nil {
		return nil, err
	}
	markSeq := maxAdjSeq
	if markSeq == 0 {
		if _, latestSeq, aErr := s.db.LatestAdjudicationPostStateRoot(shard); aErr == nil && latestSeq > 0 {
			markSeq = latestSeq
		}
	}
	if markSeq > 0 {
		_ = s.db.MarkAdjudicationTransitionsAnchored(shard, markSeq, batch.N, batch.TxID)
	}
	s.recordAnchorTag(ctx, shard, batch)
	s.invalidateProjectionCache()
	return &batch, nil
}

// recordAnchorTag automatically pins an immutable signed Git checkpoint tag ("anchor/<N>")
// to the shard's current head commit so every BSV anchor batch is immediately addressable
// in ResolveCommitRef, RepoDiff, RepoBlame, ExportCapsule --since, and Recall --at.
func (s *Service) recordAnchorTag(ctx context.Context, shard string, batch store.BatchAnchor) {
	tagName := fmt.Sprintf("anchor/%d", batch.N)
	if _, err := s.db.GetMemTag(shard, tagName); err == nil {
		return
	}
	var headCommit string
	if br, err := s.db.GetMemBranch(shard, memrepo.DefaultBranch); err == nil && br.HeadCommit != "" {
		headCommit = br.HeadCommit
	} else if commits, err := s.db.ListMemCommits(shard, "", 1); err == nil && len(commits) > 0 {
		headCommit = commits[0].CommitHash
	}
	if headCommit == "" {
		return
	}
	msg := fmt.Sprintf("BSV NektarAnchor batch n=%d tx=%s", batch.N, batch.TxID)
	authorPub := s.commitAuthorPubHex(ctx)
	signable, _ := core.CanonicalJSON(map[string]any{
		"repo":       shard,
		"tag":        tagName,
		"commitHash": headCommit,
		"anchorTxid": batch.TxID,
		"anchorN":    batch.N,
		"message":    msg,
		"timestamp":  batch.CreatedAt,
	})
	var sigHex string
	if sigBytes, err := s.port.SignDigest(ctx, core.DSHA256(core.Concat([]byte("nektar:tag:v1"), signable))); err == nil {
		sigHex = hex.EncodeToString(sigBytes)
	}
	if err := s.db.SaveMemTag(store.MemTagRow{
		Repo:       shard,
		Tag:        tagName,
		CommitHash: headCommit,
		AnchorTxID: batch.TxID,
		AnchorN:    batch.N,
		Message:    msg,
		AuthorPub:  authorPub,
		Signature:  sigHex,
		CreatedAt:  batch.CreatedAt,
	}); err != nil {
		log.Printf("memory/anchor: save anchor tag %s on %s: %v", tagName, shard, err)
	}
}

// ProveCompact constructs an O(log N) MMR CompactProofBundle proving (shard, seq) directly against
// the shard's latest head NektarAnchor UTXO without shipping an O(N) ChainTail.
func (s *Service) ProveCompact(ctx context.Context, shard string, seq int64) (*contracts.CompactProofBundle, *contracts.VerifyResult, error) {
	return s.ProveCompactAuthorized(ctx, shard, seq, ownerPrincipal())
}

// ProveCompactAuthorized enforces Cedar read authorization before constructing an O(log N) CompactProofBundle.
func (s *Service) ProveCompactAuthorized(ctx context.Context, shard string, seq int64, principal policy.Principal) (*contracts.CompactProofBundle, *contracts.VerifyResult, error) {
	if err := ValidateShardName(shard, isOperatorPrincipal(principal)); err != nil {
		return nil, nil, err
	}
	rec, err := s.db.GetFragment(shard, seq)
	if err != nil {
		return nil, nil, err
	}
	if principal.ID == "" {
		principal = ownerPrincipal()
	}
	if dec, aErr := s.AuthorizeAction(principal, "read", policy.Resource{
		Type:  "Fragment",
		ID:    fmt.Sprintf("%s#%d", rec.Shard, rec.Seq),
		Level: int64(rec.Level),
		Shard: rec.Shard,
		Class: rec.Class,
	}); aErr != nil || !dec.Allow {
		if aErr != nil {
			return nil, nil, fmt.Errorf("memory: cedar compact-prove policy error: %w", aErr)
		}
		return nil, nil, fmt.Errorf("memory: cedar policy denied compact-prove on %s#%d", rec.Shard, rec.Seq)
	}
	if rec.BatchN < 0 {
		return nil, &contracts.VerifyResult{OK: false, AnchorState: "unanchored", Reason: "fragment not yet anchored"}, nil
	}
	leafHashes, err := s.db.ListBatchLeafHashes(shard, rec.BatchN)
	if err != nil {
		return nil, nil, err
	}
	leaves := make([][]byte, len(leafHashes))
	for i, lh := range leafHashes {
		lb, dErr := hex.DecodeString(lh)
		if dErr != nil {
			return nil, nil, dErr
		}
		leaves[i] = lb
	}
	mp, err := core.ComputeMerkleProof(leaves, rec.LeafIndex)
	if err != nil {
		return nil, nil, err
	}
	pathHex := make([]string, len(mp.Siblings))
	for i, p := range mp.Siblings {
		pathHex[i] = core.ToHex(p)
	}
	anchors, err := s.db.ListAnchors(shard)
	if err != nil {
		return nil, nil, err
	}
	if len(anchors) == 0 {
		return nil, nil, fmt.Errorf("memory: no anchors for shard %q", shard)
	}
	mmr, _ := core.NewMMR(nil)
	var target *store.BatchAnchor
	for i := range anchors {
		rb, rErr := hex.DecodeString(anchors[i].RootHex)
		if rErr != nil || len(rb) != 32 {
			return nil, nil, fmt.Errorf("memory: invalid anchor root hex at batch %d", anchors[i].N)
		}
		if _, aErr := mmr.Append(rb); aErr != nil {
			return nil, nil, aErr
		}
		if anchors[i].N == rec.BatchN {
			cp := anchors[i]
			target = &cp
		}
	}
	if target == nil {
		return nil, nil, fmt.Errorf("memory: missing anchor batch %d for shard %q", rec.BatchN, shard)
	}
	mmrProof, err := mmr.ProveInclusion(uint64(rec.BatchN))
	if err != nil {
		return nil, nil, err
	}
	head := anchors[len(anchors)-1]
	var headMetaHex string
	if mh, ok := store.RecomputeBatchMetaHash(head.BatchMetaJSON); ok {
		headMetaHex = core.ToHex(mh)
	}
	headHdrHex, headHdrTime := extractAnchorHeaderFields(head.BatchMetaJSON)
	bundle := &contracts.CompactProofBundle{
		Version:   1,
		Shard:     head.ShardID,
		BatchN:    uint64(target.N),
		BatchSize: uint64(target.Size),
		BatchRoot: target.RootHex,
		Leaf:      rec.Leaf,
		LeafIndex: rec.LeafIndex,
		BatchPath: pathHex,
		MMRProof:  mmrProof,
		HeadAnchor: contracts.AnchorLink{
			TxID:           head.TxID,
			OutputIndex:    0,
			N:              uint64(max(head.N, 0)),    //nolint:gosec // clamped >= 0
			Size:           uint64(max(head.Size, 0)), //nolint:gosec // clamped >= 0
			R:              head.RootHex,
			Rp:             head.ChainedHex,
			StateHash:      head.StateHash,
			BatchMetaHash:  headMetaHex,
			MmrRoot:        head.MmrRoot,
			BlockHeaderHex: headHdrHex,
			HeaderTimeUnix: headHdrTime,
		},
		HeadAnchorBEEF: head.Beef,
	}
	minDepth := 1
	if s.port != nil && s.port.SettleDepth() > 0 {
		minDepth = s.port.SettleDepth()
	}
	vr := contracts.VerifyFragmentCompact(ctx, *bundle, s.port.Tracker(), minDepth)
	return bundle, &vr, nil
}

// ConsistencyProof constructs an O(log N) MMR consistency proof proving that shard's history at
// anchor batch fromN (inclusive, 1-based prefix count = fromN+1) is an unmodified prefix of toN.
func (s *Service) ConsistencyProof(shard string, fromN, toN int64) (*core.MMRConsistencyProof, error) {
	if err := ValidateShardName(shard, true); err != nil {
		return nil, err
	}
	anchors, err := s.db.ListAnchorSummaries(shard)
	if err != nil {
		return nil, err
	}
	if len(anchors) == 0 {
		return nil, fmt.Errorf("memory: shard %q has no anchors", shard)
	}
	if toN < 0 {
		toN = anchors[len(anchors)-1].N
	}
	if fromN < 0 || fromN > toN || int(toN) >= len(anchors) {
		return nil, fmt.Errorf("memory: invalid consistency range [%d..%d] (anchor count %d)", fromN, toN, len(anchors))
	}
	mmr, _ := core.NewMMR(nil)
	for i := int64(0); i <= toN; i++ {
		rb, rErr := hex.DecodeString(anchors[i].RootHex)
		if rErr != nil || len(rb) != 32 {
			return nil, fmt.Errorf("memory: invalid anchor root at batch %d", i)
		}
		if _, aErr := mmr.Append(rb); aErr != nil {
			return nil, aErr
		}
	}
	return mmr.ProveConsistency(uint64(fromN+1), uint64(toN+1))
}

// ConsistencyProofRFC9162 constructs a domain-separated RFC 9162 (CT v2.0) append-only log consistency proof
// over shard's anchored batch roots from fromN (inclusive) to toN (inclusive).
func (s *Service) ConsistencyProofRFC9162(shard string, fromN, toN int64) (*core.RFC9162ConsistencyBundle, error) {
	if err := ValidateShardName(shard, true); err != nil {
		return nil, err
	}
	anchors, err := s.db.ListAnchorSummaries(shard)
	if err != nil {
		return nil, err
	}
	if len(anchors) == 0 {
		return nil, fmt.Errorf("memory: shard %q has no anchors", shard)
	}
	if toN < 0 {
		toN = anchors[len(anchors)-1].N
	}
	if fromN < 0 || fromN > toN || int(toN) >= len(anchors) {
		return nil, fmt.Errorf("memory: invalid consistency range [%d..%d] (anchor count %d)", fromN, toN, len(anchors))
	}
	entries := make([][]byte, toN+1)
	for i := int64(0); i <= toN; i++ {
		rb, rErr := hex.DecodeString(anchors[i].RootHex)
		if rErr != nil || len(rb) != 32 {
			return nil, fmt.Errorf("memory: invalid anchor root at batch %d", i)
		}
		entries[i] = rb
	}
	tr, err := core.BuildRFC9162Tree(entries)
	if err != nil {
		return nil, err
	}
	return tr.ProveConsistency(uint64(fromN+1), uint64(toN+1))
}

// ConsistencyProofRFC6962 is retained as a compatibility alias for ConsistencyProofRFC9162.
func (s *Service) ConsistencyProofRFC6962(shard string, fromN, toN int64) (*core.RFC9162ConsistencyBundle, error) {
	return s.ConsistencyProofRFC9162(shard, fromN, toN)
}

// ShardRFC9162Checkpoint signs an RFC 9162 / Merklon-style transparency-log checkpoint over shard's anchored batch roots.
func (s *Service) ShardRFC9162Checkpoint(ctx context.Context, shard string) (*core.RFC9162Checkpoint, error) {
	if err := ValidateShardName(shard, true); err != nil {
		return nil, err
	}
	anchors, err := s.db.ListAnchors(shard)
	if err != nil {
		return nil, err
	}
	if len(anchors) == 0 {
		return nil, fmt.Errorf("memory: shard %q has no anchors", shard)
	}
	entries := make([][]byte, len(anchors))
	for i, a := range anchors {
		rb, rErr := hex.DecodeString(a.RootHex)
		if rErr != nil || len(rb) != 32 {
			return nil, fmt.Errorf("memory: invalid anchor root at batch %d", i)
		}
		entries[i] = rb
	}
	tr, err := core.BuildRFC9162Tree(entries)
	if err != nil {
		return nil, err
	}
	_, shardID, err := s.resolveRepoGenesis(ctx, shard, anchors)
	if err != nil {
		return nil, err
	}
	signerPub, signerEpoch := s.activeSignerIdentity(ctx)
	if signerPub == "" {
		return nil, errors.New("memory: signing public key unavailable for RFC 9162 checkpoint")
	}
	last := anchors[len(anchors)-1]
	logID := fmt.Sprintf("nektar:%s:%s", s.port.Network(), shardID)
	return core.SignRFC9162Checkpoint(core.RFC9162Checkpoint{
		LogID:       logID,
		HashAlg:     tr.HashAlg(),
		TreeSize:    tr.Size(),
		RootHex:     tr.RootHex(),
		Timestamp:   time.Now().Unix(),
		AnchorTxID:  last.TxID,
		SignerPub:   signerPub,
		SignerEpoch: signerEpoch,
	}, func(digest []byte) ([]byte, error) {
		return s.port.SignDigest(ctx, digest)
	})
}

// resolveRepoGenesis returns the immutable 33-byte GenesisOwner pubkey hex and its 20-byte
// ShardID (hash160) for shard. Existing anchored shards preserve their established GenesisOwner;
// fresh Memory Repos derive a unique repo-scoped BRC-43 public key via Port.DeriveRepoGenesisPubKey
// so separate repositories never collide on-chain under one shared ShardID. Fails closed on derivation errors.
func (s *Service) resolveRepoGenesis(ctx context.Context, shard string, existingAnchors []store.BatchAnchor) (string, string, error) {
	// 1. Prefer established direct v4 NektarAnchor on-chain genesis (strictly skipping Sponsored Hub BEEFs,
	// whose output 0 carries the Hub's own OwnerPub/ShardID rather than this user's repo genesis!).
	var existingShardID string
	for _, a := range existingAnchors {
		if existingShardID == "" && a.ShardID != "" {
			existingShardID = a.ShardID
		}
		if _, sponsored := decodeSponsoredBatchEnvelope(a.BatchMetaJSON); sponsored {
			continue
		}
		if len(a.Beef) > 0 {
			if _, parsed, _, err := guard.ParseBEEF(a.Beef, guard.DefaultBound); err == nil && parsed != nil &&
				len(parsed.Outputs) > 0 && parsed.Outputs[0] != nil && parsed.Outputs[0].LockingScript != nil {
				if st, dErr := contracts.DecodeNektarAnchor(*parsed.Outputs[0].LockingScript); dErr == nil && st.OwnerPub != "" {
					return st.OwnerPub, st.Shard, nil
				}
			}
		}
	}
	// 2. Next prefer persisted repo branch genesis (ensures Sponsored -> Direct preserves exact repo pubkey).
	if br, err := s.db.GetMemBranch(shard, "main"); err == nil && br.GenesisPub != "" && br.GenesisShardID != "" {
		return br.GenesisPub, br.GenesisShardID, nil
	}
	if existingShardID != "" {
		if pub, dErr := s.port.DeriveRepoGenesisPubKey(ctx, shard, "main"); dErr == nil && pub != nil {
			pubBytes := pub.Compressed()
			if core.ShardIDFromPubkey(pubBytes) == existingShardID {
				return hex.EncodeToString(pubBytes), existingShardID, nil
			}
		}
		return s.port.IdentityPubHex(), existingShardID, nil
	}
	pub, err := s.port.DeriveRepoGenesisPubKey(ctx, shard, "main")
	if err != nil {
		return "", "", fmt.Errorf("memory: derive repo genesis pubkey for %q: %w", shard, err)
	}
	if pub == nil {
		return "", "", fmt.Errorf("memory: empty repo genesis pubkey for %q", shard)
	}
	pubBytes := pub.Compressed()
	pubHex := hex.EncodeToString(pubBytes)
	sid := core.ShardIDFromPubkey(pubBytes)
	if uErr := s.db.UpsertMemBranch(store.MemBranchRow{
		Repo:           shard,
		Branch:         "main",
		GenesisPub:     pubHex,
		GenesisShardID: sid,
		UpdatedAt:      time.Now().Unix(),
	}); uErr != nil {
		return "", "", fmt.Errorf("memory: persist genesis mem branch for %q: %w", shard, uErr)
	}
	return pubHex, sid, nil
}
