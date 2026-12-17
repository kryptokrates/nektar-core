package memengine

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/lightwebinc/bcommon/guard"

	"github.com/kryptokrates/nektar-core/chain"
	"github.com/kryptokrates/nektar-core/contracts"
	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/store"
)

// embedVerifiedAnchorBUMP verifies mp against witnessed headers, attaches tx.MerklePath = mp,
// and re-encodes strict AtomicBEEF(false). Returns settled=true ONLY if the returned BEEF
// actually embeds the verified BUMP; never persists Settled=true with a BUMP-less BEEF.
func (s *Service) embedVerifiedAnchorBUMP(
	ctx context.Context,
	txid string,
	existingBeef []byte,
	tx *transaction.Transaction,
	mp *transaction.MerklePath,
	height uint32,
) ([]byte, bool, int64) {
	if mp == nil {
		return existingBeef, false, 0
	}
	if height == 0 {
		height = mp.BlockHeight
	}
	if tx == nil && len(existingBeef) > 0 {
		if _, parsed, _, err := guard.ParseBEEF(existingBeef, guard.DefaultBound); err == nil && parsed != nil {
			tx = parsed
		}
	}
	if tx == nil {
		return existingBeef, false, 0
	}
	if tx.TxID().String() != txid {
		return existingBeef, false, 0
	}
	root, rErr := mp.ComputeRoot(tx.TxID())
	if rErr != nil || root == nil {
		return existingBeef, false, 0
	}
	tracker := s.port.Tracker()
	if tracker == nil {
		return existingBeef, false, 0
	}
	valid, vErr := tracker.IsValidRootForHeight(ctx, root, height)
	if vErr != nil || !valid {
		return existingBeef, false, 0
	}
	txCopy := *tx
	txCopy.MerklePath = mp
	newBeef, bErr := txCopy.AtomicBEEF(false)
	if bErr != nil || len(newBeef) == 0 {
		return existingBeef, false, 0
	}
	// Preserve any same-batch Rotate() lineage transactions that were carried in existingBeef.
	if len(existingBeef) > 0 {
		if existingB, _, _, pErr := guard.ParseBEEF(existingBeef, guard.DefaultBound); pErr == nil && existingB != nil && len(existingB.Transactions) > 1 {
			if merged, mErr := contracts.MergeAnchorLineageBEEF(newBeef, existingBeef, tx.TxID()); mErr == nil && len(merged) > 0 {
				newBeef = merged
			}
		}
	}
	return newBeef, true, int64(height)
}

func (s *Service) isConfirmedPendingBroadcast(ctx context.Context, txid string, beef []byte, walletStatus string) (bool, error) {
	if len(beef) == 0 {
		return false, nil
	}
	parsedBeef, parsedTx, _, _ := guard.ParseBEEF(beef, guard.DefaultBound)
	if parsedTx == nil {
		return false, nil
	}
	if s.port.Network() != "memory" {
		if sErr := chain.VerifyTransactionSPV(ctx, parsedTx, parsedBeef, s.port.Tracker()); sErr != nil {
			if errors.Is(sErr, chain.ErrTrackerUnavailable) {
				return false, sErr
			}
			return false, nil
		}
	}
	if walletStatus == "completed" || walletStatus == "unproven" || walletStatus == "unmined" {
		return true, nil
	}
	return s.port.Engine() == nil && walletStatus == "" && s.port.Tx(txid) != nil, nil
}

type promotePendingAnchorReq struct {
	p       store.PendingAnchor
	shardID string
	beef    []byte
	tx      *transaction.Transaction
	mined   bool
	mp      *transaction.MerklePath
	height  uint32
}

func (s *Service) promotePendingAnchor(ctx context.Context, req promotePendingAnchorReq) (*store.BatchAnchor, error) {
	beef := req.beef
	var settled bool
	var blockHeight int64
	if req.mined && req.mp != nil {
		beef, settled, blockHeight = s.embedVerifiedAnchorBUMP(ctx, req.p.TxID, beef, req.tx, req.mp, req.height)
	}
	batch := store.BatchAnchor{
		Shard:         req.p.Shard,
		ShardID:       req.shardID,
		N:             req.p.N,
		Size:          len(req.p.Seqs),
		RootHex:       req.p.RootHex,
		ChainedHex:    req.p.ChainedHex,
		StateHash:     req.p.StateHash,
		MmrRoot:       req.p.MmrRoot,
		BatchMetaJSON: req.p.BatchMetaJSON,
		TxID:          req.p.TxID,
		Beef:          beef,
		Settled:       settled,
		BlockHeight:   blockHeight,
		CreatedAt:     req.p.CreatedAt,
	}
	if req.p.Kind == "rotate" {
		batch.Size = 0
		if uErr := s.db.UpdateAnchorHead(req.p.Shard, req.p.N, req.p.TxID, beef, settled, blockHeight); uErr != nil {
			return nil, uErr
		}
		return &batch, nil
	}
	if rErr := s.db.RecordBatchAnchor(batch, req.p.Seqs); rErr != nil {
		return nil, rErr
	}
	s.recordAnchorTag(ctx, req.p.Shard, batch)
	s.invalidateProjectionCache()
	return &batch, nil
}

func (s *Service) cleanupTerminalPendingAnchor(ctx context.Context, p store.PendingAnchor, walletStatus string) (bool, error) {
	if walletStatus != "nosend" && walletStatus != "failed" && walletStatus != "aborted" {
		return false, nil
	}
	if walletStatus == "nosend" && s.port.Engine() != nil {
		if aErr := s.port.Engine().AbortNoSendByTxID(ctx, p.TxID); aErr != nil {
			return false, fmt.Errorf("memory: abort stale nosend %s: %w", p.TxID, aErr)
		}
	}
	if dErr := s.db.DeletePendingAnchor(p.Shard, p.N); dErr != nil {
		return false, dErr
	}
	return true, nil
}

func (s *Service) reconcilePendingAnchorLocked(ctx context.Context, p store.PendingAnchor, shardID string) (recorded *store.BatchAnchor, cleaned bool, wStatus string, err error) {
	if p.TxID == "" {
		if dErr := s.db.DeletePendingAnchor(p.Shard, p.N); dErr != nil {
			return nil, false, "", dErr
		}
		return nil, true, "", nil
	}
	mined, walletStatus, mp, height, statusErr := s.port.TxBroadcastStatus(ctx, p.TxID)
	if !mined {
		if done, cErr := s.cleanupTerminalPendingAnchor(ctx, p, walletStatus); done || cErr != nil {
			return nil, done, walletStatus, cErr
		}
	}
	// Fail closed on tracker or proof-lookup outages: never delete or promote pending_anchors on outage!
	if statusErr != nil && !mined {
		return nil, false, walletStatus, statusErr
	}
	beef := p.Beef
	var tx *transaction.Transaction
	if len(beef) == 0 {
		tx = s.port.Tx(p.TxID)
		if tx != nil {
			if b, bErr := chain.SafeAtomicBEEF(tx); bErr == nil && len(b) > 0 {
				beef = b
			}
		}
	}

	confirmedBroadcast := mined && mp != nil
	if !confirmedBroadcast {
		var spvErr error
		confirmedBroadcast, spvErr = s.isConfirmedPendingBroadcast(ctx, p.TxID, beef, walletStatus)
		if spvErr != nil {
			return nil, false, walletStatus, spvErr
		}
	}

	if len(beef) > 0 && confirmedBroadcast {
		batch, pErr := s.promotePendingAnchor(ctx, promotePendingAnchorReq{
			p:       p,
			shardID: shardID,
			beef:    beef,
			tx:      tx,
			mined:   mined,
			mp:      mp,
			height:  height,
		})
		return batch, false, walletStatus, pErr
	}
	if !mined && walletStatus == "" {
		orphanedWithBeef := s.port.Engine() != nil && p.CreatedAt > 0 && time.Since(time.Unix(p.CreatedAt, 0)) > 15*time.Minute
		if len(beef) == 0 || orphanedWithBeef {
			if dErr := s.db.DeletePendingAnchor(p.Shard, p.N); dErr != nil {
				return nil, false, walletStatus, dErr
			}
			return nil, true, walletStatus, nil
		}
	}
	return nil, false, walletStatus, nil
}

// ReconcilePendingAnchors recovers any in-flight pending_anchors persisted before a crash.
// Never promotes an unbroadcast local 'nosend'/'failed'/'aborted' transaction as anchored,
// and never persists Settled=true without embedding a header-verified BUMP into AnchorBEEF.
func (s *Service) ReconcilePendingAnchors(ctx context.Context) (int, error) {
	pending, err := s.db.ListPendingAnchors()
	if err != nil || len(pending) == 0 {
		return 0, err
	}
	recovered := 0
	var errs []error
	for _, p := range pending {
		unlockAnchor := s.lockAnchor(p.Shard)
		unlock := s.lockShard(p.Shard)
		existingAnchors, aErr := s.db.ListAnchors(p.Shard)
		if aErr != nil {
			unlock()
			unlockAnchor()
			errs = append(errs, fmt.Errorf("shard %s n=%d list anchors: %w", p.Shard, p.N, aErr))
			continue
		}
		_, shardID, gErr := s.resolveRepoGenesis(ctx, p.Shard, existingAnchors)
		if gErr != nil {
			unlock()
			unlockAnchor()
			errs = append(errs, fmt.Errorf("shard %s n=%d resolve repo genesis: %w", p.Shard, p.N, gErr))
			continue
		}
		if shardID == "" {
			pubBytes := s.port.Signer().IdentityKey().Compressed()
			shardID = core.ShardIDFromPubkey(pubBytes)
		}
		// Idempotent race guard: if a concurrent AnchorShard already recorded (p.Shard, p.N)
		// with the same TxID before pending_anchors was cleared, clean up the stale pending row
		// cleanly instead of failing with SQLite UNIQUE constraint failed: anchors.shard, anchors.n (1555).
		var alreadyRecorded *store.BatchAnchor
		for i := range existingAnchors {
			a := existingAnchors[i]
			if a.N == p.N && (p.Kind == "rotate" || strings.EqualFold(a.TxID, p.TxID)) {
				cp := a
				alreadyRecorded = &cp
				break
			}
		}
		if alreadyRecorded != nil && p.Kind != "rotate" {
			if delErr := s.db.DeletePendingAnchor(p.Shard, p.N); delErr != nil {
				errs = append(errs, fmt.Errorf("shard %s n=%d cleanup pending: %w", p.Shard, p.N, delErr))
			}
			unlock()
			unlockAnchor()
			continue
		}
		recBatch, _, _, rErr := s.reconcilePendingAnchorLocked(ctx, p, shardID)
		unlock()
		unlockAnchor()
		if rErr != nil {
			errs = append(errs, fmt.Errorf("shard %s n=%d: %w", p.Shard, p.N, rErr))
		} else if recBatch != nil {
			recovered++
		}
	}
	return recovered, errors.Join(errs...)
}

// HandleReorg clears settled anchor proofs at or above forkHeight and strips orphaned
// MerklePaths from anchors.beef so RefreshAnchorProofs re-acquires valid post-reorg BUMPs
// and offline verifiers see Unsettled instead of BEEFInvalid.
func (s *Service) HandleReorg(forkHeight uint32) (int64, error) {
	if s == nil || s.db == nil {
		return 0, nil
	}
	return s.db.ClearAnchorProofsFromWithStrip(int64(forkHeight), func(rawBeef []byte) []byte {
		return stripAnchorMerklePathFromHeight(rawBeef, forkHeight)
	})
}

func stripAnchorMerklePathFromHeight(rawBeef []byte, forkHeight uint32) []byte {
	if len(rawBeef) == 0 {
		return rawBeef
	}
	parsedBeef, tx, txHash, err := guard.ParseBEEF(rawBeef, guard.DefaultBound)
	if err != nil || parsedBeef == nil || tx == nil || txHash == nil {
		return rawBeef
	}
	changed := false
	var stripTx func(t *transaction.Transaction, seen map[*transaction.Transaction]bool)
	stripTx = func(t *transaction.Transaction, seen map[*transaction.Transaction]bool) {
		if t == nil || seen[t] {
			return
		}
		seen[t] = true
		if t.MerklePath != nil && t.MerklePath.BlockHeight >= forkHeight {
			t.MerklePath = nil
			changed = true
		}
		for _, inp := range t.Inputs {
			if inp != nil && inp.SourceTransaction != nil {
				stripTx(inp.SourceTransaction, seen)
			}
		}
	}
	seen := make(map[*transaction.Transaction]bool)
	stripTx(tx, seen)
	for _, btx := range parsedBeef.Transactions {
		if btx != nil && btx.Transaction != nil {
			stripTx(btx.Transaction, seen)
		}
	}
	if !changed {
		return rawBeef
	}
	cleanBeef := transaction.NewBeefV2()
	for _, btx := range parsedBeef.Transactions {
		if btx == nil || btx.Transaction == nil {
			continue
		}
		if _, mErr := cleanBeef.MergeTransaction(btx.Transaction); mErr != nil {
			return rawBeef
		}
	}
	if _, mErr := cleanBeef.MergeTransaction(tx); mErr != nil {
		return rawBeef
	}
	body, err := cleanBeef.Bytes()
	if err != nil || len(body) == 0 {
		return rawBeef
	}
	out := make([]byte, 4+chainhash.HashSize+len(body))
	binary.LittleEndian.PutUint32(out[0:4], transaction.ATOMIC_BEEF)
	copy(out[4:4+chainhash.HashSize], txHash[:])
	copy(out[4+chainhash.HashSize:], body)
	return out
}

// RefreshAnchorProofs polls the chain for mined MerklePaths on any unsettled broadcast anchors,
// verifies the computed Merkle root against witnessed PoW headers before upgrading settled=true,
// and embeds the mined BUMP into the stored AnchorBEEF. Fails closed when tracker == nil.
func (s *Service) RefreshAnchorProofs(ctx context.Context) (int, error) {
	if s.port.Tracker() == nil {
		return 0, chain.ErrTrackerUnavailable
	}
	unsettled, err := s.db.ListUnsettledAnchors()
	if err != nil || len(unsettled) == 0 {
		return 0, err
	}
	upgraded := 0
	for _, a := range unsettled {
		mp, height, ok, pErr := s.port.ProofChecked(ctx, a.TxID)
		if pErr != nil {
			continue
		}
		if !ok || mp == nil {
			if len(a.Beef) > 0 {
				if _, parsedTx, _, bErr := guard.ParseBEEF(a.Beef, guard.DefaultBound); bErr == nil && parsedTx != nil {
					_ = s.port.RelayExternalTx(ctx, parsedTx)
				}
			}
			continue
		}
		newBeef, settled, blockHeight := s.embedVerifiedAnchorBUMP(ctx, a.TxID, a.Beef, nil, mp, height)
		if !settled {
			continue
		}
		if err := s.db.UpdateAnchorProof(a.Shard, a.N, newBeef, blockHeight); err == nil {
			upgraded++
		}
	}
	return upgraded, nil
}

// RefreshAnchorProofByTxID upgrades a matching unsettled anchor immediately when Monitor.OnTxMined
// fires with a verified MerklePath, avoiding a 45s polling delay.
func (s *Service) RefreshAnchorProofByTxID(ctx context.Context, txid string, height uint32, mp *transaction.MerklePath) (bool, error) {
	if s == nil || s.db == nil || txid == "" || mp == nil {
		return false, nil
	}
	a, found, err := s.db.GetAnchorByTxID(txid)
	if err != nil || !found || a.Settled {
		return false, err
	}
	newBeef, settled, blockHeight := s.embedVerifiedAnchorBUMP(ctx, txid, a.Beef, nil, mp, height)
	if !settled {
		return false, nil
	}
	if err := s.db.UpdateAnchorProof(a.Shard, a.N, newBeef, blockHeight); err != nil {
		return false, err
	}
	return true, nil
}
