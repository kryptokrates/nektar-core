package wallet

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/transaction"

	"github.com/kryptokrates/nektar-core/sysutil"
)

const monitorProofConcurrency = 8

// Monitor runs wallet lifecycle tasks (AbortAbandoned, SendWaiting, CheckForProofs, UnFail)
// alongside rate-limited WhatsOnChain scanning for external deposits to FundAddress().
type Monitor struct {
	engine          *Engine
	httpCli         *http.Client
	mu              sync.Mutex
	lastScan        time.Time
	lastObservedTip uint32
	lastProofTip    map[string]uint32 // txid -> highest chain tip where tx was verified still unmined
	lastPending     []PendingDeposit
	backoff         *sysutil.KeyBackoff[string]
}

// PendingExternal returns incoming external deposits seen on-chain at FundAddress()
// that are still awaiting SPV internalization (e.g. block confirmation or ancestor proof).
func (m *Monitor) PendingExternal() []PendingDeposit {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.lastPending) == 0 {
		return nil
	}
	return append([]PendingDeposit(nil), m.lastPending...)
}

func newMonitor(e *Engine) *Monitor {
	netName := "testnet"
	if e != nil {
		if e.cfg.Mainnet {
			netName = "main"
		} else if e.cfg.InMemoryStore {
			netName = "memory"
		}
	}
	return &Monitor{
		engine:       e,
		httpCli:      sysutil.SafeHTTPClientForNetwork(netName, 15*time.Second),
		lastProofTip: make(map[string]uint32, 64),
		backoff:      sysutil.NewKeyBackoff[string](16384, 30*time.Second, 30*time.Minute),
	}
}

func (m *Monitor) currentTipForProofGate(ctx context.Context) (uint32, bool) {
	if m == nil || m.engine == nil || m.engine.cfg.InMemoryStore || m.engine.svc == nil {
		return 0, false
	}
	tip, err := m.engine.svc.CurrentHeight(ctx)
	if err != nil || tip == 0 {
		return 0, false
	}
	m.mu.Lock()
	reorged := m.lastObservedTip > 0 && tip < m.lastObservedTip
	if reorged {
		// Reorg/tip regression: invalidate cached unmined checks.
		clear(m.lastProofTip)
	}
	m.lastObservedTip = tip
	m.mu.Unlock()
	if reorged && m.engine.sqlDB != nil {
		if _, err := m.engine.sqlDB.ExecContext(ctx, `UPDATE wallet_txs SET last_checked_tip = 0 WHERE status = 'unproven'`); err != nil {
			m.engine.logf("wallet monitor: reset last_checked_tip on reorg: %v", err)
		}
	}
	return tip, true
}

// ResetProofTips clears cached unmined proof heights immediately after an explicit chain reorg.
func (m *Monitor) ResetProofTips() {
	if m == nil {
		return
	}
	m.mu.Lock()
	clear(m.lastProofTip)
	m.lastObservedTip = 0
	m.mu.Unlock()
}

func (m *Monitor) shouldSkipProofAtTip(txid string, tip uint32) bool {
	if tip == 0 || txid == "" {
		return false
	}
	m.mu.Lock()
	checked, ok := m.lastProofTip[txid]
	m.mu.Unlock()
	return ok && checked >= tip
}

func (m *Monitor) markUnminedAtTip(txid string, tip uint32) {
	if tip == 0 || txid == "" {
		return
	}
	m.mu.Lock()
	if len(m.lastProofTip) > 4096 {
		clear(m.lastProofTip)
	}
	m.lastProofTip[txid] = tip
	m.mu.Unlock()
}

func (m *Monitor) clearProofTip(txid string) {
	if txid == "" {
		return
	}
	m.mu.Lock()
	delete(m.lastProofTip, txid)
	m.mu.Unlock()
}

func (m *Monitor) run(ctx context.Context) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		m.runMaintenanceLoop(ctx)
	}()
	go func() {
		defer wg.Done()
		m.runSendWaitingLoop(ctx)
	}()
	defer wg.Wait()

	proofTick := time.NewTicker(30 * time.Second)
	defer proofTick.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-proofTick.C:
			if _, err := m.CheckForProofs(ctx); err != nil && ctx.Err() == nil {
				m.engine.logf("wallet monitor: CheckForProofs warning: %v", err)
			}
			if _, err := m.UnFail(ctx); err != nil && ctx.Err() == nil {
				m.engine.logf("wallet monitor: UnFail warning: %v", err)
			}
		}
	}
}

func (m *Monitor) runMaintenanceLoop(ctx context.Context) {
	abortTick := time.NewTicker(60 * time.Second)
	fundTick := time.NewTicker(15 * time.Second)
	startupTimer := time.NewTimer(2 * time.Second)
	defer abortTick.Stop()
	defer fundTick.Stop()
	defer startupTimer.Stop()

	fundSteps := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-startupTimer.C:
			if _, _, err := m.SyncFundAddress(ctx); err != nil && !errors.Is(err, ErrThrottled) && ctx.Err() == nil {
				m.engine.logf("wallet monitor: startup SyncFundAddress warning: %v", err)
			}
		case <-abortTick.C:
			if _, err := m.AbortAbandoned(ctx); err != nil && ctx.Err() == nil {
				m.engine.logf("wallet monitor: AbortAbandoned warning: %v", err)
			}
			if _, err := ReconcilePendingBRC29(ctx, m.engine, ""); err != nil && ctx.Err() == nil {
				m.engine.logf("wallet monitor: ReconcilePendingBRC29 warning: %v", err)
			}
			if m.engine.sqlDB != nil {
				_, _ = m.engine.sqlDB.ExecContext(ctx, `PRAGMA wal_checkpoint(PASSIVE)`)
			}
		case <-fundTick.C:
			fundSteps++
			fastMode := len(m.PendingExternal()) > 0
			if !fastMode && m.engine != nil {
				if bal, bErr := m.engine.Balance(ctx); bErr == nil && bal.SpendableSats == 0 {
					fastMode = true
				}
			}
			if !fastMode && fundSteps%4 != 0 {
				continue
			}
			if _, _, err := m.SyncFundAddress(ctx); err != nil && !errors.Is(err, ErrThrottled) && ctx.Err() == nil {
				m.engine.logf("wallet monitor: SyncFundAddress warning: %v", err)
			}
		}
	}
}

func (m *Monitor) runSendWaitingLoop(ctx context.Context) {
	sendTick := time.NewTicker(5 * time.Second)
	defer sendTick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-sendTick.C:
			if _, err := m.SendWaiting(ctx); err != nil && ctx.Err() == nil {
				m.engine.logf("wallet monitor: SendWaiting warning: %v", err)
			}
		}
	}
}

// SyncAll executes a complete synchronous reconciliation pass.
func (m *Monitor) SyncAll(ctx context.Context) (SyncReport, error) {
	var rep SyncReport
	var firstErr error

	if n, err := m.AbortAbandoned(ctx); err != nil && firstErr == nil {
		firstErr = err
	} else {
		rep.AbortedStale = n
	}

	if n, err := m.SendWaiting(ctx); err != nil && firstErr == nil {
		firstErr = err
	} else {
		rep.SentWaiting = n
	}

	// Explicit SyncAll bypasses the background tip-gate so freshly mined blocks that hadn't
	// finished indexing on an earlier poll are always promoted and child depths refreshed.
	if n, err := m.checkForProofs(ctx, false); err != nil && firstErr == nil {
		firstErr = err
	} else {
		rep.ProvedTxs = n
	}
	m.engine.refreshUnprovenOutputDepths(ctx)

	if n, err := m.unFail(ctx, true); err == nil {
		rep.ProvedTxs += n
	} else if firstErr == nil {
		firstErr = err
	}

	if _, err := ReconcilePendingBRC29(ctx, m.engine, ""); err != nil && firstErr == nil {
		firstErr = err
	}

	added, pruned, err := m.SyncFundAddress(ctx)
	rep.AddedOutputs = added
	rep.PrunedSpent = pruned
	rep.PendingExternal = m.PendingExternal()
	if err != nil && !errors.Is(err, ErrThrottled) && firstErr == nil {
		firstErr = err
	}

	if added > 0 {
		// spendablePool spends directly from BasketFunding ("nektar fund"); no self-transfer needed.
		m.engine.fuel.Wake()
	}

	return rep, firstErr
}

// AbortAbandoned reclaims stale unsigned/unprocessed transactions past ReservationTTL and releases their reserved UTXOs.
func (m *Monitor) AbortAbandoned(ctx context.Context) (int, error) {
	if m.engine == nil || m.engine.sqlDB == nil {
		return 0, nil
	}
	cutoff := time.Now().Add(-m.engine.cfg.ReservationTTL).Unix()
	rows, err := m.engine.readDB.QueryContext(ctx,
		`SELECT id, txid FROM wallet_txs WHERE status IN ('unsigned','unprocessed') AND updated_at <= ? LIMIT 200`,
		cutoff,
	)
	if err != nil {
		return 0, err
	}
	defer func() { _ = rows.Close() }()
	type staleRow struct {
		id   int64
		txid string
	}
	var stale []staleRow
	for rows.Next() {
		var r staleRow
		if rows.Scan(&r.id, &r.txid) == nil {
			stale = append(stale, r)
		}
	}
	if rErr := rows.Err(); rErr != nil {
		return 0, rErr
	}
	_ = rows.Close()

	aborted := 0
	if len(stale) > 0 {
		m.engine.utxoMu.Lock()
		dbTx, bErr := m.engine.sqlDB.BeginTx(ctx, nil)
		if bErr == nil {
			now := time.Now().Unix()
			for _, r := range stale {
				_, _ = dbTx.ExecContext(ctx, `UPDATE wallet_outputs SET reserved_by_tx_id = 0 WHERE reserved_by_tx_id = ?`, r.id)
				_, _ = dbTx.ExecContext(ctx, `DELETE FROM wallet_outputs WHERE tx_row_id = ?`, r.id)
				if res, uErr := dbTx.ExecContext(ctx, `UPDATE wallet_txs SET status = 'aborted', pending_json = '', updated_at = ? WHERE id = ? AND status IN ('unsigned','unprocessed')`, now, r.id); uErr == nil {
					if n, _ := res.RowsAffected(); n > 0 {
						aborted++
					}
				}
				if r.txid != "" {
					m.engine.txCache.Delete(r.txid)
				}
			}
			if cErr := dbTx.Commit(); cErr != nil {
				m.engine.utxoMu.Unlock()
				return aborted, fmt.Errorf("wallet: commit stale reservation cleanup: %w", cErr)
			}
			m.engine.invalidatePoolLocked()
		}
		m.engine.utxoMu.Unlock()
	}

	if ns, err := m.engine.ReconcileOrphanedNoSend(ctx); err == nil && ns > 0 {
		aborted += ns
	}
	return aborted, nil
}

// SendWaiting broadcasts any queued delayed ('sending') transactions.
func (m *Monitor) SendWaiting(ctx context.Context) (int, error) {
	if !m.engine.svc.hasBroadcaster() || m.engine.readDB == nil {
		return 0, nil
	}
	rows, err := m.engine.readDB.QueryContext(ctx, `SELECT txid FROM wallet_txs WHERE status = 'sending' ORDER BY id ASC LIMIT 100`)
	if err != nil {
		return 0, err
	}
	defer func() { _ = rows.Close() }()
	var txids []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil && id != "" {
			txids = append(txids, id)
		}
	}
	if rErr := rows.Err(); rErr != nil {
		return 0, rErr
	}
	_ = rows.Close()

	sent := 0
	var firstErr error
	for _, txid := range txids {
		if err := m.engine.SendNoSendTx(ctx, txid); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		sent++
	}
	return sent, firstErr
}

type unprovRow struct {
	id             int64
	txid           string
	lastCheckedTip uint32
}

type proofLookupResult struct {
	row        unprovRow
	mp         *transaction.MerklePath
	height     uint32
	blockHash  string
	merkleRoot string
	found      bool
	err        error
}

// CheckForProofs polls Broadcaster/Chain for MerklePaths on unproven transactions, verifies roots
// against Tracker, promotes completed rows, notifies OnTxMined listeners, and wakes FuelKeeper.
func (m *Monitor) CheckForProofs(ctx context.Context) (int, error) {
	return m.checkForProofs(ctx, true)
}

func (m *Monitor) checkForProofs(ctx context.Context, allowTipGate bool) (int, error) {
	if m.engine == nil || m.engine.readDB == nil || m.engine.cfg.Tracker == nil {
		return 0, nil
	}
	cands, err := m.loadUnprovenCandidates(ctx)
	if err != nil || len(cands) == 0 {
		return 0, err
	}
	var tip uint32
	var useTipGate bool
	if allowTipGate {
		tip, useTipGate = m.currentTipForProofGate(ctx)
	}
	pending := m.filterPendingAtTip(cands, tip, useTipGate)
	if len(pending) == 0 {
		return 0, nil
	}

	results := m.lookupProofsConcurrent(ctx, pending)

	proved := 0
	var firstErr error
	var unminedIDs []int64
	for _, res := range results {
		didProve, stillUnmined, applyErr := m.applyProofLookupResult(ctx, res, tip, useTipGate)
		if applyErr != nil && firstErr == nil {
			firstErr = applyErr
		}
		if didProve {
			proved++
		} else if stillUnmined && useTipGate {
			unminedIDs = append(unminedIDs, res.row.id)
		}
	}
	if len(unminedIDs) > 0 {
		m.persistCheckedTipBatch(ctx, unminedIDs, tip)
	}
	if proved > 0 {
		m.engine.refreshUnprovenOutputDepths(ctx)
		m.engine.fuel.Wake()
	}
	return proved, firstErr
}

type unprovenDepthCandidate struct {
	txid  string
	depth int
}

func (e *Engine) listDeepUnminedOutputs(ctx context.Context) []unprovenDepthCandidate {
	rows, err := e.readDB.QueryContext(ctx, `
		SELECT DISTINCT txid, unproven_depth
		FROM wallet_outputs
		WHERE spendable = 1 AND spent_by_tx_id = 0 AND utxo_status != 'mined' AND unproven_depth > 1`)
	if err != nil {
		return nil
	}
	defer func() { _ = rows.Close() }()
	var items []unprovenDepthCandidate
	for rows.Next() {
		var it unprovenDepthCandidate
		if rows.Scan(&it.txid, &it.depth) == nil && it.txid != "" {
			items = append(items, it)
		}
	}
	if rows.Err() != nil {
		return nil
	}
	return items
}

// refreshUnprovenOutputDepths recomputes unproven_depth on any still-unmined spendable outputs
// after one or more ancestor transactions mine, pruning mined ancestry from cached transactions
// and immediately unblocking previously depth-capped child UTXOs in the spendable pool.
func (e *Engine) refreshUnprovenOutputDepths(ctx context.Context) {
	if e == nil || e.sqlDB == nil || e.readDB == nil {
		return
	}
	items := e.listDeepUnminedOutputs(ctx)
	if len(items) == 0 {
		return
	}
	loader := e.svc.dbLoader(ctx)
	maxDepth := e.svc.maxDepth()
	type upd struct {
		txid     string
		newDepth int
		beef     []byte
	}
	var updates []upd
	for _, it := range items {
		tx, lErr := e.LoadParsedTx(ctx, it.txid)
		if lErr != nil || tx == nil {
			continue
		}
		hydrateInputs(tx, nil, e.txCache, loader, 0, maxDepth)
		newDepth := 0
		if tx.MerklePath == nil {
			newDepth = countTxAncestryDepth(tx, 1)
		}
		if newDepth < it.depth {
			beef, _ := SafeAtomicBEEF(tx)
			e.txCache.Put(it.txid, tx)
			updates = append(updates, upd{txid: it.txid, newDepth: newDepth, beef: beef})
		}
	}
	if len(updates) == 0 {
		return
	}
	e.utxoMu.Lock()
	defer e.utxoMu.Unlock()
	dbTx, err := e.sqlDB.BeginTx(ctx, nil)
	if err != nil {
		return
	}
	defer func() { _ = dbTx.Rollback() }()
	for _, u := range updates {
		_, _ = dbTx.ExecContext(ctx, `
			UPDATE wallet_outputs SET unproven_depth = ?
			WHERE txid = ? AND spendable = 1 AND spent_by_tx_id = 0 AND utxo_status != 'mined'`,
			u.newDepth, u.txid,
		)
		if len(u.beef) > 0 {
			_, _ = dbTx.ExecContext(ctx, `UPDATE wallet_txs SET atomic_beef = ? WHERE txid = ? AND status = 'unproven'`, u.beef, u.txid)
		}
	}
	if dbTx.Commit() == nil {
		e.invalidatePoolLocked()
	}
}

func (m *Monitor) persistCheckedTipBatch(ctx context.Context, rowIDs []int64, tip uint32) {
	if m.engine == nil || m.engine.sqlDB == nil || tip == 0 || len(rowIDs) == 0 {
		return
	}
	dbTx, err := m.engine.sqlDB.BeginTx(ctx, nil)
	if err != nil {
		return
	}
	defer func() { _ = dbTx.Rollback() }()
	stmt, err := dbTx.PrepareContext(ctx, `UPDATE wallet_txs SET last_checked_tip = ? WHERE id = ? AND status = 'unproven' AND last_checked_tip < ?`)
	if err != nil {
		return
	}
	defer func() { _ = stmt.Close() }()
	for _, id := range rowIDs {
		if _, err := stmt.ExecContext(ctx, tip, id, tip); err != nil {
			m.engine.logf("wallet monitor: persist last_checked_tip row=%d: %v", id, err)
			return
		}
	}
	if err := dbTx.Commit(); err != nil {
		m.engine.logf("wallet monitor: commit last_checked_tip batch: %v", err)
	}
}

func (m *Monitor) loadUnprovenCandidates(ctx context.Context) ([]unprovRow, error) {
	rows, err := m.engine.readDB.QueryContext(ctx,
		`SELECT id, txid, last_checked_tip FROM wallet_txs WHERE status = 'unproven' AND txid != '' ORDER BY id ASC LIMIT 250`,
	)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var cands []unprovRow
	for rows.Next() {
		var r unprovRow
		if rows.Scan(&r.id, &r.txid, &r.lastCheckedTip) == nil {
			cands = append(cands, r)
		}
	}
	return cands, rows.Err()
}

func (m *Monitor) filterPendingAtTip(cands []unprovRow, tip uint32, useTipGate bool) []unprovRow {
	pending := make([]unprovRow, 0, len(cands))
	for _, c := range cands {
		if useTipGate && (c.lastCheckedTip >= tip || m.shouldSkipProofAtTip(c.txid, tip)) {
			continue
		}
		pending = append(pending, c)
	}
	return pending
}

func (m *Monitor) lookupProofsConcurrent(ctx context.Context, pending []unprovRow) []proofLookupResult {
	results := make([]proofLookupResult, len(pending))
	sem := make(chan struct{}, monitorProofConcurrency)
	var wg sync.WaitGroup
	for i, c := range pending {
		wg.Add(1)
		go func(idx int, cand unprovRow) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				results[idx] = proofLookupResult{row: cand, err: ctx.Err()}
				return
			}
			results[idx] = m.verifyProofForCandidate(ctx, cand)
		}(i, c)
	}
	wg.Wait()
	return results
}

func (m *Monitor) verifyProofForCandidate(ctx context.Context, cand unprovRow) proofLookupResult {
	mp, h, ok, pErr := m.engine.svc.lookupProof(ctx, cand.txid)
	if pErr != nil || !ok || mp == nil {
		return proofLookupResult{row: cand, err: pErr}
	}
	if h == 0 {
		h = mp.BlockHeight
	}
	txHash, hErr := chainhash.NewHashFromHex(cand.txid)
	if hErr != nil {
		return proofLookupResult{row: cand}
	}
	root, rErr := mp.ComputeRoot(txHash)
	if rErr != nil || root == nil {
		return proofLookupResult{row: cand}
	}
	rootHex := root.String()
	hdr, hdrErr := m.engine.svc.ChainHeaderByHeight(ctx, h)
	if hdrErr != nil && !m.engine.cfg.InMemoryStore {
		return proofLookupResult{row: cand, err: hdrErr}
	}
	if !rootsAgree(hdr, rootHex, m.engine.cfg.InMemoryStore) {
		return proofLookupResult{row: cand}
	}
	blockHash, bErr := normalizeHeaderBlockHash(hdr, h, m.engine.cfg.InMemoryStore)
	if bErr != nil {
		return proofLookupResult{row: cand}
	}
	return proofLookupResult{
		row:        cand,
		mp:         mp,
		height:     h,
		blockHash:  blockHash,
		merkleRoot: rootHex,
		found:      true,
	}
}

func (m *Monitor) applyProofLookupResult(ctx context.Context, res proofLookupResult, tip uint32, useTipGate bool) (proved, stillUnmined bool, err error) {
	if res.err != nil {
		return false, false, res.err
	}
	if !res.found || res.mp == nil {
		if useTipGate {
			m.markUnminedAtTip(res.row.txid, tip)
		}
		return false, true, nil
	}
	m.clearProofTip(res.row.txid)
	m.engine.txCache.Delete(res.row.txid)
	txObj, _ := m.engine.LoadParsedTx(ctx, res.row.txid)
	if txObj != nil {
		txObj.MerklePath = res.mp
	}
	if err := m.engine.promoteTxStatusAtomic(ctx, promoteTxRequest{
		dbTxRowID:  res.row.id,
		txid:       res.row.txid,
		newStatus:  StatusCompleted,
		txObj:      txObj,
		mp:         res.mp,
		height:     res.height,
		blockHash:  res.blockHash,
		merkleRoot: res.merkleRoot,
	}); err != nil {
		return false, false, err
	}
	if txObj != nil {
		m.engine.txCache.Put(res.row.txid, txObj)
	}
	if m.engine.cfg.OnTxMined != nil {
		m.engine.cfg.OnTxMined(res.row.txid, res.height, res.mp)
	}
	return true, false, nil
}
