package wallet

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/lightwebinc/bcommon/guard"
)

type unfailCandidate struct {
	id     int64
	txid   string
	status string
}

// UnFail reconciles bounded recent failed/aborted and submission_unknown transactions against the chain.
func (m *Monitor) UnFail(ctx context.Context) (int, error) {
	return m.unFail(ctx, false)
}

func (m *Monitor) unFail(ctx context.Context, force bool) (int, error) {
	if m.engine == nil || m.engine.sqlDB == nil {
		return 0, nil
	}
	if m.engine.cfg.Tracker == nil {
		return 0, ErrNoChain
	}
	cands, err := m.listUnfailCandidates(ctx)
	if err != nil || len(cands) == 0 {
		return 0, err
	}

	tip, useTipGate := m.currentTipForProofGate(ctx)
	now := time.Now()
	eligible := make([]unfailCandidate, 0, len(cands))
	for _, c := range cands {
		if !force && !m.shouldAttemptUnfail(c.txid, now) {
			continue
		}
		if !force && useTipGate && c.status != StatusSubmissionUnknown && m.shouldSkipProofAtTip(c.txid, tip) {
			continue
		}
		eligible = append(eligible, c)
	}
	if len(eligible) == 0 {
		return 0, nil
	}

	var revived atomic.Int64
	sem := make(chan struct{}, monitorProofConcurrency)
	var wg sync.WaitGroup
	for _, c := range eligible {
		wg.Add(1)
		go func(cand unfailCandidate) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			if m.reconcileUnfailCandidate(ctx, cand, now) {
				m.clearProofTip(cand.txid)
				revived.Add(1)
			} else if useTipGate && cand.status != StatusSubmissionUnknown {
				m.markUnminedAtTip(cand.txid, tip)
			}
		}(c)
	}
	wg.Wait()
	return int(revived.Load()), nil
}

func (m *Monitor) listUnfailCandidates(ctx context.Context) ([]unfailCandidate, error) {
	cutoff := time.Now().Add(-24 * time.Hour).Unix()
	rows, err := m.engine.readDB.QueryContext(ctx, `
		SELECT id, txid, status
		FROM wallet_txs
		WHERE txid != ''
		  AND (status = 'submission_unknown' OR (status IN ('failed','aborted') AND updated_at >= ?))
		ORDER BY updated_at DESC
		LIMIT 250`, cutoff)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var cands []unfailCandidate
	for rows.Next() {
		var c unfailCandidate
		if rows.Scan(&c.id, &c.txid, &c.status) == nil {
			cands = append(cands, c)
		}
	}
	return cands, rows.Err()
}

func (m *Monitor) reconcileUnfailCandidate(ctx context.Context, c unfailCandidate, now time.Time) bool {
	mp, h, ok, pErr := m.engine.svc.lookupProof(ctx, c.txid)
	if pErr == nil && ok && mp != nil {
		return m.reviveMinedCandidate(ctx, c, mp, h, now)
	}
	if c.status == StatusSubmissionUnknown {
		if m.reconcileUnminedSubmissionUnknown(ctx, c) {
			m.clearUnfailBackoff(c.txid)
			return true
		}
	}
	m.recordUnfailBackoff(c.txid, now)
	return false
}

func (m *Monitor) reviveMinedCandidate(ctx context.Context, c unfailCandidate, mp *transaction.MerklePath, h uint32, now time.Time) bool {
	if h == 0 {
		h = mp.BlockHeight
	}
	txHash, hErr := chainhash.NewHashFromHex(c.txid)
	if hErr != nil {
		return false
	}
	root, rErr := mp.ComputeRoot(txHash)
	if rErr != nil || root == nil {
		return false
	}
	rootHex := root.String()
	hdr, hdrErr := m.engine.svc.ChainHeaderByHeight(ctx, h)
	if hdrErr != nil || hdr == nil || len(hdr.Hash) != 64 {
		m.recordUnfailBackoff(c.txid, now)
		return false
	}
	if !rootsAgree(hdr, rootHex, m.engine.cfg.InMemoryStore) {
		m.recordUnfailBackoff(c.txid, now)
		return false
	}
	txObj := m.loadOrFetchVerifiedTx(ctx, c.txid)
	if txObj == nil {
		m.recordUnfailBackoff(c.txid, now)
		return false
	}
	txObj.MerklePath = mp
	if err := m.engine.promoteTxStatusAtomic(ctx, promoteTxRequest{
		dbTxRowID:  c.id,
		txid:       c.txid,
		newStatus:  StatusCompleted,
		txObj:      txObj,
		mp:         mp,
		height:     h,
		blockHash:  hdr.Hash,
		merkleRoot: rootHex,
	}); err != nil {
		m.recordUnfailBackoff(c.txid, now)
		return false
	}
	m.engine.txCache.Put(c.txid, txObj)
	m.clearUnfailBackoff(c.txid)
	if m.engine.cfg.OnTxMined != nil {
		m.engine.cfg.OnTxMined(c.txid, h, mp)
	}
	return true
}

func (m *Monitor) loadOrFetchVerifiedTx(ctx context.Context, txid string) *transaction.Transaction {
	txObj, _ := m.engine.LoadParsedTx(ctx, txid)
	if txObj != nil || m.engine.cfg.Chain == nil {
		return txObj
	}
	raw, rErr := m.engine.cfg.Chain.TxRaw(ctx, txid)
	if rErr != nil || len(raw) == 0 {
		return nil
	}
	parsed, parseErr := guard.ParseTransaction(raw, guard.DefaultBound)
	if parseErr != nil || parsed.TxID().String() != txid {
		return nil
	}
	return parsed
}

func (m *Monitor) reconcileUnminedSubmissionUnknown(ctx context.Context, c unfailCandidate) bool {
	if c.status != StatusSubmissionUnknown {
		return false
	}
	if m.tryPromoteOrFailSubmissionUnknownOnChain(ctx, c) {
		return true
	}
	return m.rebroadcastOrAbortSubmissionUnknown(ctx, c)
}

func (m *Monitor) tryPromoteOrFailSubmissionUnknownOnChain(ctx context.Context, c unfailCandidate) bool {
	if m.engine.cfg.Chain == nil {
		return false
	}
	raw, rErr := m.engine.cfg.Chain.TxRaw(ctx, c.txid)
	if rErr == nil && len(raw) > 0 {
		if parsed, parseErr := guard.ParseTransaction(raw, guard.DefaultBound); parseErr == nil && parsed.TxID().String() == c.txid {
			if err := m.engine.promoteTxStatusAtomic(ctx, promoteTxRequest{
				dbTxRowID: c.id,
				txid:      c.txid,
				newStatus: StatusUnproven,
				txObj:     parsed,
			}); err == nil {
				return true
			}
		}
	}
	return m.failConflictingSubmissionUnknown(ctx, c.id, c.txid)
}

func isDefinitiveBroadcastRejection(err error) bool {
	if err == nil {
		return false
	}
	low := strings.ToLower(err.Error())
	for _, pat := range []string{
		"missing inputs",
		"missing_inputs",
		"bad-txns-inputs-missingorspent",
		"double spend",
		"double_spend",
		"double-spend",
		"txn-mempool-conflict",
		"script_evaluation_failure",
		"mandatory-script-verify-flag-failed",
		"invalid_inputs",
		"status 460",
		"status 461",
		"status 465",
		"status 466",
		"http 460",
		"http 461",
		"http 465",
		"http 466",
	} {
		if strings.Contains(low, pat) {
			return true
		}
	}
	return false
}

func (m *Monitor) rebroadcastOrAbortSubmissionUnknown(ctx context.Context, c unfailCandidate) bool {
	if m.engine == nil || (m.engine.cfg.Broadcast == nil && m.engine.cfg.Broadcaster == nil) {
		return false
	}
	txObj, err := m.engine.LoadParsedTx(ctx, c.txid)
	if err != nil || txObj == nil {
		return false
	}
	// Use withIncomingInternalize so rebroadcasting an already-debited submission_unknown tx
	// routes through the single broadcastGuarded chokepoint (hydrating ancestors + Broadcaster fallback)
	// without double-debiting SpendGuard.
	_, _, bErr := m.engine.broadcastGuarded(WithIncomingInternalize(ctx), txObj, 0, 0)
	if bErr == nil || IsAlreadyKnownBroadcastError(bErr) {
		if pErr := m.engine.promoteTxStatusAtomic(ctx, promoteTxRequest{
			dbTxRowID: c.id,
			txid:      c.txid,
			newStatus: StatusUnproven,
			txObj:     txObj,
		}); pErr == nil {
			return true
		}
		return false
	}
	if !isDefinitiveBroadcastRejection(bErr) {
		return false
	}
	if m.engine.cfg.Chain != nil {
		if raw, rErr := m.engine.cfg.Chain.TxRaw(ctx, c.txid); rErr == nil && len(raw) > 0 {
			return false
		}
	}
	var conflicted []conflictOutpoint
	if m.engine.cfg.Chain != nil && m.engine.svc != nil && m.engine.cfg.Tracker != nil {
		conflicted = m.findConflictingInputs(ctx, c.txid, txObj.Inputs, true)
	}
	if err := m.engine.abortWithConflicts(ctx, c.txid, 0, conflicted); err != nil {
		return false
	}
	return true
}

func (m *Monitor) failConflictingSubmissionUnknown(ctx context.Context, dbTxID int64, txid string) bool {
	if m.engine == nil || m.engine.cfg.Chain == nil || m.engine.svc == nil || m.engine.cfg.Tracker == nil {
		return false
	}
	txObj, err := m.engine.LoadParsedTx(ctx, txid)
	if err != nil || txObj == nil || len(txObj.Inputs) == 0 {
		return false
	}
	conflicted := m.findConflictingInputs(ctx, txid, txObj.Inputs, false)
	if len(conflicted) == 0 {
		return false
	}
	if err := m.engine.abortWithConflicts(ctx, txid, dbTxID, conflicted); err != nil {
		return false
	}
	return true
}

func (m *Monitor) findConflictingInputs(ctx context.Context, txid string, inputs []*transaction.TransactionInput, includeUnminedVerified bool) []conflictOutpoint {
	var conflicted []conflictOutpoint
	for _, in := range inputs {
		if in == nil || in.SourceTXID == nil {
			continue
		}
		srcID := in.SourceTXID.String()
		if m.isInputSpentByCompetingTx(ctx, txid, srcID, in.SourceTxOutIndex, includeUnminedVerified) {
			conflicted = append(conflicted, conflictOutpoint{txid: srcID, vout: in.SourceTxOutIndex})
		}
	}
	return conflicted
}

func (m *Monitor) isInputSpentByCompetingTx(ctx context.Context, txid, srcID string, vout uint32, includeUnminedVerified bool) bool {
	spenderID, sErr := m.engine.cfg.Chain.Spender(ctx, srcID, vout)
	if sErr != nil || spenderID == "" || strings.EqualFold(spenderID, txid) {
		return false
	}
	raw, rErr := m.engine.cfg.Chain.TxRaw(ctx, spenderID)
	if rErr != nil || len(raw) == 0 {
		return false
	}
	spendTx, pErr := guard.ParseTransaction(raw, guard.DefaultBound)
	if pErr != nil || !strings.EqualFold(spendTx.TxID().String(), spenderID) {
		return false
	}
	if !txSpendsOutpoint(spendTx, srcID, vout) {
		return false
	}
	if mp, _, ok, pErr := m.engine.svc.lookupProof(ctx, spenderID); pErr == nil && ok && mp != nil {
		return true
	}
	if !includeUnminedVerified {
		return false
	}
	var sats uint64
	var lockBytes []byte
	if m.engine.sqlDB != nil {
		if qErr := m.engine.sqlDB.QueryRowContext(ctx, `SELECT satoshis, locking_script FROM wallet_outputs WHERE txid = ? AND vout = ? LIMIT 1`, srcID, vout).Scan(&sats, &lockBytes); qErr != nil {
			return false
		}
	}
	if len(lockBytes) == 0 {
		return false
	}
	vin := -1
	for i, sin := range spendTx.Inputs {
		if sin != nil && sin.SourceTXID != nil && strings.EqualFold(sin.SourceTXID.String(), srcID) && sin.SourceTxOutIndex == vout {
			vin = i
			break
		}
	}
	if vin < 0 {
		return false
	}
	ls := &transaction.TransactionOutput{Satoshis: sats, LockingScript: (*scriptAlias)(&lockBytes)}
	return chronicleVerifyInput(spendTx, vin, ls) == nil
}

func txSpendsOutpoint(tx *transaction.Transaction, srcID string, vout uint32) bool {
	for _, sin := range tx.Inputs {
		if sin != nil && sin.SourceTXID != nil && strings.EqualFold(sin.SourceTXID.String(), srcID) && sin.SourceTxOutIndex == vout {
			return true
		}
	}
	return false
}

func (m *Monitor) shouldAttemptUnfail(txid string, now time.Time) bool {
	if m.backoff == nil {
		return true
	}
	return m.backoff.ShouldAttempt(txid, now)
}

func (m *Monitor) recordUnfailBackoff(txid string, now time.Time) {
	if m.backoff != nil {
		m.backoff.RecordFailure(txid, now)
	}
}

func (m *Monitor) clearUnfailBackoff(txid string) {
	if m.backoff != nil {
		m.backoff.Clear(txid)
	}
}

type wocUnspentResp struct {
	Result []struct {
		TxHash string `json:"tx_hash"`
		TxPos  uint32 `json:"tx_pos"`
		Value  uint64 `json:"value"`
		Height uint32 `json:"height"`
	} `json:"result"`
}

// SyncFundAddress performs a rate-limited scan for external P2PKH deposits sent to FundAddress().
func (m *Monitor) SyncFundAddress(ctx context.Context) (added int, pruned int, err error) {
	if m.engine.cfg.WoC == nil && m.engine.cfg.Chain == nil {
		return 0, 0, nil
	}

	m.mu.Lock()
	if time.Since(m.lastScan) < 5*time.Second {
		m.mu.Unlock()
		return 0, 0, ErrThrottled
	}
	m.lastScan = time.Now()
	m.mu.Unlock()

	var liveOutpoints map[string]bool
	var haveLiveSet bool
	if m.engine.cfg.WoC != nil {
		var sErr error
		added, liveOutpoints, haveLiveSet, sErr = m.scanWoCFundAddress(ctx)
		if sErr != nil {
			return 0, 0, sErr
		}
	}

	if added > 0 {
		// spendablePool spends directly from BasketFunding ("nektar fund"); no self-transfer needed.
		m.engine.fuel.Wake()
	}

	pruned = m.pruneExternallySpentFunding(ctx, liveOutpoints, haveLiveSet)
	return added, pruned, nil
}

func (m *Monitor) scanWoCFundAddress(ctx context.Context) (int, map[string]bool, bool, error) {
	netSeg := "test"
	if m.engine.cfg.Mainnet {
		netSeg = "main"
	}
	if m.engine.cfg.WoC.Network != "" {
		netSeg = m.engine.cfg.WoC.Network
	}
	base := strings.TrimRight(m.engine.cfg.WoC.Base, "/")
	if base == "" {
		base = fmt.Sprintf("https://api.whatsonchain.com/v1/bsv/%s", netSeg)
	}
	urlStr := fmt.Sprintf("%s/address/%s/unspent/all", base, m.engine.FundAddress())
	cli := m.httpCli
	if m.engine.cfg.WoC.Client != nil {
		cli = m.engine.cfg.WoC.Client
	}
	resp, dErr := doWoCGetWithRetry(ctx, cli, urlStr, m.engine.cfg.WoC.Key)
	if dErr != nil {
		return 0, nil, false, dErr
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return 0, nil, false, fmt.Errorf("wallet sync: WoC HTTP %d: %s", resp.StatusCode, string(body))
	}
	var parsed wocUnspentResp
	if jErr := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&parsed); jErr != nil {
		return 0, nil, false, fmt.Errorf("wallet sync: decode WoC unspent: %w", jErr)
	}
	liveOutpoints := make(map[string]bool, len(parsed.Result))
	seenTx := make(map[string]bool)
	var pending []PendingDeposit
	added := 0
	for _, u := range parsed.Result {
		if u.TxHash == "" || u.Value == 0 {
			continue
		}
		liveOutpoints[fmt.Sprintf("%s:%d", u.TxHash, u.TxPos)] = true
		if m.engine.HasOutput(ctx, u.TxHash, u.TxPos) || seenTx[u.TxHash] {
			continue
		}
		seenTx[u.TxHash] = true
		res, iErr := m.engine.ImportTxID(ctx, u.TxHash)
		if iErr != nil {
			m.engine.logf("wallet sync: import %s skipped: %v", u.TxHash, iErr)
			pending = append(pending, PendingDeposit{
				TxID:   u.TxHash,
				Vout:   u.TxPos,
				Sats:   u.Value,
				Height: u.Height,
				Reason: summarizeImportSkipReason(iErr, u.Height),
			})
			continue
		}
		added += res.Outputs
	}
	m.mu.Lock()
	m.lastPending = pending
	m.mu.Unlock()
	return added, liveOutpoints, true, nil
}

func doWoCGetWithRetry(ctx context.Context, cli *http.Client, urlStr, apiKey string) (*http.Response, error) {
	backoffs := []time.Duration{600 * time.Millisecond, 1200 * time.Millisecond}
	var lastResp *http.Response
	var lastErr error
	for attempt := 0; attempt <= len(backoffs); attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, urlStr, nil)
		if err != nil {
			return nil, err
		}
		if apiKey != "" {
			req.Header.Set("Authorization", apiKey)
		}
		resp, err := cli.Do(req)
		switch {
		case err != nil:
			lastErr = err
		case resp.StatusCode != http.StatusTooManyRequests && resp.StatusCode != http.StatusServiceUnavailable:
			return resp, nil
		default:
			lastResp = resp
			if attempt < len(backoffs) {
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
				_ = resp.Body.Close()
			}
		}
		if attempt >= len(backoffs) {
			break
		}
		t := time.NewTimer(backoffs[attempt])
		select {
		case <-ctx.Done():
			t.Stop()
			return nil, ctx.Err()
		case <-t.C:
		}
	}
	if lastResp != nil {
		return lastResp, nil
	}
	return nil, lastErr
}

func summarizeImportSkipReason(err error, height uint32) string {
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	low := strings.ToLower(msg)
	switch {
	case strings.Contains(low, "429") || strings.Contains(low, "rate"):
		return "rate-limited fetching ancestor proof — retrying automatically"
	case strings.Contains(low, "depth"):
		return "deep unconfirmed sender chain — will internalize once mined"
	case height == 0:
		return "unconfirmed deposit detected — awaiting block confirmation / ancestor proof"
	default:
		return "detected on-chain — awaiting SPV proof (" + msg + ")"
	}
}

func (m *Monitor) pruneExternallySpentFunding(ctx context.Context, liveOutpoints map[string]bool, haveLiveSet bool) int {
	if m.engine.cfg.Chain == nil || m.engine.readDB == nil {
		return 0
	}
	rows, err := m.engine.readDB.QueryContext(ctx, `
		SELECT id, txid, vout, satoshis, locking_script
		FROM wallet_outputs
		WHERE basket = ? AND spendable = 1 AND spent_by_tx_id = 0`,
		BasketFunding,
	)
	if err != nil {
		return 0
	}
	defer func() { _ = rows.Close() }()
	type cand struct {
		id   int64
		txid string
		vout uint32
		sats uint64
		ls   []byte
	}
	var outs []cand
	for rows.Next() {
		var c cand
		if rows.Scan(&c.id, &c.txid, &c.vout, &c.sats, &c.ls) == nil && c.txid != "" {
			outs = append(outs, c)
		}
	}
	if rows.Err() != nil {
		return 0
	}
	_ = rows.Close()

	pruned := 0
	for _, o := range outs {
		if haveLiveSet && liveOutpoints[fmt.Sprintf("%s:%d", o.txid, o.vout)] {
			continue
		}
		spentVerified, vErr := m.engine.verifyOutpointSpent(ctx, o.txid, o.vout, o.sats, o.ls)
		if vErr != nil || !spentVerified {
			continue
		}
		m.engine.utxoMu.Lock()
		res, uErr := m.engine.sqlDB.ExecContext(ctx, `UPDATE wallet_outputs SET spendable = 0 WHERE id = ?`, o.id)
		m.engine.deletePoolCoinByIDLocked(o.id)
		m.engine.utxoMu.Unlock()
		if uErr == nil {
			if n, _ := res.RowsAffected(); n > 0 {
				pruned++
			}
		}
	}
	return pruned
}
