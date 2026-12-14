package hub

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/bsv-blockchain/go-overlay-services/pkg/core/engine"
	"github.com/bsv-blockchain/go-overlay-services/pkg/core/gasp"
	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/overlay"
	"github.com/bsv-blockchain/go-sdk/overlay/lookup"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/lightwebinc/bcommon/guard"
	bmodule "github.com/lightwebinc/bcommon/module"

	policy "github.com/kryptokrates/nektar-core/guard"
)

func parsePeersList(explicit []string, envCSV string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(raw string) {
		p := strings.TrimRight(strings.TrimSpace(raw), "/")
		if p != "" && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, p := range explicit {
		add(p)
	}
	for p := range strings.SplitSeq(envCSV, ",") {
		add(p)
	}
	return out
}

// isReplayOnlyTopic matches LightBSV overlay-engine/docs/catch-up.md ("What GASP never carries"):
// chain applications forbid unordered synchronization of unspent outputs and catch up strictly via
// ordered bcommon/module.Replayer (`tm_bsecret_*`, `tm_bstore_*`, `tm_borg_*`, `tm_bchat_*`) or interest (`tm_bdns_*`, `tm_bweb_*`).
func isReplayOnlyTopic(topic string) bool {
	for _, pfx := range []string{
		"tm_bsecret_",
		"tm_bstore_",
		"tm_bstoreblob_",
		"tm_borg_",
		"tm_bchat_",
		"tm_bdns_",
		"tm_bweb_",
	} {
		if strings.HasPrefix(topic, pfx) {
			return true
		}
	}
	return false
}

// TriggerGASPCatchup wakes the event-driven GASP + Replayer catch-up worker (e.g. after bridge
// reconnect or sequence gap detection) without running a steady-state 60s polling loop (DEV-06).
func (n *Node) TriggerGASPCatchup() {
	if n == nil || n.gaspWakeCh == nil {
		return
	}
	select {
	case n.gaspWakeCh <- struct{}{}:
	default:
	}
}

func (n *Node) gaspSyncLoop() {
	// Initial offline catch-up pass once ready (Paper 006 §4.3 & Paper 008 §6).
	n.runGASPRound()
	// When gaspInterval <= 0 (default in plane mode), GASP is strictly event-driven (startup + gap/reconnect
	// triggers via TriggerGASPCatchup), eliminating steady-state O(N) origin polling (DEV-06).
	if n.gaspInterval <= 0 {
		for {
			select {
			case <-n.stopCh:
				return
			case <-n.gaspWakeCh:
				n.runGASPRound()
			}
		}
	}
	t := time.NewTicker(n.gaspInterval)
	defer t.Stop()
	for {
		select {
		case <-n.stopCh:
			return
		case <-n.gaspWakeCh:
			n.runGASPRound()
		case <-t.C:
			n.runGASPRound()
		}
	}
}

func (n *Node) runGASPRound() {
	if !n.Ready() {
		return
	}
	for _, peer := range n.gaspPeers {
		select {
		case <-n.stopCh:
			return
		default:
		}
		rCtx, cancel := context.WithTimeout(n.modCtx, 2*time.Minute)
		if _, err := n.SyncFromPeer(rCtx, peer); err != nil && !errors.Is(err, context.Canceled) {
			log.Printf("hub: GASP/replay sync from %s: %v", peer, err)
		}
		cancel()
	}
}

// SyncFromPeer runs one LightBSV catch-up round from peerOrigin:
//  1. BRC-88 GASP pulls (`POST /requestSyncResponse` + `POST /requestForeignGASPNode`) for independent-UTXO topics
//     (`tm_nektar_*`, `tm_bbox_*`, `tm_finger`, `tm_log_*`) in peer score order with durable `GetLastInteraction` cursors.
//  2. Ordered `bcommon/module.Replayer` walks for chain topics (`tm_bsecret_*`, `tm_bstore_*`, `tm_borg_*`)
//     with durable `DoesAppliedTransactionExist` parent (`After`) verification.
func (n *Node) SyncFromPeer(ctx context.Context, peerOrigin string) (SyncResult, error) {
	peer := strings.TrimRight(strings.TrimSpace(peerOrigin), "/")
	res := SyncResult{Peer: peer}
	if n == nil || peer == "" || n.oeStore == nil || n.oeEngine == nil {
		return res, nil
	}

	topics := n.Topics()
	var firstErr error
	for _, topic := range topics {
		if isReplayOnlyTopic(topic) {
			continue
		}
		if ctx.Err() != nil {
			return res, ctx.Err()
		}
		if err := n.pullTopicGASP(ctx, peer, topic, &res); err != nil {
			if isTopicNotCarriedErr(err) {
				continue
			}
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	if err := n.replayChainModulesFromPeer(ctx, peer, 64, 512, &res); err != nil {
		if firstErr == nil {
			firstErr = err
		}
	}
	if firstErr != nil {
		n.gaspSyncErrors.Add(1)
		n.Telemetry().IncGASPPeerError(peer)
	} else {
		n.lastGASPSyncUnix.Store(time.Now().Unix())
		n.Telemetry().SetGASPSyncLag(0)
	}
	return res, firstErr
}

// SyncTopicFromPeerSince runs a targeted BRC-88 GASP catch-up round for a single independent-UTXO
// topic (e.g. `tm_bbox_<office>`) from peerOrigin, advancing the stored cursor to at least minSince
// first when no prior cursor exists so newly spawned edge replicas avoid backfilling months of history.
func (n *Node) SyncTopicFromPeerSince(ctx context.Context, peerOrigin, topic string, minSince float64) (SyncResult, error) {
	peer := strings.TrimRight(strings.TrimSpace(peerOrigin), "/")
	topic = strings.TrimSpace(topic)
	res := SyncResult{Peer: peer}
	if n == nil || peer == "" || topic == "" || isReplayOnlyTopic(topic) || n.oeStore == nil || n.oeEngine == nil {
		return res, nil
	}
	if minSince > 0 {
		cur, err := n.oeStore.GetLastInteraction(ctx, peer, topic)
		if err != nil || cur < minSince {
			_ = n.oeStore.UpdateLastInteraction(ctx, peer, topic, minSince)
		}
	}
	err := n.pullTopicGASP(ctx, peer, topic, &res)
	if err == nil {
		n.lastGASPSyncUnix.Store(time.Now().Unix())
	}
	return res, err
}

func (n *Node) loadReplayCursors(path string) {
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) == 0 {
		return
	}
	var m map[string]any
	if json.Unmarshal(raw, &m) == nil && len(m) > 0 {
		n.replayWalkMu.Lock()
		for k, v := range m {
			n.replayCursors[k] = v
		}
		n.replayWalkMu.Unlock()
	}
}

func (n *Node) saveReplayCursors() {
	if n == nil || n.dataDir == "" {
		return
	}
	n.replayWalkMu.Lock()
	snap := make(map[string]any, len(n.replayCursors))
	for k, v := range n.replayCursors {
		snap[k] = v
	}
	n.replayWalkMu.Unlock()
	raw, err := json.Marshal(snap)
	if err != nil {
		return
	}
	dir := filepath.Join(n.dataDir, "state")
	_ = os.MkdirAll(dir, 0o700)
	tmp := filepath.Join(dir, "gasp-cursors.json.tmp")
	dst := filepath.Join(dir, "gasp-cursors.json")
	if os.WriteFile(tmp, raw, 0o600) == nil {
		_ = os.Rename(tmp, dst)
	}
}

// GASPSyncMetrics returns live BRC-88 GASP + Replayer synchronization telemetry for Prometheus & doctor.
func (n *Node) GASPSyncMetrics() (lastSyncUnix int64, lagSeconds float64, syncErrors uint64, peerCount int) {
	if n == nil {
		return 0, 0, 0, 0
	}
	lastSyncUnix = n.lastGASPSyncUnix.Load()
	syncErrors = n.gaspSyncErrors.Load()
	peerCount = len(n.gaspPeers)
	if peerCount > 0 && lastSyncUnix > 0 {
		lagSeconds = max(0, time.Since(time.Unix(lastSyncUnix, 0)).Seconds())
	}
	return lastSyncUnix, lagSeconds, syncErrors, peerCount
}

// OverlayBackend reports the active Hub overlay outpoint index engine ("pebble" or "sqlite").
func (n *Node) OverlayBackend() string {
	if n == nil || n.oeStore == nil {
		return ""
	}
	return n.oeStore.Backend()
}

// SSESubscriberCount returns the number of active WAN/NAT topic stream SSE subscribers.
func (n *Node) SSESubscriberCount() int {
	if n == nil || n.sseTopics == nil {
		return 0
	}
	return n.sseTopics.Count()
}

// LatestHeaderAge returns the wallclock age and height of the highest witnessed PoW block header when available.
func (n *Node) LatestHeaderAge() (time.Duration, uint32, bool) {
	if n == nil || n.tracker == nil {
		return 0, 0, false
	}
	if ap, ok := any(n.tracker).(interface {
		LatestHeaderAge() (time.Duration, uint32, bool)
	}); ok {
		return ap.LatestHeaderAge()
	}
	return 0, 0, false
}

func isTopicNotCarriedErr(err error) bool {
	if err == nil {
		return false
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "topic not carried") ||
		strings.Contains(low, "unknown-topic") ||
		strings.Contains(low, "unknown topic") ||
		strings.Contains(low, "404-server error") ||
		strings.Contains(low, "bucket this host does not carry") ||
		strings.Contains(low, "does not carry office") ||
		strings.Contains(low, "index is not restored yet")
}

func isPermanentRemoteGASPFetchErr(err error) bool {
	if err == nil {
		return false
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "missing-input") ||
		strings.Contains(low, "404-server error") ||
		strings.Contains(low, "400-server error") ||
		strings.Contains(low, "not found") ||
		strings.Contains(low, "unknown outpoint")
}

func (n *Node) pullTopicGASP(ctx context.Context, peer, topic string, res *SyncResult) error {
	since, err := n.oeStore.GetLastInteraction(ctx, peer, topic)
	if err != nil {
		since = 0
	}
	remote := engine.NewOverlayGASPRemote(peer, topic, n.httpClient, n.gaspConcurrency)
	initResp, err := remote.GetInitialResponse(ctx, &gasp.InitialRequest{
		Version: 1,
		Since:   since,
		Limit:   engine.DefaultGASPSyncLimit,
	})
	if err != nil {
		return fmt.Errorf("GASP list %s (%s): %w", peer, topic, err)
	}
	if initResp == nil || len(initResp.UTXOList) == 0 {
		return nil
	}

	nextCursor := since
	if topic == "tm_finger" {
		nextCursor, err = n.pullFingerGASPBatch(ctx, remote, topic, initResp.UTXOList, since, res)
		if nextCursor > since {
			_ = n.oeStore.UpdateLastInteraction(ctx, peer, topic, nextCursor)
		}
		return err
	}

	seenTx := make(map[chainhash.Hash]bool, len(initResp.UTXOList))
	for _, item := range initResp.UTXOList {
		if item == nil {
			continue
		}
		scoreNext := nextAfterScore(item.Score)
		if seenTx[item.Txid] {
			nextCursor = max(nextCursor, scoreNext)
			continue
		}
		seenTx[item.Txid] = true

		if n.shouldSkipGASPItem(ctx, topic, item.Txid) {
			res.Skipped++
			nextCursor = max(nextCursor, scoreNext)
			continue
		}

		op := &transaction.Outpoint{Txid: item.Txid, Index: item.OutputIndex}
		rawBEEF, _, fErr := n.assembleGASPObjectBEEF(ctx, remote, op)
		if fErr != nil {
			if isPermanentRemoteGASPFetchErr(fErr) {
				if n.gaspSkipped != nil {
					n.gaspSkipped.Mark(topic, item.Txid)
				}
				n.poisonSkipped.Add(1)
				res.Skipped++
				nextCursor = max(nextCursor, scoreNext)
				continue
			}
			if nextCursor > since {
				_ = n.oeStore.UpdateLastInteraction(ctx, peer, topic, nextCursor)
			}
			return fmt.Errorf("GASP fetch %s %s: %w", topic, op.String(), fErr)
		}
		res.Fetched++

		gaspCtx := withPushExcludePeer(ctx, peer, max(0, n.maxPushHops-1))
		if sErr := n.submitGASPItem(gaspCtx, topic, item.Txid, rawBEEF, res); sErr != nil {
			// Transient error: hold cursor before this object so next round retries it (docs/catch-up.md §5).
			if nextCursor > since {
				_ = n.oeStore.UpdateLastInteraction(ctx, peer, topic, nextCursor)
			}
			return sErr
		}
		nextCursor = max(nextCursor, scoreNext)
	}

	if nextCursor > since {
		_ = n.oeStore.UpdateLastInteraction(ctx, peer, topic, nextCursor)
	}
	return nil
}

func (n *Node) shouldSkipGASPItem(ctx context.Context, topic string, txid chainhash.Hash) bool {
	if n.denyList != nil {
		if _, blocked := n.denyList.Check(policy.DenyKindTxID, txid.String()); blocked {
			return true
		}
	}
	if n.gaspSkipped != nil && n.gaspSkipped.Has(topic, txid) {
		return true
	}
	applied, aErr := n.oeStore.DoesAppliedTransactionExist(ctx, &overlay.AppliedTransaction{
		Txid:  &txid,
		Topic: topic,
	})
	return aErr == nil && applied
}

func (n *Node) submitGASPItem(ctx context.Context, topic string, txid chainhash.Hash, rawBEEF []byte, res *SyncResult) error {
	_, sErr := n.Submit(ctx, rawBEEF, []string{topic})
	switch {
	case sErr == nil:
		res.Admitted++
		return nil
	case errors.Is(sErr, ErrRelayFeeRequired):
		// Unpaid bbox carrier encountered during GASP pull on a paid-relay Hub: advance GASP cursor
		// without tombstoning in gaspSkipped so a subsequent paid X-Nektar-Relay-Bounty push still admits cleanly.
		res.Skipped++
		return nil
	case errors.Is(sErr, ErrHubRefused), errors.Is(sErr, ErrHubTakedown):
		// Permanent refusal (e.g. expired OfferAd still sitting on remote peer): tombstone so GASP
		// advances its cursor and never re-fetches this tx in an infinite 60s loop.
		if n.gaspSkipped != nil {
			n.gaspSkipped.Mark(topic, txid)
		}
		n.poisonSkipped.Add(1)
		res.Skipped++
		return nil
	default:
		return sErr
	}
}

func (n *Node) pullFingerGASPBatch(
	ctx context.Context,
	remote *engine.OverlayGASPRemote,
	topic string,
	utxos []*gasp.Output,
	since float64,
	res *SyncResult,
) (float64, error) {
	nextCursor := since
	seenTx := make(map[chainhash.Hash]bool, len(utxos))
	pending := make([]gaspBatchEntry, 0, len(utxos))

	for _, item := range utxos {
		if item == nil {
			continue
		}
		scoreNext := nextAfterScore(item.Score)
		if seenTx[item.Txid] {
			nextCursor = max(nextCursor, scoreNext)
			continue
		}
		seenTx[item.Txid] = true
		if n.shouldSkipGASPItem(ctx, topic, item.Txid) {
			res.Skipped++
			nextCursor = max(nextCursor, scoreNext)
			continue
		}
		op := &transaction.Outpoint{Txid: item.Txid, Index: item.OutputIndex}
		rawBEEF, tx, fErr := n.assembleGASPObjectBEEF(ctx, remote, op)
		if fErr != nil {
			if isPermanentRemoteGASPFetchErr(fErr) {
				if n.gaspSkipped != nil {
					n.gaspSkipped.Mark(topic, item.Txid)
				}
				n.poisonSkipped.Add(1)
				res.Skipped++
				nextCursor = max(nextCursor, scoreNext)
				continue
			}
			return nextCursor, fmt.Errorf("GASP fetch %s %s: %w", topic, op.String(), fErr)
		}
		res.Fetched++
		pending = append(pending, gaspBatchEntry{
			txid:    item.Txid,
			score:   item.Score,
			rawBEEF: rawBEEF,
			tx:      tx,
		})
	}

	admittedBefore := res.Admitted
	for _, entry := range orderGASPFingerBatch(pending) {
		if sErr := n.submitGASPItem(ctx, topic, entry.txid, entry.rawBEEF, res); sErr != nil {
			return nextCursor, sErr
		}
		nextCursor = max(nextCursor, nextAfterScore(entry.score))
	}
	if res.Admitted > admittedBefore && n.fingerLS != nil {
		n.fingerLS.RebuildChains()
	}
	return nextCursor, nil
}

func (n *Node) assembleGASPObjectBEEF(ctx context.Context, remote *engine.OverlayGASPRemote, rootOp *transaction.Outpoint) ([]byte, *transaction.Transaction, error) {
	tx, err := n.fetchGASPTransactionGraph(ctx, remote, rootOp, rootOp, 0, map[chainhash.Hash]*transaction.Transaction{})
	if err != nil {
		return nil, nil, err
	}
	raw, err := tx.AtomicBEEF(false)
	if err != nil {
		return nil, nil, err
	}
	if _, _, _, gErr := guard.ParseBEEF(raw, guard.DefaultBound); gErr != nil {
		return nil, nil, fmt.Errorf("assembled GASP AtomicBEEF failed guard: %w", gErr)
	}
	return raw, tx, nil
}

func (n *Node) fetchGASPTransactionGraph(
	ctx context.Context,
	remote *engine.OverlayGASPRemote,
	graphID *transaction.Outpoint,
	targetOp *transaction.Outpoint,
	depth int,
	memo map[chainhash.Hash]*transaction.Transaction,
) (*transaction.Transaction, error) {
	if depth > 64 || len(memo) > 1000 {
		return nil, errors.New("GASP ancestry exceeds safety bound")
	}
	if cached, ok := memo[targetOp.Txid]; ok {
		return cached, nil
	}
	// Reuse locally held BEEF blob if we already store this ancestor under any topic!
	if n.oeStore != nil {
		if rawBlob, bErr := n.oeStore.Blobs.Get(ctx, targetOp.Txid); bErr == nil && len(rawBlob) > 0 {
			if _, tx, _, tErr := guard.ParseBEEF(rawBlob, guard.DefaultBound); tErr == nil && tx != nil {
				memo[targetOp.Txid] = tx
				return tx, nil
			}
		}
	}

	node, err := remote.RequestNode(ctx, graphID, targetOp, true)
	if err != nil || node == nil || len(node.RawTx) == 0 {
		return nil, fmt.Errorf("request foreign GASP node %s: %w", targetOp.String(), err)
	}
	if len(node.RawTx) > maxSubmitBodyBytes || len(node.Proof) > 1<<20 {
		return nil, fmt.Errorf("foreign GASP node %s exceeds byte bound", targetOp.String())
	}
	tx, err := parseGuardedForeignGASPNode(node.RawTx, node.Proof)
	if err != nil {
		return nil, fmt.Errorf("parse foreign GASP node %s: %w", targetOp.String(), err)
	}
	if !tx.TxID().Equal(targetOp.Txid) {
		return nil, fmt.Errorf("peer returned mismatched txid %s for %s", tx.TxID().String(), targetOp.Txid.String())
	}
	memo[targetOp.Txid] = tx
	if tx.MerklePath != nil {
		return tx, nil
	}
	for _, in := range tx.Inputs {
		if in == nil || in.SourceTXID == nil {
			continue
		}
		parentOp := &transaction.Outpoint{Txid: *in.SourceTXID, Index: in.SourceTxOutIndex}
		parentTx, fErr := n.fetchGASPTransactionGraph(ctx, remote, graphID, parentOp, depth+1, memo)
		if fErr != nil {
			return nil, fErr
		}
		in.SourceTransaction = parentTx
	}
	return tx, nil
}

// parseGuardedForeignGASPNode frames an untrusted GASP node's (rawTx, binaryBUMP) as a V1 BEEF
// (`0100beef`) and validates it through `bcommon/guard.ParseBEEF` before go-sdk allocates structs.
func parseGuardedForeignGASPNode(rawTx, rawProof []byte) (*transaction.Transaction, error) {
	if len(rawProof) == 0 {
		tx, err := transaction.NewTransactionFromBytes(rawTx)
		if err != nil || tx == nil {
			return nil, fmt.Errorf("guarded unmined GASP tx parse failed: %w", err)
		}
		if len(tx.Inputs) > 4096 || len(tx.Outputs) > 4096 {
			return nil, errors.New("foreign GASP tx exceeds input/output count cap")
		}
		return tx, nil
	}
	buf := make([]byte, 0, 8+len(rawProof)+len(rawTx))
	buf = binary.LittleEndian.AppendUint32(buf, transaction.BEEF_V1)
	buf = append(buf, 0x01) // nBUMPs = 1
	buf = append(buf, rawProof...)
	buf = append(buf, 0x01) // nTransactions = 1
	buf = append(buf, rawTx...)
	buf = append(buf, 0x01, 0x00) // hasBump = true, bumpIndex = 0
	beef, tx, txid, err := guard.ParseBEEF(buf, guard.DefaultBound)
	if err != nil || tx == nil || txid == nil {
		return nil, fmt.Errorf("guarded BEEF parse failed: %w", err)
	}
	if linked := beef.FindAtomicTransactionByHash(txid); linked != nil {
		return linked, nil
	}
	return tx, nil
}

// replayChainModulesFromPeer executes LightBSV Ruling R-o ordered bcommon/module.Replayer catch-up
// for chain topics (`tm_borg_*`, `tm_bsecret_*`, `tm_bstore_*`), checking durable HasApplied for After parents.
func (n *Node) replayChainModulesFromPeer(ctx context.Context, peer string, maxQuestions, maxObjects int, res *SyncResult) error {
	n.mu.RLock()
	topics := make([]string, 0, len(n.replayers))
	replayers := make(map[string]bmodule.Replayer, len(n.replayers))
	for t, r := range n.replayers {
		if !isReplayOnlyTopic(t) {
			continue
		}
		topics = append(topics, t)
		replayers[t] = r
	}
	n.mu.RUnlock()
	sort.Strings(topics)

	ask := n.peerLookupAsker(peer)
	var firstErr error
	for _, topic := range topics {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		r := replayers[topic]
		cursorKey := topic + "@" + peer
		n.replayWalkMu.Lock()
		cur := n.replayCursors[cursorKey]
		n.replayWalkMu.Unlock()

		isApplied := func(aCtx context.Context, txid chainhash.Hash) (bool, error) {
			return n.oeStore.DoesAppliedTransactionExist(aCtx, &overlay.AppliedTransaction{Txid: &txid, Topic: topic})
		}

		ans, err := r.Replay(ctx, &bmodule.ReplayRequest{
			Topic:        topic,
			Peer:         peer,
			Ask:          ask,
			Cursor:       cur,
			MaxQuestions: maxQuestions,
			MaxObjects:   maxObjects,
			Applied:      isApplied,
		})
		if err != nil {
			if errors.Is(err, bmodule.ErrNoReplay) || isTopicNotCarriedErr(err) {
				continue
			}
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		admittedSet := make(map[chainhash.Hash]bool, len(ans.Objects))
		for _, obj := range ans.Objects {
			res.Fetched++
			parentMissing := slices.ContainsFunc(obj.After, func(dep chainhash.Hash) bool {
				if admittedSet[dep] {
					return false
				}
				ok, _ := isApplied(ctx, dep)
				return !ok
			})
			if parentMissing || len(obj.BEEF) == 0 {
				res.Skipped++
				continue
			}
			if _, sErr := n.Submit(ctx, obj.BEEF, []string{topic}); sErr == nil {
				admittedSet[obj.Txid] = true
				res.Admitted++
			} else if errors.Is(sErr, ErrHubRefused) {
				n.poisonSkipped.Add(1)
				res.Skipped++
			}
		}
		n.replayWalkMu.Lock()
		if ans.Done {
			delete(n.replayCursors, cursorKey)
		} else {
			n.replayCursors[cursorKey] = ans.Cursor
		}
		n.replayWalkMu.Unlock()
		n.saveReplayCursors()
	}
	return firstErr
}

func (n *Node) peerLookupAsker(peer string) bmodule.Ask {
	return func(ctx context.Context, q *lookup.LookupQuestion) (*lookup.LookupAnswer, error) {
		body, err := json.Marshal(q)
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, peer+"/lookup", bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := n.httpClient.Do(req)
		if err != nil {
			return nil, err
		}
		raw, rErr := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
		resp.Body.Close()
		if rErr != nil {
			return nil, rErr
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("peer lookup %s HTTP %d: %s", peer, resp.StatusCode, strings.TrimSpace(string(raw)))
		}
		var ans lookup.LookupAnswer
		if err := json.Unmarshal(raw, &ans); err != nil {
			return nil, err
		}
		return &ans, nil
	}
}

func (n *Node) checkGASPBudget(w http.ResponseWriter, r *http.Request) bool {
	if n.gaspBudget == nil {
		return true
	}
	host := strings.TrimSpace(r.RemoteAddr)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	verdict := n.gaspBudget.Take(host)
	if verdict.OK {
		return true
	}
	retry := max(1, verdict.RetryAfter)
	w.Header().Set("Retry-After", strconv.Itoa(retry))
	writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "ERR_RATE_LIMITED"})
	return false
}

func (n *Node) handleRequestSyncResponse(w http.ResponseWriter, r *http.Request) {
	if !n.checkGASPBudget(w, r) {
		return
	}
	topic := strings.TrimSpace(r.Header.Get("X-BSV-Topic"))
	if topic == "" {
		topic = strings.TrimSpace(r.URL.Query().Get("topic"))
	}
	if topic == "" || isReplayOnlyTopic(topic) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "GASP topic missing or replay-only"})
		return
	}
	if _, ok := n.resolveTopicManager(topic); !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "topic not carried on this host"})
		return
	}
	var req gasp.InitialRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if req.Limit == 0 || req.Limit > engine.DefaultGASPSyncLimit {
		req.Limit = engine.DefaultGASPSyncLimit
	}
	resp, err := n.oeEngine.ProvideForeignSyncResponse(r.Context(), &req, topic)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

type foreignGASPNodeReq struct {
	GraphID     string `json:"graphID"`
	Txid        string `json:"txid"`
	OutputIndex uint32 `json:"outputIndex"`
}

func (n *Node) handleRequestForeignGASPNode(w http.ResponseWriter, r *http.Request) {
	if !n.checkGASPBudget(w, r) {
		return
	}
	topic := strings.TrimSpace(r.Header.Get("X-BSV-Topic"))
	if topic == "" {
		topic = strings.TrimSpace(r.URL.Query().Get("topic"))
	}
	if topic == "" || isReplayOnlyTopic(topic) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "GASP topic missing or replay-only"})
		return
	}
	var req foreignGASPNodeReq
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	graphOp, err := transaction.OutpointFromString(strings.TrimSpace(req.GraphID))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid graphID outpoint"})
		return
	}
	txHash, err := chainhash.NewHashFromHex(strings.TrimSpace(req.Txid))
	if err != nil || txHash == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid txid"})
		return
	}
	targetOp := &transaction.Outpoint{Txid: *txHash, Index: req.OutputIndex}
	node, err := n.oeEngine.ProvideForeignGASPNode(r.Context(), graphOp, targetOp, topic)
	if err != nil {
		if errors.Is(err, engine.ErrMissingOutput) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, node)
}
