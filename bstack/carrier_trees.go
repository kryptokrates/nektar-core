package bstack

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/carrier"
	"github.com/lightwebinc/bcommon/chaintoken"
	"github.com/lightwebinc/bcommon/funding"
	"github.com/lightwebinc/bcommon/mint"
	"github.com/lightwebinc/bcommon/producer"
	"github.com/lightwebinc/bcommon/publish"
)

const (
	maxCarrierTreeHistory      = 16
	carrierProofRefreshBackoff = 15 * time.Second
)

// PersistedCarrierTrees is the durable JSON state persisted for a CarrierPostage instance,
// directly storing LightBSV's canonical funding.Tree records.
type PersistedCarrierTrees struct {
	Current *funding.Tree  `json:"current,omitempty"`
	Held    []funding.Tree `json:"held,omitempty"`
	History []funding.Tree `json:"history,omitempty"`
}

// CarrierFundFunc funds and broadcasts a carrier funding tree of `count` outputs locked to `fundLock`.
type CarrierFundFunc func(ctx context.Context, fundLock *script.Script, count int) (tx *transaction.Transaction, mp *transaction.MerklePath, height uint32, err error)

// CarrierPostageConfig configures a LightBSV producer.Trees + funding.Tree postage allocator.
//
// Crash-Safety / SIGKILL Semantics when SaveFlushInterval > 0:
//   - Newly funded trees (`Adopt`), BUMP proofs (`OnTxMined`), and collision self-heals
//     (`AdvancePastOutpoint`) ALWAYS flush synchronously via `SaveState`, so a funded tree's
//     RawHex/BeefHex and wallet UTXO accounting can NEVER be lost on `SIGKILL` (and `SpendGuard`
//     remains 100% synchronous before broadcast).
//   - Only monotonic `cur.Next` 1-sat unmineable carrier slot increments coalesce across
//     `SaveFlushInterval` (e.g. 100ms) and flush synchronously on `Close()`. If `SIGKILL` hits
//     inside that 100ms window, at most the last in-flight `cur.Next` index rolls back to an
//     already-used slot `k`; when a Hub responds with `funding outpoint <txid>.<k> already ...`,
//     `AdvancePastOutpoint` advances `cur.Next` past `k` and persists synchronously, self-healing
//     in 1 retry with zero money or UTXO corruption.
type CarrierPostageConfig struct {
	IdentityPubHex    string
	Params            carrier.Params
	Topic             string
	Width             int
	OutputSats        uint64
	Ahead             uint32
	Fund              CarrierFundFunc
	LookupProof       func(ctx context.Context, txid string) (*transaction.MerklePath, uint32, bool)
	LookupProofLocal  func(ctx context.Context, txid string) (*transaction.MerklePath, uint32, bool)
	VerifyRoot        func(ctx context.Context, root *chainhash.Hash, height uint32) bool
	LoadState         func() (PersistedCarrierTrees, bool)
	SaveState         func(PersistedCarrierTrees) error
	SaveFlushInterval time.Duration
	PublishTree       func(ctx context.Context, topic string, treeBEEF []byte)
	AllocSweepFee     func(ctx context.Context) (feeTx *transaction.Transaction, feeVout uint32, feeUnlocker transaction.UnlockingScriptTemplate, changeLock *script.Script, fees mint.Fees, err error)
}

type postageTreeState struct {
	cur        *funding.Tree
	history    []funding.Tree
	activeLock *script.Script
	save       func()
}

func (s *postageTreeState) Current() *funding.Tree {
	return s.cur
}

func countLeadingMatchingOutputs(tx *transaction.Transaction, lock *script.Script) uint32 {
	if tx == nil || lock == nil || len(*lock) == 0 {
		return 0
	}
	want := []byte(*lock)
	var n uint32
	for _, out := range tx.Outputs {
		if out == nil || out.LockingScript == nil || !bytes.Equal(*out.LockingScript, want) {
			break
		}
		n++
	}
	return n
}

func clampTreeCountToLock(t *funding.Tree, lock *script.Script) bool {
	if t == nil || lock == nil || len(*lock) == 0 || t.RawHex == "" {
		return false
	}
	tx, err := funding.Rebuild(t.RawHex, t.BumpHex, t.BeefHex)
	if err != nil || tx == nil {
		return false
	}
	actual := countLeadingMatchingOutputs(tx, lock)
	changed := false
	if actual < t.Count {
		t.Count = actual
		changed = true
	}
	if t.Next > t.Count {
		t.Next = t.Count
		changed = true
	}
	return changed
}

func (s *postageTreeState) Adopt(t funding.Tree) error {
	cp := t
	clampTreeCountToLock(&cp, s.activeLock)
	s.cur = &cp
	s.history = producer.Index(s.history, &cp)
	if len(s.history) > maxCarrierTreeHistory {
		s.history = append([]funding.Tree(nil), s.history[len(s.history)-maxCarrierTreeHistory:]...)
	}
	if s.save != nil {
		s.save()
	}
	return nil
}

type localTreeFacadeTransport struct {
	publishFn func(ctx context.Context, topic string, treeBEEF []byte)
}

func (rt localTreeFacadeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	topic := strings.TrimSpace(req.Header.Get("x-topics"))
	if topic == "" {
		topic = "tm_carrier"
	}
	var body []byte
	if req.Body != nil {
		body, _ = io.ReadAll(req.Body)
		_ = req.Body.Close()
	}
	if rt.publishFn != nil && len(body) > 0 {
		rt.publishFn(req.Context(), topic, body)
	}
	raw, _ := json.Marshal(map[string]any{
		topic: map[string]any{
			"outputsToAdmit": []uint32{0},
			"coinsToRetain":  []uint32{},
		},
	})
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(bytes.NewReader(raw)),
	}, nil
}

type heldTreeProof struct {
	bumpHex string
	height  uint32
}

// CarrierPostage unifies PushDrop carrier funding-tree management across Nektar (market ads,
// bbox envelopes/receipts, blogs batches, bfinger records, and beefcat streams) directly on
// lightwebinc/bcommon/producer.Trees + bcommon/funding.Tree + bcommon/carrier.Mint.
type CarrierPostage struct {
	mu             sync.Mutex
	cfg            CarrierPostageConfig
	state          *postageTreeState
	kept           *producer.Kept
	trees          *producer.Trees
	provenHeld     map[string]heldTreeProof
	cachedFundLock *script.Script
	closed         bool

	// Monotonic generation-guarded persistence so SQLite SaveState can run outside p.mu
	// (when SaveFlushInterval > 0) without stale overwrites.
	warmMu         sync.Mutex
	saveMu         sync.Mutex
	appliedSaveGen uint64
	nextSaveGen    uint64
	saveDirty      bool
	saveTimer      *time.Timer

	// Bounded single-worker async Merkle-proof refresh (max 1 goroutine, 15s cooldown, drained on Close).
	proofInFlight   atomic.Bool
	lastProofPollNs atomic.Int64
	activeRemaining atomic.Uint32
	stopCh          chan struct{}
	bgWG            sync.WaitGroup
}

type bgTreeRefillCtxKey struct{}

// WithBackgroundTreeRefill marks ctx as an Ahead background carrier funding-tree pre-mint so
// callers can route broadcast through async txpipe while keeping SpendGuard 100% synchronous.
func WithBackgroundTreeRefill(ctx context.Context) context.Context {
	return context.WithValue(ctx, bgTreeRefillCtxKey{}, true)
}

// IsBackgroundTreeRefill reports whether ctx originates from a background Ahead carrier-tree refill.
func IsBackgroundTreeRefill(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(bgTreeRefillCtxKey{}).(bool)
	return v
}

// NewCarrierPostage opens a CarrierPostage allocator backed by bcommon/producer.Trees.
func NewCarrierPostage(cfg CarrierPostageConfig) *CarrierPostage {
	if cfg.Width <= 0 {
		cfg.Width = 64
	}
	if cfg.Topic == "" {
		cfg.Topic = "tm_nektar"
	}
	p := &CarrierPostage{
		cfg:    cfg,
		state:  &postageTreeState{},
		stopCh: make(chan struct{}),
	}
	p.state.save = p.persistLocked
	p.kept = &producer.Kept{
		Load: p.loadTreeTxLocked,
	}
	payer := &producer.Payer{
		Kept: p.kept,
	}
	sats := cfg.OutputSats
	if sats == 0 {
		sats = 1
	}
	p.trees = &producer.Trees{
		Payer:    payer,
		State:    p.state,
		Identity: strings.ToLower(strings.TrimSpace(cfg.IdentityPubHex)),
		Count:    cfg.Width,
		Sats:     sats,
		Ahead:    cfg.Ahead,
		Topic:    cfg.Topic,
		Facade: &publish.Facade{
			Base: "http://127.0.0.1",
			HTTP: &http.Client{Transport: localTreeFacadeTransport{publishFn: cfg.PublishTree}},
		},
	}

	if cfg.LoadState != nil {
		if loaded, ok := cfg.LoadState(); ok {
			if treeMeetsMinSats(loaded.Current, sats) {
				p.state.cur = loaded.Current
				p.activeRemaining.Store(loaded.Current.Remaining())
			}
			p.state.history = loaded.History
			for _, h := range loaded.Held {
				if treeMeetsMinSats(&h, sats) {
					_ = p.trees.Hold(h)
				}
			}
		}
	}
	return p
}

func treeMeetsMinSats(t *funding.Tree, minSats uint64) bool {
	if t == nil {
		return false
	}
	if minSats <= 1 {
		return true
	}
	tx, err := funding.Rebuild(t.RawHex, t.BumpHex, t.BeefHex)
	if err != nil || tx == nil || len(tx.Outputs) == 0 || tx.Outputs[0] == nil {
		return false
	}
	return tx.Outputs[0].Satoshis >= minSats
}

func (p *CarrierPostage) loadTreeTxLocked(txid string) (*transaction.Transaction, error) {
	if p.state.cur != nil && p.state.cur.Txid == txid {
		return funding.Rebuild(p.state.cur.RawHex, p.state.cur.BumpHex, p.state.cur.BeefHex)
	}
	for i := len(p.state.history) - 1; i >= 0; i-- {
		h := p.state.history[i]
		if h.Txid == txid {
			return funding.Rebuild(h.RawHex, h.BumpHex, h.BeefHex)
		}
	}
	return nil, fmt.Errorf("bstack: funding tree %s not found in postage state", txid)
}

func (p *CarrierPostage) heldWithProofsLocked() []funding.Tree {
	if p.trees == nil {
		return nil
	}
	held := p.trees.Held()
	if len(p.provenHeld) == 0 {
		return held
	}
	for i := range held {
		if held[i].BumpHex == "" {
			if pr, ok := p.provenHeld[held[i].Txid]; ok && pr.bumpHex != "" {
				held[i].BumpHex = pr.bumpHex
				held[i].BeefHex = ""
				held[i].Height = pr.height
			}
		}
	}
	return held
}

func (p *CarrierPostage) snapshotStateLocked(includeHeld bool) (PersistedCarrierTrees, uint64) {
	p.nextSaveGen++
	var held []funding.Tree
	if includeHeld && p.trees != nil {
		held = p.heldWithProofsLocked()
	}
	snap := PersistedCarrierTrees{
		Held:    held,
		History: append([]funding.Tree(nil), p.state.history...),
	}
	if p.state.cur != nil {
		cp := *p.state.cur
		snap.Current = &cp
	}
	return snap, p.nextSaveGen
}

func (p *CarrierPostage) writeSnapshot(snap PersistedCarrierTrees, gen uint64) {
	if p.cfg.SaveState == nil {
		return
	}
	p.saveMu.Lock()
	defer p.saveMu.Unlock()
	if gen < p.appliedSaveGen {
		return
	}
	if err := p.cfg.SaveState(snap); err != nil {
		log.Printf("bstack: persist carrier trees: %v", err)
		return
	}
	p.appliedSaveGen = gen
}

func (p *CarrierPostage) stopSaveTimerLocked() {
	if p.saveTimer != nil {
		if p.saveTimer.Stop() {
			p.bgWG.Done()
		}
		p.saveTimer = nil
	}
}

func (p *CarrierPostage) persistLocked() {
	if p.cfg.SaveState == nil {
		return
	}
	p.stopSaveTimerLocked()
	p.saveDirty = false
	// Do NOT call p.trees.Held() here: persistLocked() is invoked from postageTreeState.Adopt()
	// while producer.Trees already holds its internal lock.
	snap, gen := p.snapshotStateLocked(false)
	p.writeSnapshot(snap, gen)
}

func (p *CarrierPostage) scheduleCursorSaveLocked() {
	if p.cfg.SaveState == nil {
		return
	}
	if p.cfg.SaveFlushInterval <= 0 || p.closed {
		p.persistLocked()
		return
	}
	p.saveDirty = true
	if p.saveTimer != nil {
		return
	}
	p.bgWG.Add(1)
	p.saveTimer = time.AfterFunc(p.cfg.SaveFlushInterval, func() {
		defer p.bgWG.Done()
		p.flushDirtySave()
	})
}

func (p *CarrierPostage) flushDirtySave() {
	p.mu.Lock()
	p.saveTimer = nil
	if p.closed || !p.saveDirty || p.cfg.SaveState == nil {
		p.mu.Unlock()
		return
	}
	p.saveDirty = false
	snap, gen := p.snapshotStateLocked(true)
	p.mu.Unlock()
	p.writeSnapshot(snap, gen)
}

func (p *CarrierPostage) triggerAsyncProofRefresh(txid string) {
	if p == nil || txid == "" || p.cfg.LookupProof == nil {
		return
	}
	nowNs := time.Now().UnixNano()
	lastNs := p.lastProofPollNs.Load()
	if lastNs > 0 && time.Duration(nowNs-lastNs) < carrierProofRefreshBackoff {
		return
	}
	if !p.proofInFlight.CompareAndSwap(false, true) {
		return
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		p.proofInFlight.Store(false)
		return
	}
	p.bgWG.Add(1)
	p.mu.Unlock()

	p.lastProofPollNs.Store(nowNs)
	go func() {
		defer p.bgWG.Done()
		defer p.proofInFlight.Store(false)

		rCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		stopDone := make(chan struct{})
		go func() {
			select {
			case <-p.stopCh:
				cancel()
			case <-stopDone:
			}
		}()
		mp, h, ok := p.cfg.LookupProof(rCtx, txid)
		close(stopDone)
		cancel()
		if ok && mp != nil {
			p.OnTxMined(txid, h, mp)
		}
	}()
}

// AdvancePastOutpoint self-heals `cur.Next` after an ungraceful `SIGKILL` if a Hub reports that
// `fundingOutpoint` ("<txid>.<vout>") was already consumed before the 100ms cursor group-commit flushed.
func (p *CarrierPostage) AdvancePastOutpoint(fundingOutpoint string) bool {
	if p == nil {
		return false
	}
	txid, voutStr, ok := strings.Cut(strings.TrimSpace(fundingOutpoint), ".")
	if !ok || txid == "" {
		return false
	}
	vout64, err := strconv.ParseUint(voutStr, 10, 32)
	if err != nil {
		return false
	}
	wantNext := uint32(vout64) + 1

	p.mu.Lock()
	if p.closed || p.state.cur == nil || !strings.EqualFold(p.state.cur.Txid, txid) {
		p.mu.Unlock()
		return false
	}
	if wantNext <= p.state.cur.Next {
		p.mu.Unlock()
		return false
	}
	if wantNext > p.state.cur.Count {
		wantNext = p.state.cur.Count
	}
	p.state.cur.Next = wantNext
	p.state.history = producer.Index(p.state.history, p.state.cur)
	p.stopSaveTimerLocked()
	p.saveDirty = false
	snap, gen := p.snapshotStateLocked(true)
	p.mu.Unlock()

	p.writeSnapshot(snap, gen)
	return true
}

// SpendSlot allocates one 1-sat funding output from the active funding.Tree (minting or switching
// to an Ahead tree via producer.Trees.Spend when exhausted).
func (p *CarrierPostage) SpendSlot(ctx context.Context, protoWallet sdkwallet.Interface) (*transaction.Transaction, uint32, error) {
	if protoWallet == nil {
		return nil, 0, errors.New("bstack: wallet required for carrier postage")
	}

	treeTx, vout, err := p.spendSlotLocked(ctx, protoWallet)
	if err != nil {
		return nil, 0, err
	}
	if treeTx != nil && treeTx.MerklePath == nil {
		txid := treeTx.TxID().String()
		if p.cfg.LookupProofLocal != nil {
			if mp, h, ok := p.cfg.LookupProofLocal(ctx, txid); ok && mp != nil {
				p.OnTxMined(txid, h, mp)
				cp := *treeTx
				cp.MerklePath = mp
				treeTx = &cp
			}
		} else if p.cfg.LookupProof != nil && p.cfg.SaveFlushInterval <= 0 {
			// Unit-test synchronous mode (no local/async split configured).
			if mp, h, ok := p.cfg.LookupProof(ctx, txid); ok && mp != nil {
				p.OnTxMined(txid, h, mp)
				cp := *treeTx
				cp.MerklePath = mp
				treeTx = &cp
			}
		}
		if treeTx.MerklePath == nil {
			p.triggerAsyncProofRefresh(txid)
		}
	}
	return stripMinedFundAncestors(treeTx), vout, nil
}

func (p *CarrierPostage) spendSlotLocked(ctx context.Context, protoWallet sdkwallet.Interface) (*transaction.Transaction, uint32, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil, 0, errors.New("bstack: carrier postage closed")
	}

	fundLock := p.cachedFundLock
	if fundLock == nil {
		derived, err := carrier.FundingLock(ctx, protoWallet, Originator, p.cfg.Params)
		if err != nil {
			return nil, 0, fmt.Errorf("bstack: derive carrier funding lock: %w", err)
		}
		p.cachedFundLock = derived
		fundLock = derived
	}

	p.state.activeLock = fundLock
	// Self-heal any persisted funding.Tree whose Count exceeds its actual leading fundLock outputs
	// (e.g. when a low-balance Fund callback downsized M=64 -> M=16 plus a trailing P2PKH change output).
	if p.state.cur != nil && clampTreeCountToLock(p.state.cur, fundLock) {
		p.state.history = producer.Index(p.state.history, p.state.cur)
		p.persistLocked()
	}
	if p.state.cur != nil && p.state.cur.Count > 0 && p.trees.Ahead > max(uint32(1), p.state.cur.Count/2) {
		p.trees.Ahead = max(uint32(1), p.state.cur.Count/2)
	}

	p.trees.Fund = p.makeFundCallback(fundLock)

	treeTx, vout, err := p.trees.Spend(ctx, 1)
	if err != nil {
		return nil, 0, err
	}
	if int(vout) >= len(treeTx.Outputs) || treeTx.Outputs[vout] == nil || treeTx.Outputs[vout].LockingScript == nil || !bytes.Equal(*treeTx.Outputs[vout].LockingScript, *fundLock) {
		return nil, 0, fmt.Errorf("bstack: carrier slot %s.%d locking script mismatch (refusing to spend non-carrier output)", treeTx.TxID().String(), vout)
	}
	if cur := p.state.Current(); cur != nil {
		cur.Next = vout + 1
		p.activeRemaining.Store(cur.Remaining())
		if cur.Count > 0 && p.trees.Ahead > max(uint32(1), cur.Count/2) {
			p.trees.Ahead = max(uint32(1), cur.Count/2)
		}
		p.state.history = producer.Index(p.state.history, cur)
	} else {
		p.activeRemaining.Store(0)
	}
	p.scheduleCursorSaveLocked()
	return treeTx, vout, nil
}

func (p *CarrierPostage) makeFundCallback(fundLock *script.Script) func(context.Context, int) (*transaction.Transaction, *transaction.MerklePath, uint32, error) {
	return func(fCtx context.Context, count int) (*transaction.Transaction, *transaction.MerklePath, uint32, error) {
		if p.cfg.Fund == nil {
			return nil, nil, 0, errors.New("bstack: carrier postage Fund callback not configured")
		}
		if p.activeRemaining.Load() > 0 {
			fCtx = WithBackgroundTreeRefill(fCtx)
		}
		tx, mp, h, fErr := p.cfg.Fund(fCtx, fundLock, count)
		if fErr != nil {
			return nil, nil, 0, fErr
		}
		if mp != nil && p.cfg.VerifyRoot != nil {
			root, rErr := mp.ComputeRoot(tx.TxID())
			if rErr != nil || root == nil || !p.cfg.VerifyRoot(fCtx, root, mp.BlockHeight) {
				mp = nil
				tx.MerklePath = nil
			}
		}
		if actual := countLeadingMatchingOutputs(tx, fundLock); actual > 0 && p.trees.Ahead >= actual {
			p.trees.Ahead = max(uint32(1), actual/4)
		}
		return tx, mp, h, nil
	}
}

// stripMinedFundAncestors returns a shallow clone of a mined funding-tree tx whose
// MerklePath is minimized to its single txid and whose inputs carry nil SourceTransactions,
// guaranteeing AtomicBEEF encodes strictly 1 BUMP + 2 transactions (LightBSV boxrec Rule 2).
func stripMinedFundAncestors(fundTx *transaction.Transaction) *transaction.Transaction {
	if fundTx == nil || fundTx.MerklePath == nil {
		return fundTx
	}
	mp := fundTx.MerklePath
	if txHash := fundTx.TxID(); txHash != nil && !chaintoken.MinimalPath(mp, *txHash) {
		if m, err := chaintoken.Minimal(mp, *txHash); err == nil && m != nil {
			mp = m
		}
	}
	cp := *fundTx
	cp.MerklePath = mp
	if len(fundTx.Inputs) > 0 {
		cleanIns := make([]*transaction.TransactionInput, len(fundTx.Inputs))
		for i, in := range fundTx.Inputs {
			if in == nil {
				continue
			}
			ic := *in
			ic.SourceTransaction = nil
			cleanIns[i] = &ic
		}
		cp.Inputs = cleanIns
	}
	return &cp
}

// MintCarrier allocates the next funding slot and mints an unmineable bcommon/carrier PushDrop transaction.
func (p *CarrierPostage) MintCarrier(ctx context.Context, protoWallet sdkwallet.Interface, payload []byte) (beef []byte, fundingOutpoint string, carrierTxID string, err error) {
	fundTx, vout, err := p.SpendSlot(ctx, protoWallet)
	if err != nil {
		return nil, "", "", err
	}
	carrierTx, err := carrier.Mint(ctx, protoWallet, Originator, p.cfg.Params, payload, fundTx, vout)
	if err != nil {
		return nil, "", "", fmt.Errorf("bstack: carrier.Mint: %w", err)
	}
	if len(carrierTx.Inputs) > 0 {
		carrierTx.Inputs[0].SourceTransaction = fundTx
	}
	beef, err = carrierTx.AtomicBEEF(false)
	if err != nil {
		return nil, "", "", fmt.Errorf("bstack: encode carrier AtomicBEEF: %w", err)
	}
	return beef, fmt.Sprintf("%s.%d", fundTx.TxID().String(), vout), carrierTx.TxID().String(), nil
}

// RetractSlot builds and signs a mineable kill-switch sweep spending (treeTxID, vout) on chain via
// LightBSV bcommon/carrier.SweepAt so overlay hosts durably evict the carrier spending that funding output.
func (p *CarrierPostage) RetractSlot(ctx context.Context, protoWallet sdkwallet.Interface, treeTxID string, vout uint32) (string, []byte, error) {
	if protoWallet == nil {
		return "", nil, errors.New("bstack: wallet required for carrier retraction")
	}
	p.mu.Lock()
	fundTx, err := p.loadTreeTxLocked(treeTxID)
	p.mu.Unlock()
	if err != nil || fundTx == nil {
		return "", nil, fmt.Errorf("bstack: funding tree %s not held locally: %w", treeTxID, err)
	}
	if uint64(vout) >= uint64(len(fundTx.Outputs)) {
		return "", nil, fmt.Errorf("bstack: funding vout %d out of range", vout)
	}
	var (
		feeTx       *transaction.Transaction
		feeVout     uint32
		feeUnlocker transaction.UnlockingScriptTemplate
		changeLock  *script.Script
		fees        mint.Fees
	)
	if p.cfg.AllocSweepFee != nil {
		fTx, fVout, fUnl, chg, fPol, fErr := p.cfg.AllocSweepFee(ctx)
		if fErr != nil {
			return "", nil, fmt.Errorf("bstack: allocate sweep fee input: %w", fErr)
		}
		feeTx, feeVout, feeUnlocker, changeLock, fees = fTx, fVout, fUnl, chg, fPol
	}
	if changeLock == nil {
		var lErr error
		changeLock, lErr = carrier.FundingLock(ctx, protoWallet, Originator, p.cfg.Params)
		if lErr != nil {
			return "", nil, lErr
		}
	}
	sweepTx, err := carrier.SweepAt(
		ctx,
		protoWallet,
		Originator,
		p.cfg.Params,
		fundTx,
		[]uint32{vout},
		feeTx,
		feeVout,
		feeUnlocker,
		changeLock,
		fees,
	)
	if err != nil {
		return "", nil, fmt.Errorf("bstack: carrier.SweepAt: %w", err)
	}
	sweepBEEF, err := sweepTx.AtomicBEEF(false)
	if err != nil {
		return "", nil, err
	}
	return sweepTx.TxID().String(), sweepBEEF, nil
}

// OnTxMined upgrades any held funding.Tree matching txid with its minimal verified BUMP.
func (p *CarrierPostage) OnTxMined(txid string, height uint32, mp *transaction.MerklePath) {
	if p == nil || txid == "" || mp == nil {
		return
	}
	txHash, err := chainhash.NewHashFromHex(txid)
	if err != nil {
		return
	}
	if p.cfg.VerifyRoot != nil {
		root, rErr := mp.ComputeRoot(txHash)
		if rErr != nil || root == nil || !p.cfg.VerifyRoot(context.Background(), root, height) {
			return
		}
	}
	if !chaintoken.MinimalPath(mp, *txHash) {
		if m, mErr := chaintoken.Minimal(mp, *txHash); mErr == nil {
			mp = m
		}
	}
	bumpHex := funding.BumpHex(mp)

	p.mu.Lock()
	defer p.mu.Unlock()

	changed := false
	upgrade := func(t *funding.Tree) {
		if t != nil && t.Txid == txid {
			t.BumpHex = bumpHex
			t.BeefHex = ""
			t.Height = height
			changed = true
		}
	}
	upgrade(p.state.cur)
	for i := range p.state.history {
		upgrade(&p.state.history[i])
	}
	heldMatched := false
	for _, ht := range p.trees.Held() {
		if ht.Txid == txid {
			heldMatched = true
			if p.provenHeld == nil {
				p.provenHeld = make(map[string]heldTreeProof)
			}
			p.provenHeld[txid] = heldTreeProof{bumpHex: bumpHex, height: height}
			break
		}
	}
	if changed || heldMatched {
		p.kept.Prove(txid, mp)
		p.persistLocked()
	}
}

// HandleReorg strips cached BUMPs at or above forkHeight so orphaned proofs are never carried.
func (p *CarrierPostage) HandleReorg(forkHeight uint32) {
	if p == nil || forkHeight == 0 {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	changed := false
	downgrade := func(t *funding.Tree) {
		if t == nil || t.BumpHex == "" || t.Height < forkHeight {
			return
		}
		if tx, err := funding.Rebuild(t.RawHex, "", ""); err == nil && tx != nil {
			if b, bErr := tx.AtomicBEEF(false); bErr == nil {
				t.BeefHex = hex.EncodeToString(b)
			}
		}
		t.BumpHex = ""
		t.Height = 0
		changed = true
	}
	downgrade(p.state.cur)
	for i := range p.state.history {
		downgrade(&p.state.history[i])
	}
	for txid, pr := range p.provenHeld {
		if pr.height >= forkHeight {
			delete(p.provenHeld, txid)
			changed = true
		}
	}
	if changed {
		p.persistLocked()
	}
}

// DeriveCarrierFundingLock returns the carrier.FundingLock script for params.
func DeriveCarrierFundingLock(ctx context.Context, w sdkwallet.Interface, params carrier.Params) (*script.Script, error) {
	return carrier.FundingLock(ctx, w, Originator, params)
}

// WarmStock pre-mints one funding.Tree when no active slots exist so first NAT messages do not
// wait on a cold funding transaction or block confirmation.
func (p *CarrierPostage) WarmStock(ctx context.Context, protoWallet sdkwallet.Interface) error {
	if p == nil || protoWallet == nil || p.cfg.Fund == nil {
		return nil
	}
	p.warmMu.Lock()
	defer p.warmMu.Unlock()
	if p.PostageDepth() > 0 {
		return nil
	}
	p.mu.Lock()
	if p.closed || (p.state.cur != nil && p.state.cur.Remaining() > 0) {
		p.mu.Unlock()
		return nil
	}
	fundLock := p.cachedFundLock
	width := p.cfg.Width
	p.mu.Unlock()
	if width <= 0 {
		width = 8
	}
	if fundLock == nil {
		derived, err := carrier.FundingLock(ctx, protoWallet, Originator, p.cfg.Params)
		if err != nil {
			return err
		}
		p.mu.Lock()
		p.cachedFundLock = derived
		p.mu.Unlock()
		fundLock = derived
	}
	tx, mp, h, err := p.cfg.Fund(ctx, fundLock, width)
	if err != nil || tx == nil {
		return err
	}
	actual := countLeadingMatchingOutputs(tx, fundLock)
	if actual == 0 {
		return errors.New("bstack: warm funding tree produced 0 matching lock outputs")
	}
	beefHex, err := funding.KeepBEEF(tx, mp)
	if err != nil {
		return err
	}
	sats := p.cfg.OutputSats
	if sats == 0 {
		sats = 1
	}
	rec := funding.Tree{
		IdentityKeyHex: strings.ToLower(strings.TrimSpace(p.cfg.IdentityPubHex)),
		Txid:           tx.TxID().String(),
		RawHex:         tx.Hex(),
		BumpHex:        funding.BumpHex(mp),
		BeefHex:        beefHex,
		Height:         h,
		Sats:           sats,
		Count:          actual,
		Next:           0,
		Funder:         "wallet",
	}
	return p.HoldTree(rec)
}

// HoldTree adopts or enqueues a pre-minted funding.Tree into the CarrierPostage state.
func (p *CarrierPostage) HoldTree(rec funding.Tree) error {
	rec.IdentityKeyHex = strings.ToLower(strings.TrimSpace(rec.IdentityKeyHex))
	p.mu.Lock()
	if rec.IdentityKeyHex == "" {
		rec.IdentityKeyHex = strings.ToLower(strings.TrimSpace(p.cfg.IdentityPubHex))
	}
	if rec.Count > 0 && p.trees.Ahead > max(uint32(1), rec.Count/2) {
		p.trees.Ahead = max(uint32(1), rec.Count/2)
	}
	if p.state.cur == nil || p.state.cur.Remaining() == 0 {
		_ = p.state.Adopt(rec)
		p.mu.Unlock()
		return nil
	}
	p.mu.Unlock()
	if err := p.trees.Hold(rec); err != nil {
		return err
	}
	p.mu.Lock()
	p.persistLocked()
	p.mu.Unlock()
	return nil
}

// Snapshot returns copies of the current funding.Tree, held Ahead trees, and retired history.
func (p *CarrierPostage) Snapshot() (*funding.Tree, []funding.Tree, []funding.Tree) {
	p.mu.Lock()
	defer p.mu.Unlock()
	var cur *funding.Tree
	if p.state.cur != nil {
		cp := *p.state.cur
		cur = &cp
	}
	return cur, p.trees.Held(), append([]funding.Tree(nil), p.state.history...)
}

// PostageDepth returns the total remaining carrier slots across the active funding tree
// and all pre-warmed Ahead trees (0 when nil or empty).
func (p *CarrierPostage) PostageDepth() int {
	if p == nil {
		return 0
	}
	cur, held, _ := p.Snapshot()
	total := 0
	if cur != nil {
		total += int(cur.Remaining())
	}
	for i := range held {
		total += int(held[i].Remaining())
	}
	return total
}

// HasReadySlot reports whether this CarrierPostage holds at least one unused carrier slot backed
// by either a mined BUMP or a 0-conf SPV BEEF (used by protocols such as LightBSV `blogs` whose
// TopicManager admits 0-conf carrier batches directly without waiting for a funding-tree block).
func (p *CarrierPostage) HasReadySlot(ctx context.Context) bool {
	if p == nil {
		return false
	}
	_ = ctx
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return false
	}
	if p.state.cur != nil && p.state.cur.Remaining() > 0 && (p.state.cur.BumpHex != "" || p.state.cur.BeefHex != "") {
		return true
	}
	for _, ht := range p.trees.Held() {
		if ht.Remaining() > 0 && (ht.BumpHex != "" || ht.BeefHex != "") {
			return true
		}
	}
	return false
}

// HasProvenSlot reports whether the active or held funding trees currently hold at least one unused
// carrier slot backed by a mined BUMP (refreshing via LookupProof once if needed and promoting a
// proven standby tree if `cur` is empty or still unmined).
func (p *CarrierPostage) HasProvenSlot(ctx context.Context) bool {
	if p == nil {
		return false
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return false
	}
	if p.state.cur != nil && p.state.cur.Remaining() > 0 && p.state.cur.BumpHex != "" {
		p.mu.Unlock()
		return true
	}
	var unminedTxIDs []string
	if p.state.cur != nil && p.state.cur.Remaining() > 0 && p.state.cur.Txid != "" {
		unminedTxIDs = append(unminedTxIDs, p.state.cur.Txid)
	}
	for _, ht := range p.heldWithProofsLocked() {
		if ht.Remaining() == 0 {
			continue
		}
		if ht.BumpHex != "" {
			// Promote an already-proven standby tree when cur is empty or still unmined.
			_ = p.state.Adopt(ht)
			delete(p.provenHeld, ht.Txid)
			p.activeRemaining.Store(ht.Remaining())
			p.mu.Unlock()
			return true
		}
		if ht.Txid != "" {
			unminedTxIDs = append(unminedTxIDs, ht.Txid)
		}
	}
	lookup := p.cfg.LookupProof
	p.mu.Unlock()

	if lookup == nil || len(unminedTxIDs) == 0 {
		return false
	}
	for _, txid := range unminedTxIDs {
		if mp, h, ok := lookup(ctx, txid); ok && mp != nil {
			p.OnTxMined(txid, h, mp)
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.state.cur != nil && p.state.cur.Remaining() > 0 && p.state.cur.BumpHex != "" {
		return true
	}
	for _, ht := range p.heldWithProofsLocked() {
		if ht.Remaining() > 0 && ht.BumpHex != "" {
			_ = p.state.Adopt(ht)
			delete(p.provenHeld, ht.Txid)
			p.activeRemaining.Store(ht.Remaining())
			return true
		}
	}
	return false
}

// EnsureMinProvenSlots guarantees the postage pool holds at least `minSlots` unused slots backed
// by a mined BUMP. Crucially, if `cur` still has proven slots remaining (`0 < rem < minSlots`),
// the newly minted replacement tree is queued via `HoldTree` (background standby) instead of
// overwriting `cur`, so ongoing 0-conf sends never stall during rollover.
func (p *CarrierPostage) EnsureMinProvenSlots(ctx context.Context, protoWallet sdkwallet.Interface, minSlots uint32) (uint32, bool) {
	if p == nil || protoWallet == nil {
		return 0, false
	}
	if minSlots == 0 {
		minSlots = 1
	}
	_ = p.HasProvenSlot(ctx)

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return 0, false
	}
	var provenTotal, pendingUnmined uint32
	if p.state.cur != nil {
		rem := p.state.cur.Remaining()
		if p.state.cur.BumpHex != "" {
			provenTotal += rem
		} else {
			pendingUnmined += rem
		}
	}
	for _, ht := range p.heldWithProofsLocked() {
		rem := ht.Remaining()
		if ht.BumpHex != "" {
			provenTotal += rem
		} else {
			pendingUnmined += rem
		}
	}
	if provenTotal >= minSlots {
		p.mu.Unlock()
		return provenTotal, true
	}
	if pendingUnmined >= minSlots {
		// Fresh replacement tree already broadcast and awaiting its first mined block; do not re-mint.
		p.mu.Unlock()
		return provenTotal, false
	}
	fundLock := p.cachedFundLock
	width := p.cfg.Width
	p.mu.Unlock()

	if width < int(minSlots) {
		width = int(minSlots) * 2
	}
	if fundLock == nil {
		derived, err := carrier.FundingLock(ctx, protoWallet, Originator, p.cfg.Params)
		if err != nil {
			return provenTotal, false
		}
		p.mu.Lock()
		p.cachedFundLock = derived
		p.mu.Unlock()
		fundLock = derived
	}
	if p.cfg.Fund == nil {
		return provenTotal, false
	}
	tx, mp, h, err := p.cfg.Fund(ctx, fundLock, width)
	if err != nil || tx == nil {
		return provenTotal, false
	}
	actual := countLeadingMatchingOutputs(tx, fundLock)
	if actual == 0 {
		return provenTotal, false
	}
	beefHex, err := funding.KeepBEEF(tx, mp)
	if err != nil {
		return provenTotal, false
	}
	sats := p.cfg.OutputSats
	if sats == 0 {
		sats = 1
	}
	rec := funding.Tree{
		IdentityKeyHex: strings.ToLower(strings.TrimSpace(p.cfg.IdentityPubHex)),
		Txid:           tx.TxID().String(),
		RawHex:         tx.Hex(),
		BumpHex:        funding.BumpHex(mp),
		BeefHex:        beefHex,
		Height:         h,
		Sats:           sats,
		Count:          actual,
		Next:           0,
		Funder:         "wallet",
	}
	// Never overwrite a still-usable mined cur tree with an unmined replacement!
	_ = p.HoldTree(rec)
	if rec.BumpHex != "" {
		provenTotal += rec.Remaining()
	}
	return provenTotal, provenTotal >= minSlots
}

// Close drains any background Ahead mints, proof refreshes, and pending group-commit state flushes cleanly.
func (p *CarrierPostage) Close(ctx context.Context) {
	if p == nil {
		return
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	close(p.stopCh)
	p.stopSaveTimerLocked()
	dirty := p.saveDirty
	p.saveDirty = false
	var snap PersistedCarrierTrees
	var gen uint64
	if dirty && p.cfg.SaveState != nil {
		snap, gen = p.snapshotStateLocked(true)
	}
	trees := p.trees
	p.mu.Unlock()

	if dirty && p.cfg.SaveState != nil {
		p.writeSnapshot(snap, gen)
	}
	p.bgWG.Wait()
	if trees != nil {
		_ = trees.Wait(ctx)
	}
}
