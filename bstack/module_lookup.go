package bstack

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/overlay"
	"github.com/bsv-blockchain/go-sdk/overlay/lookup"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/lightwebinc/bcommon/guard"
	"github.com/lightwebinc/bcommon/module"
	"github.com/lightwebinc/bcommon/replay"

	policy "github.com/kryptokrates/nektar-core/guard"
)

// MarketLookupService implements lightwebinc/bcommon/module.LookupService + SpendListener + Restorer
// for `ls_nektar` with O(1) FIFO eviction, secondary inverted indexes for O(matches) queries, and
// on-demand BEEF hydration via beefLoader so raw BEEF bytes are never pinned in Go heap.
type MarketLookupService struct {
	mu         sync.RWMutex
	records    map[string]indexedRecord // outpoint string -> record
	order      []string
	orderHead  int
	byWantID   map[string]map[string]struct{}
	byOfferID  map[string]map[string]struct{}
	byBoxID    map[string]map[string]struct{}
	byBoxName  map[string]map[string]struct{}
	byDomain         map[string]map[string]struct{}
	byPub            map[string]map[string]struct{}
	bySubjectPub     map[string]map[string]struct{}
	byAttestSlot     map[string]string // issuer|dealId|role -> opKey (keeps highest Seq)
	byKind           map[ArtifactKind]map[string]struct{}
	fundingToCarrier  map[string]string
	fundingToTxid     map[string]string // persists retired/consumed slot locks even when not in s.records
	unminedRootToTree map[string]string // mined root outpoint -> single allowed 0-conf funding tree txid
	retractedFunding  map[string]bool
	retractedOrder    []string
	deny              *policy.DenyList
	onAdmit           func(MarketEvent)
	onJournalAdd     func(op transaction.Outpoint, topic string, admittedAt int64)
	onJournalDel     func(op transaction.Outpoint)
	onStorageEvict   func(ctx context.Context, op transaction.Outpoint, topic string)
	beefLoader       func(ctx context.Context, op transaction.Outpoint, topic string) ([]byte, error)
	priced       map[string]bool
	termsRoute   string
	nextSeq      atomic.Int64
	restored     atomic.Bool
	host         module.Host
}

const (
	maxIndexedMarketRecords    = 262144
	maxInlineFallbackRecords   = 4096
	MaxActiveRecordsPerPubkey  = 256
	maxRetractedFundingEntries = 262144
)

type indexedRecord struct {
	seq               int64
	outpoint          transaction.Outpoint
	fundingOutpoint   string
	topic             string
	payload           MarketPayload
	beef              []byte
	admittedAt        int64
	wantID            string
	offerID           string
	boxID             string
	boxName           string
	pub               string
	buyerPub          string
	subjectPub        string
	attestSlot        string
	attestSeq         uint32
	domains           []string
	ontologyIDs       []string
	targetOntologyIDs []string
	exp               int64
}

// NewMarketLookupService creates an ls_nektar lookup service.
func NewMarketLookupService(host module.Host, onAdmit func(MarketEvent)) *MarketLookupService {
	s := &MarketLookupService{
		records:          make(map[string]indexedRecord, 1024),
		byWantID:         make(map[string]map[string]struct{}),
		byOfferID:        make(map[string]map[string]struct{}),
		byBoxID:          make(map[string]map[string]struct{}),
		byBoxName:        make(map[string]map[string]struct{}),
		byDomain:         make(map[string]map[string]struct{}),
		byPub:            make(map[string]map[string]struct{}),
		bySubjectPub:     make(map[string]map[string]struct{}),
		byAttestSlot:     make(map[string]string),
		byKind:           make(map[ArtifactKind]map[string]struct{}),
		fundingToCarrier:  make(map[string]string),
		fundingToTxid:     make(map[string]string),
		unminedRootToTree: make(map[string]string),
		retractedFunding:  make(map[string]bool),
		onAdmit:           onAdmit,
		host:             host,
	}
	s.restored.Store(true)
	return s
}

// SetStorageEvictor attaches an optional engine storage deleter invoked when a kill-switch sweep retracts a held carrier.
func (s *MarketLookupService) SetStorageEvictor(fn func(ctx context.Context, op transaction.Outpoint, topic string)) {
	s.mu.Lock()
	s.onStorageEvict = fn
	s.mu.Unlock()
}

// SetDenyList wires an operator takedown DenyList into ls_nektar.
func (s *MarketLookupService) SetDenyList(dl *policy.DenyList) {
	s.mu.Lock()
	s.deny = dl
	s.mu.Unlock()
}

// CheckFundingSlot implements FundingOutpointTracker: refuses a carrier whose nk\x02 funding outpoint
// was already retracted by a kill-switch sweep or is already occupied by a different carrier txid.
func (s *MarketLookupService) CheckFundingSlot(fundingOutpoint, carrierTxid string) error {
	if fundingOutpoint == "" {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.retractedFunding[fundingOutpoint] {
		return fmt.Errorf("funding outpoint %s is retracted", fundingOutpoint)
	}
	if prevTxid, locked := s.fundingToTxid[fundingOutpoint]; locked && prevTxid != carrierTxid {
		return fmt.Errorf("funding outpoint %s already consumed by carrier %s", fundingOutpoint, prevTxid)
	}
	if opKey, exists := s.fundingToCarrier[fundingOutpoint]; exists {
		if existing, ok := s.records[opKey]; ok && existing.outpoint.Txid.String() != carrierTxid {
			return fmt.Errorf("funding outpoint %s already claimed by carrier %s", fundingOutpoint, existing.outpoint.Txid.String())
		}
	}
	return nil
}

// CheckUnminedTreeRoot enforces that a single mined L1 UTXO can back at most ONE 0-conf nk\x02 funding tree,
// completely closing the zero-satoshi double-spent intermediate-tx Sybil multiplication vector.
func (s *MarketLookupService) CheckUnminedTreeRoot(rootOutpoint, fundTxid string) error {
	if rootOutpoint == "" || fundTxid == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if prevTree, exists := s.unminedRootToTree[rootOutpoint]; exists && prevTree != fundTxid {
		return fmt.Errorf("mined root outpoint %s already backs unmined funding tree %s", rootOutpoint, prevTree)
	}
	if len(s.unminedRootToTree) >= maxIndexedMarketRecords {
		clear(s.unminedRootToTree)
	}
	s.unminedRootToTree[rootOutpoint] = fundTxid
	return nil
}

// MarkRestored sets whether the lookup service has finished restoring from storage.
func (s *MarketLookupService) MarkRestored(ok bool) {
	s.restored.Store(ok)
}

// Restored reports whether the lookup service is ready to answer queries (used by termsroute.Answerer).
func (s *MarketLookupService) Restored() bool {
	return s.restored.Load()
}

// SetPricedClasses configures which lookup classes ("history", "export", "search") are priced on the
// host's terms route so unauthenticated engine /lookup refuses them naming termsRoute (bcommon/docs/host-module.md).
func (s *MarketLookupService) SetPricedClasses(priced map[string]bool, termsRoute string) {
	s.mu.Lock()
	cp := make(map[string]bool, len(priced))
	for k, v := range priced {
		if v {
			cp[k] = true
		}
	}
	s.priced = cp
	s.termsRoute = termsRoute
	s.mu.Unlock()
}

// SetJournalHooks wires optional outpoint row journal callbacks (NEKTAR_STATE_DIR/rows.jsonl).
func (s *MarketLookupService) SetJournalHooks(onAdd func(op transaction.Outpoint, topic string, admittedAt int64), onDel func(op transaction.Outpoint)) {
	s.mu.Lock()
	s.onJournalAdd = onAdd
	s.onJournalDel = onDel
	s.mu.Unlock()
}

// Counts returns live indexed record counts for Prometheus gauges.
func (s *MarketLookupService) Counts() (total, wants, offers, attestations int) {
	s.mu.RLock()
	total = len(s.records)
	wants = len(s.byKind[KindWant])
	offers = len(s.byKind[KindOffer])
	attestations = len(s.byKind[KindAttestation])
	s.mu.RUnlock()
	return total, wants, offers, attestations
}

func addStrSet(idx map[string]map[string]struct{}, k, opKey string) {
	if k == "" {
		return
	}
	m := idx[k]
	if m == nil {
		m = make(map[string]struct{}, 4)
		idx[k] = m
	}
	m[opKey] = struct{}{}
}

func delStrSet(idx map[string]map[string]struct{}, k, opKey string) {
	if k == "" {
		return
	}
	if m := idx[k]; m != nil {
		delete(m, opKey)
		if len(m) == 0 {
			delete(idx, k)
		}
	}
}

func (s *MarketLookupService) addSecondaryLocked(opKey string, rec *indexedRecord) {
	if rec.wantID != "" {
		addStrSet(s.byWantID, rec.wantID, opKey)
	}
	if rec.offerID != "" {
		addStrSet(s.byOfferID, rec.offerID, opKey)
	}
	if rec.boxID != "" {
		addStrSet(s.byBoxID, rec.boxID, opKey)
	}
	if rec.boxName != "" {
		addStrSet(s.byBoxName, strings.ToLower(strings.TrimSpace(rec.boxName)), opKey)
	}
	if rec.pub != "" {
		addStrSet(s.byPub, rec.pub, opKey)
	}
	if rec.subjectPub != "" {
		addStrSet(s.bySubjectPub, strings.ToLower(strings.TrimSpace(rec.subjectPub)), opKey)
	}
	if rec.attestSlot != "" {
		s.byAttestSlot[rec.attestSlot] = opKey
	}
	for _, d := range rec.domains {
		if dl := strings.ToLower(strings.TrimSpace(d)); dl != "" {
			addStrSet(s.byDomain, dl, opKey)
		}
	}
	if rec.payload.Kind != "" {
		m := s.byKind[rec.payload.Kind]
		if m == nil {
			m = make(map[string]struct{}, 64)
			s.byKind[rec.payload.Kind] = m
		}
		m[opKey] = struct{}{}
	}
}

func (s *MarketLookupService) removeRecordLocked(opKey string) {
	rec, ok := s.records[opKey]
	if !ok {
		return
	}
	delete(s.records, opKey)
	if rec.fundingOutpoint != "" && s.fundingToCarrier[rec.fundingOutpoint] == opKey {
		delete(s.fundingToCarrier, rec.fundingOutpoint)
	}
	delStrSet(s.byWantID, rec.wantID, opKey)
	delStrSet(s.byOfferID, rec.offerID, opKey)
	delStrSet(s.byBoxID, rec.boxID, opKey)
	if rec.boxName != "" {
		delStrSet(s.byBoxName, strings.ToLower(strings.TrimSpace(rec.boxName)), opKey)
	}
	delStrSet(s.byPub, rec.pub, opKey)
	if rec.subjectPub != "" {
		delStrSet(s.bySubjectPub, strings.ToLower(strings.TrimSpace(rec.subjectPub)), opKey)
	}
	if rec.attestSlot != "" && s.byAttestSlot[rec.attestSlot] == opKey {
		delete(s.byAttestSlot, rec.attestSlot)
	}
	for _, d := range rec.domains {
		if dl := strings.ToLower(strings.TrimSpace(d)); dl != "" {
			delStrSet(s.byDomain, dl, opKey)
		}
	}
	if m := s.byKind[rec.payload.Kind]; m != nil {
		delete(m, opKey)
		if len(m) == 0 {
			delete(s.byKind, rec.payload.Kind)
		}
	}
}

func (s *MarketLookupService) AdmissionMode() module.AdmissionMode {
	return module.AdmitWholeTx
}

func (s *MarketLookupService) SpendNotificationMode() module.SpendNotificationMode {
	return module.SpendTxid
}

// SetBEEFLoader attaches an on-demand BEEF loader backed by OverlayStore/BlobStore/HubStore.
// Once attached, MarketLookupService drops raw BEEF bytes from its in-memory index (saving 1-4 GiB RAM)
// and hydrates AtomicBEEF strictly for matched Lookup results.
func (s *MarketLookupService) SetBEEFLoader(fn func(ctx context.Context, op transaction.Outpoint, topic string) ([]byte, error)) {
	s.mu.Lock()
	s.beefLoader = fn
	if fn != nil {
		for k, rec := range s.records {
			if len(rec.beef) > 0 {
				rec.beef = nil
				s.records[k] = rec
			}
		}
	}
	s.mu.Unlock()
}

// RefreshProof upgrades an already-indexed outpoint's inline BEEF bytes and emits a refreshed
// MarketEvent when a republished transaction arrives with a verified mined BUMP (Paper 006 §4.1,
// Paper 008 §3, DEV-10). Returns true when the proof was upgraded.
func (s *MarketLookupService) RefreshProof(op transaction.Outpoint, topic string, atomicBytes []byte) bool {
	if s == nil || len(atomicBytes) == 0 {
		return false
	}
	_, tx, _, err := guard.ParseBEEF(atomicBytes, guard.DefaultBound)
	if err != nil || tx == nil || tx.MerklePath == nil {
		return false
	}
	key := op.String()
	s.mu.Lock()
	rec, exists := s.records[key]
	if !exists {
		s.mu.Unlock()
		return false
	}
	if s.beefLoader == nil && slices.Equal(rec.beef, atomicBytes) {
		s.mu.Unlock()
		return false
	}
	if s.beefLoader == nil {
		rec.beef = append([]byte(nil), atomicBytes...)
	}
	rec.seq = s.nextSeq.Add(1)
	if topic != "" {
		rec.topic = topic
	}
	s.records[key] = rec
	onAdmit := s.onAdmit
	s.mu.Unlock()

	if onAdmit != nil {
		onAdmit(MarketEvent{
			Seq:        rec.seq,
			Topic:      rec.topic,
			TxID:       op.Txid.String(),
			Vout:       op.Index,
			AdmittedAt: rec.admittedAt,
			Payload:    rec.payload,
			BEEF:       append([]byte(nil), atomicBytes...),
		})
	}
	return true
}

func (s *MarketLookupService) indexOutput(ctx context.Context, op transaction.Outpoint, topic string, lock *script.Script, beef []byte) error {
	key := op.String()
	s.mu.RLock()
	_, alreadyIndexed := s.records[key]
	s.mu.RUnlock()
	if alreadyIndexed {
		if len(beef) > 0 {
			s.RefreshProof(op, topic, beef)
		}
		return nil
	}

	var fundingOutpoint string
	var parsedTx *transaction.Transaction
	if pt, ptID, ok := ParsedMarketTxFrom(ctx); ok && ptID == op.Txid.String() {
		parsedTx = pt
	} else if len(beef) > 0 {
		if _, pt, err := ParseCarrierBEEF(beef); err == nil && pt != nil {
			parsedTx = pt
		}
	}
	if parsedTx != nil {
		if swept, isSweep := IsMarketFundingSweep(parsedTx); isSweep {
			s.applyFundingSweep(ctx, op, topic, swept)
			return nil
		}
		if lock == nil && int(op.Index) < len(parsedTx.Outputs) && parsedTx.Outputs[op.Index] != nil {
			lock = parsedTx.Outputs[op.Index].LockingScript
		}
		if len(parsedTx.Inputs) > 0 && parsedTx.Inputs[0].SourceTXID != nil {
			fundingOutpoint = fmt.Sprintf("%s.%d", parsedTx.Inputs[0].SourceTXID.String(), parsedTx.Inputs[0].SourceTxOutIndex)
		}
	}
	p, ok, _ := ExtractMarketPayload(lock)
	if !ok || p.IsUnknownExtensionKind() {
		return nil
	}
	if p.Kind == KindRetirement {
		return s.applyRetirement(ctx, op, topic, fundingOutpoint, p, beef)
	}
	admittedAt := time.Now().UnixMilli()
	rec := indexedRecord{
		seq:             s.nextSeq.Add(1),
		outpoint:        op,
		fundingOutpoint: fundingOutpoint,
		topic:           topic,
		payload:         p,
		admittedAt:      admittedAt,
	}
	if err := populateIndexedRecord(&rec, p); err != nil {
		return err
	}
	s.mu.Lock()
	if s.deny != nil {
		if _, blocked := s.deny.Check(policy.DenyKindTxID, op.Txid.String()); blocked {
			s.mu.Unlock()
			return nil
		}
		if rec.pub != "" {
			if _, blocked := s.deny.Check(policy.DenyKindPubKey, rec.pub); blocked {
				s.mu.Unlock()
				return nil
			}
		}
	}
	if _, exists := s.records[key]; exists {
		s.mu.Unlock()
		return nil
	}
	if fundingOutpoint != "" && s.retractedFunding[fundingOutpoint] {
		s.mu.Unlock()
		return nil
	}
	if s.beefLoader == nil && len(beef) > 0 {
		rec.beef = append([]byte(nil), beef...)
	}
	fifoEvicted := s.upsertRecordLocked(key, &rec)
	if fundingOutpoint != "" {
		s.fundingToCarrier[fundingOutpoint] = key
		s.fundingToTxid[fundingOutpoint] = op.Txid.String()
	}
	cb := s.onAdmit
	jAdd := s.onJournalAdd
	jDel := s.onJournalDel
	evictFn := s.onStorageEvict
	s.mu.Unlock()

	for _, ev := range fifoEvicted {
		if jDel != nil {
			jDel(ev.op)
		}
		if evictFn != nil {
			evictFn(ctx, ev.op, ev.topic)
		}
	}

	if jAdd != nil {
		jAdd(op, topic, admittedAt)
	}
	if s.host != nil {
		s.host.Metrics().Inc("nektar_market_admitted_total", map[string]string{"kind": string(p.Kind)}, 1)
	}
	if cb != nil {
		cb(MarketEvent{
			Seq:        rec.seq,
			Topic:      topic,
			TxID:       op.Txid.String(),
			Vout:       op.Index,
			AdmittedAt: rec.admittedAt,
			Payload:    p,
			BEEF:       append([]byte(nil), beef...),
		})
	}
	return nil
}

type evictedRecordItem struct {
	op    transaction.Outpoint
	topic string
}

func (s *MarketLookupService) markRetractedLocked(fop string) {
	if s.retractedFunding[fop] {
		return
	}
	for len(s.retractedOrder) >= maxRetractedFundingEntries {
		oldest := s.retractedOrder[0]
		s.retractedOrder = s.retractedOrder[1:]
		delete(s.retractedFunding, oldest)
	}
	s.retractedFunding[fop] = true
	s.retractedOrder = append(s.retractedOrder, fop)
}

func (s *MarketLookupService) applyFundingSweep(ctx context.Context, sweepOp transaction.Outpoint, sweepTopic string, swept []string) {
	var evicted []evictedRecordItem
	evicted = append(evicted, evictedRecordItem{op: sweepOp, topic: sweepTopic})
	s.mu.Lock()
	for _, fop := range swept {
		s.markRetractedLocked(fop)
		if opKey, exists := s.fundingToCarrier[fop]; exists {
			if rec, ok := s.records[opKey]; ok {
				evicted = append(evicted, evictedRecordItem{op: rec.outpoint, topic: rec.topic})
			}
			s.removeRecordLocked(opKey)
		}
	}
	jDel := s.onJournalDel
	evictFn := s.onStorageEvict
	s.mu.Unlock()

	for _, ev := range evicted {
		if jDel != nil {
			jDel(ev.op)
		}
		if evictFn != nil {
			evictFn(ctx, ev.op, ev.topic)
		}
	}
}

func (s *MarketLookupService) applyRetirement(ctx context.Context, op transaction.Outpoint, topic, fundingOutpoint string, p MarketPayload, beef []byte) error {
	sr, err := DecodeRetirementPayload(p.Body)
	if err != nil {
		return err
	}
	ret := sr.Retirement
	var retiredItems []evictedRecordItem
	retiredItems = append(retiredItems, evictedRecordItem{op: op, topic: topic})
	s.mu.Lock()
	if fundingOutpoint != "" {
		s.fundingToTxid[fundingOutpoint] = op.Txid.String()
	}
	var candidates map[string]struct{}
	switch ret.Target {
	case string(KindWant):
		candidates = s.byWantID[ret.TargetID]
	case string(KindOffer):
		candidates = s.byOfferID[ret.TargetID]
	}
	var keys []string
	for k := range candidates {
		if existing, exists := s.records[k]; exists && strings.EqualFold(existing.pub, ret.Pub) {
			keys = append(keys, k)
			retiredItems = append(retiredItems, evictedRecordItem{op: existing.outpoint, topic: existing.topic})
		}
	}
	for _, k := range keys {
		s.removeRecordLocked(k)
	}
	cb := s.onAdmit
	jDel := s.onJournalDel
	evictFn := s.onStorageEvict
	s.mu.Unlock()

	for _, ev := range retiredItems {
		if jDel != nil {
			jDel(ev.op)
		}
		if evictFn != nil {
			evictFn(ctx, ev.op, ev.topic)
		}
	}
	if s.host != nil {
		s.host.Metrics().Inc("nektar_market_admitted_total", map[string]string{"kind": string(KindRetirement)}, 1)
	}
	if cb != nil {
		cb(MarketEvent{
			Seq:        s.nextSeq.Add(1),
			Topic:      topic,
			TxID:       op.Txid.String(),
			Vout:       op.Index,
			AdmittedAt: time.Now().UnixMilli(),
			Payload:    p,
			BEEF:       append([]byte(nil), beef...),
		})
	}
	return nil
}

// TombstoneEvict removes all indexed market records matching txidHex or pubKeyHex and returns their outpoints.
func (s *MarketLookupService) TombstoneEvict(ctx context.Context, txidHex, pubKeyHex string) int {
	if s == nil {
		return 0
	}
	txidHex = strings.ToLower(strings.TrimSpace(txidHex))
	pubKeyHex = strings.ToLower(strings.TrimSpace(pubKeyHex))
	var evicted []evictedRecordItem
	s.mu.Lock()
	for k, rec := range s.records {
		if (txidHex != "" && strings.EqualFold(rec.outpoint.Txid.String(), txidHex)) ||
			(pubKeyHex != "" && strings.EqualFold(rec.pub, pubKeyHex)) {
			evicted = append(evicted, evictedRecordItem{op: rec.outpoint, topic: rec.topic})
			s.removeRecordLocked(k)
		}
	}
	jDel := s.onJournalDel
	evictFn := s.onStorageEvict
	s.mu.Unlock()
	for _, ev := range evicted {
		if jDel != nil {
			jDel(ev.op)
		}
		if evictFn != nil {
			evictFn(ctx, ev.op, ev.topic)
		}
	}
	return len(evicted)
}

func (s *MarketLookupService) upsertRecordLocked(key string, rec *indexedRecord) []evictedRecordItem {
	var evicted []evictedRecordItem
	capLimit := maxIndexedMarketRecords
	if s.beefLoader == nil {
		capLimit = maxInlineFallbackRecords
	}
	if existing, ok := s.records[key]; ok {
		rec.seq = existing.seq
		s.removeRecordLocked(key)
	} else {
		// Deduplicate attestations by (issuer, dealId, role) keeping strictly monotonic Seq.
		if rec.attestSlot != "" {
			if prevKey, exists := s.byAttestSlot[rec.attestSlot]; exists {
				if prevRec, ok := s.records[prevKey]; ok {
					if rec.attestSeq < prevRec.attestSeq || (rec.attestSeq == prevRec.attestSeq && rec.admittedAt <= prevRec.admittedAt) {
						return evicted
					}
					evicted = append(evicted, evictedRecordItem{op: prevRec.outpoint, topic: prevRec.topic})
					s.removeRecordLocked(prevKey)
				}
			}
		}
		// Enforce per-pubkey fairness quota (`MaxActiveRecordsPerPubkey`) so 1 identity cannot evict honest peers.
		if pubKey := strings.ToLower(rec.pub); pubKey != "" {
			if pubSet := s.byPub[pubKey]; len(pubSet) >= MaxActiveRecordsPerPubkey {
				var oldestKey string
				var oldestSeq int64 = 1<<62 - 1
				for pk := range pubSet {
					if r, ok := s.records[pk]; ok && r.seq < oldestSeq {
						oldestSeq = r.seq
						oldestKey = pk
					}
				}
				if oldestKey != "" {
					if r, ok := s.records[oldestKey]; ok {
						evicted = append(evicted, evictedRecordItem{op: r.outpoint, topic: r.topic})
					}
					s.removeRecordLocked(oldestKey)
				}
			}
		}
		for len(s.records) >= capLimit && s.orderHead < len(s.order) {
			oldKey := s.order[s.orderHead]
			s.order[s.orderHead] = ""
			s.orderHead++
			if r, ok := s.records[oldKey]; ok {
				evicted = append(evicted, evictedRecordItem{op: r.outpoint, topic: r.topic})
			}
			s.removeRecordLocked(oldKey)
		}
		if s.orderHead > 0 && s.orderHead*2 >= len(s.order) {
			rem := copy(s.order, s.order[s.orderHead:])
			s.order = s.order[:rem]
			s.orderHead = 0
		}
		s.order = append(s.order, key)
	}
	s.records[key] = *rec
	s.addSecondaryLocked(key, rec)
	return evicted
}

func populateIndexedRecord(rec *indexedRecord, p MarketPayload) error {
	switch p.Kind {
	case KindWant:
		return populateWantRecord(rec, p.Body)
	case KindOffer:
		return populateOfferRecord(rec, p.Body)
	case KindAttestation:
		return populateAttestationRecord(rec, p.Body)
	case KindFeedUpdate:
		return populateFeedUpdateRecord(rec, p.Body)
	case KindLawBookRelease:
		sr, err := DecodeLawBookReleasePayload(p.Body)
		if err != nil {
			return err
		}
		rec.pub = sr.Release.Pub
		rec.domains = []string{strings.ToLower(strings.TrimSpace(sr.Release.Shard))}
		if rRoot := strings.ToLower(strings.TrimSpace(sr.Release.RulesRoot)); rRoot != "" {
			rec.ontologyIDs = []string{rRoot}
		}
		rec.exp = sr.Release.Exp
		return nil
	case KindAdjudicationHead:
		sh, err := DecodeAdjudicationHeadPayload(p.Body)
		if err != nil {
			return err
		}
		rec.pub = sh.Head.Pub
		rec.domains = []string{strings.ToLower(strings.TrimSpace(sh.Head.Shard))}
		if rRoot := strings.ToLower(strings.TrimSpace(sh.Head.RulesRoot)); rRoot != "" {
			rec.ontologyIDs = []string{rRoot}
		}
		rec.exp = sh.Head.Exp
		return nil
	default:
		return nil
	}
}

func populateFeedUpdateRecord(rec *indexedRecord, body []byte) error {
	sf, err := DecodeFeedUpdatePayload(body)
	if err != nil {
		return err
	}
	rec.pub = sf.Feed.Pub
	rec.exp = sf.Feed.Exp
	return nil
}

func populateWantRecord(rec *indexedRecord, body []byte) error {
	sw, err := DecodeWantPayload(body)
	if err != nil {
		return err
	}
	rec.wantID = sw.Want.WantID
	rec.pub = sw.Want.Pub
	rec.domains = sw.Want.Domains
	if oid := strings.ToLower(strings.TrimSpace(sw.Want.OntologyID)); oid != "" {
		rec.ontologyIDs = []string{oid}
	}
	rec.exp = sw.Want.Exp
	return nil
}

func populateOfferRecord(rec *indexedRecord, body []byte) error {
	so, err := DecodeOfferPayload(body)
	if err != nil {
		return err
	}
	rec.offerID = so.Offer.OfferID
	rec.wantID = so.Offer.WantID
	rec.pub = so.Offer.Pub
	rec.buyerPub = so.Offer.BuyerPub
	rec.domains = so.Offer.Domains
	if oid := strings.ToLower(strings.TrimSpace(so.Offer.OntologyID)); oid != "" {
		rec.ontologyIDs = []string{oid}
	}
	rec.exp = so.Offer.Exp
	return nil
}

func populateAttestationRecord(rec *indexedRecord, body []byte) error {
	sat, err := DecodeAttestationPayload(body)
	if err != nil {
		return err
	}
	rec.pub = strings.ToLower(strings.TrimSpace(sat.Attestation.Pub))
	rec.subjectPub = strings.ToLower(strings.TrimSpace(sat.Attestation.SubjectPub))
	if rec.pub != "" && sat.Attestation.DealID != "" && sat.Attestation.Role != "" {
		rec.attestSlot = rec.pub + "|" + strings.ToLower(strings.TrimSpace(sat.Attestation.DealID)) + "|" + sat.Attestation.Role
	}
	if len(sat.Attestation.Domains) > 0 {
		rec.domains = append([]string(nil), sat.Attestation.Domains...)
	} else {
		rec.domains = []string{"general"}
	}
	if oid := strings.ToLower(strings.TrimSpace(sat.Attestation.OntologyID)); oid != "" {
		rec.ontologyIDs = []string{oid}
	}
	rec.exp = sat.Attestation.Exp
	return nil
}

// SetSeq stamps a durable Hub-assigned monotonic sequence number on an indexed outpoint.
func (s *MarketLookupService) SetSeq(outpointKey string, seq int64) {
	s.mu.Lock()
	if rec, ok := s.records[outpointKey]; ok {
		rec.seq = seq
		s.records[outpointKey] = rec
	}
	s.mu.Unlock()
}

// PruneExpired evicts all expired records from the in-memory lookup index, rows journal,
// and underlying durable overlay storage so fresh BRC-88 GASP peers never pull dead offers.
func (s *MarketLookupService) PruneExpired(nowMs int64) int {
	type expiredItem struct {
		op    transaction.Outpoint
		topic string
	}
	s.mu.Lock()
	var expired []expiredItem
	for k, rec := range s.records {
		if rec.exp > 0 && rec.exp < nowMs {
			expired = append(expired, expiredItem{op: rec.outpoint, topic: rec.topic})
			s.removeRecordLocked(k)
		}
	}
	jDel := s.onJournalDel
	evictFn := s.onStorageEvict
	s.mu.Unlock()

	if len(expired) > 0 && (jDel != nil || evictFn != nil) {
		ctx := context.Background()
		for _, item := range expired {
			if jDel != nil {
				jDel(item.op)
			}
			if evictFn != nil {
				evictFn(ctx, item.op, item.topic)
			}
		}
	}
	return len(expired)
}

func (s *MarketLookupService) OutputAdmittedByTopic(ctx context.Context, payload *module.OutputAdmittedByTopic) error {
	if payload == nil {
		return nil
	}
	return s.indexOutput(ctx, payload.Outpoint, payload.Topic, payload.LockingScript, payload.AtomicBEEF)
}

func (s *MarketLookupService) OutputSpent(_ context.Context, payload *module.OutputSpent) error {
	if payload == nil {
		return nil
	}
	s.mu.Lock()
	s.removeRecordLocked(payload.Outpoint.String())
	jDel := s.onJournalDel
	s.mu.Unlock()
	if jDel != nil {
		jDel(payload.Outpoint)
	}
	return nil
}

func (s *MarketLookupService) OutputEvicted(_ context.Context, outpoint *transaction.Outpoint) error {
	if outpoint == nil {
		return nil
	}
	s.mu.Lock()
	s.removeRecordLocked(outpoint.String())
	jDel := s.onJournalDel
	s.mu.Unlock()
	if jDel != nil {
		jDel(*outpoint)
	}
	return nil
}

func (s *MarketLookupService) Restore(ctx context.Context, outputs []module.Output, _ module.RestoreStorage) (int, error) {
	n := 0
	for _, o := range outputs {
		if o.Spent {
			continue
		}
		if err := s.indexOutput(ctx, o.Outpoint, o.Topic, o.OutputScript, o.Beef); err == nil {
			n++
		}
	}
	s.restored.Store(true)
	// Immediately evict already-expired offers/wants restored from SQLite so fresh GASP peers never re-pull them.
	if pruned := s.PruneExpired(time.Now().UnixMilli()); pruned > 0 {
		n -= pruned
		if n < 0 {
			n = 0
		}
	}
	return n, nil
}

// MarketQuery is the structured JSON query accepted by `ls_nektar`.
type MarketQuery struct {
	Kind              ArtifactKind `json:"kind,omitempty"`
	Topic             string       `json:"topic,omitempty"`
	WantID            string       `json:"wantId,omitempty"`
	OfferID           string       `json:"offerId,omitempty"`
	BoxID             string       `json:"boxId,omitempty"`
	BoxName           string       `json:"boxName,omitempty"`
	Domain            string       `json:"domain,omitempty"`
	OntologyID        string       `json:"ontologyId,omitempty"`
	TargetOntologyID  string       `json:"targetOntologyId,omitempty"`
	MinGrade          string       `json:"minGrade,omitempty"`
	PricingMode       string       `json:"pricingMode,omitempty"`
	UsageRights       string       `json:"usageRights,omitempty"`
	FreshnessClass    string       `json:"freshnessClass,omitempty"`
	MaxSatsPer1kUnits uint64       `json:"maxSatsPer1kUnits,omitempty"`
	Pub               string       `json:"pub,omitempty"`
	BuyerPub          string       `json:"buyerPub,omitempty"`
	SubjectPub        string       `json:"subjectPub,omitempty"`
	SinceMs           int64        `json:"sinceMs,omitempty"`
	SinceSeq          int64        `json:"sinceSeq,omitempty"`
	AfterSeq          int64        `json:"afterSeq,omitempty"`
	Limit             int          `json:"limit,omitempty"`
}

type compiledMarketFilter struct {
	q           MarketQuery
	nowMs       int64
	boxLower    string
	domLower    string
	ontLower    string
	tgtOntLower string
}

func compileMarketFilter(q MarketQuery, nowMs int64) compiledMarketFilter {
	return compiledMarketFilter{
		q:           q,
		nowMs:       nowMs,
		boxLower:    strings.ToLower(strings.TrimSpace(q.BoxName)),
		domLower:    strings.ToLower(strings.TrimSpace(q.Domain)),
		ontLower:    strings.ToLower(strings.TrimSpace(q.OntologyID)),
		tgtOntLower: strings.ToLower(strings.TrimSpace(q.TargetOntologyID)),
	}
}

func (f *compiledMarketFilter) matches(rec indexedRecord) bool {
	if !f.matchesIdentity(rec) {
		return false
	}
	return f.matchesClassification(rec)
}

func (f *compiledMarketFilter) matchesIdentity(rec indexedRecord) bool {
	q := &f.q
	if rec.exp > 0 && rec.exp < f.nowMs {
		return false
	}
	if q.Kind != "" && rec.payload.Kind != q.Kind {
		return false
	}
	if q.Topic != "" && rec.topic != q.Topic {
		return false
	}
	if q.WantID != "" && rec.wantID != q.WantID {
		return false
	}
	if q.OfferID != "" && rec.offerID != q.OfferID {
		return false
	}
	if q.BoxID != "" && rec.boxID != q.BoxID {
		return false
	}
	if f.boxLower != "" && !strings.EqualFold(strings.TrimSpace(rec.boxName), f.boxLower) {
		return false
	}
	if q.Pub != "" && rec.pub != q.Pub {
		return false
	}
	if q.BuyerPub != "" && !strings.EqualFold(rec.buyerPub, q.BuyerPub) {
		return false
	}
	if q.SubjectPub != "" && !strings.EqualFold(rec.subjectPub, q.SubjectPub) {
		return false
	}
	if q.SinceMs > 0 && rec.admittedAt < q.SinceMs {
		return false
	}
	if q.SinceSeq > 0 && rec.seq <= q.SinceSeq {
		return false
	}
	if q.AfterSeq > 0 && rec.seq <= q.AfterSeq {
		return false
	}
	return true
}

func (f *compiledMarketFilter) matchesClassification(rec indexedRecord) bool {
	if f.domLower != "" && !hasDomain(rec.domains, f.domLower) {
		return false
	}
	if f.ontLower != "" && !hasDomain(rec.ontologyIDs, f.ontLower) {
		return false
	}
	if f.tgtOntLower != "" && !hasDomain(rec.targetOntologyIDs, f.tgtOntLower) {
		return false
	}
	return true
}

func (s *MarketLookupService) selectCandidateSetLocked(f *compiledMarketFilter) (map[string]struct{}, bool) {
	var candidateSet map[string]struct{}
	hasCandidateFilter := false
	considerSet := func(m map[string]struct{}) {
		if !hasCandidateFilter || len(m) < len(candidateSet) {
			candidateSet = m
			hasCandidateFilter = true
		}
	}
	if f.q.OfferID != "" {
		considerSet(s.byOfferID[f.q.OfferID])
	}
	if f.q.BoxID != "" {
		considerSet(s.byBoxID[f.q.BoxID])
	}
	if f.boxLower != "" {
		considerSet(s.byBoxName[f.boxLower])
	}
	if f.q.WantID != "" {
		considerSet(s.byWantID[f.q.WantID])
	}
	if f.q.Pub != "" {
		considerSet(s.byPub[f.q.Pub])
	}
	if f.q.SubjectPub != "" {
		considerSet(s.bySubjectPub[strings.ToLower(strings.TrimSpace(f.q.SubjectPub))])
	}
	if f.domLower != "" {
		considerSet(s.byDomain[f.domLower])
	}
	if f.q.Kind != "" {
		considerSet(s.byKind[f.q.Kind])
	}
	return candidateSet, hasCandidateFilter
}

func (s *MarketLookupService) collectMatchedLocked(f *compiledMarketFilter, needSort bool, limit int) []indexedRecord {
	candidateSet, hasCandidateFilter := s.selectCandidateSetLocked(f)
	var matched []indexedRecord
	if hasCandidateFilter {
		// When the candidate set is small enough or we need full sorting (SinceSeq > 0),
		// scan the candidate set directly; otherwise walk s.order newest-first in O(limit).
		if needSort || len(candidateSet) <= limit*4 || len(s.order) <= s.orderHead {
			for k := range candidateSet {
				rec, ok := s.records[k]
				if !ok || !f.matches(rec) {
					continue
				}
				matched = append(matched, rec)
			}
			return matched
		}
		for i := len(s.order) - 1; i >= s.orderHead; i-- {
			k := s.order[i]
			rec, ok := s.records[k]
			if !ok {
				continue
			}
			if f.q.AfterSeq > 0 && rec.seq <= f.q.AfterSeq {
				break
			}
			if _, inSet := candidateSet[k]; !inSet || !f.matches(rec) {
				continue
			}
			matched = append(matched, rec)
			if len(matched) >= limit {
				break
			}
		}
		return matched
	}
	if !needSort && len(s.order) > s.orderHead {
		for i := len(s.order) - 1; i >= s.orderHead; i-- {
			rec, ok := s.records[s.order[i]]
			if !ok {
				continue
			}
			if f.q.AfterSeq > 0 && rec.seq <= f.q.AfterSeq {
				break
			}
			if !f.matches(rec) {
				continue
			}
			matched = append(matched, rec)
			if len(matched) >= limit {
				break
			}
		}
		return matched
	}
	for _, rec := range s.records {
		if !f.matches(rec) {
			continue
		}
		matched = append(matched, rec)
		if !needSort && len(matched) >= limit {
			break
		}
	}
	return matched
}

func sortMatchedRecords(matched []indexedRecord, q MarketQuery) {
	if len(matched) <= 1 {
		return
	}
	if q.SinceSeq > 0 {
		sort.Slice(matched, func(i, j int) bool {
			if matched[i].seq != matched[j].seq {
				return matched[i].seq < matched[j].seq
			}
			return matched[i].outpoint.String() < matched[j].outpoint.String()
		})
		return
	}
	sort.Slice(matched, func(i, j int) bool {
		if matched[i].seq != matched[j].seq {
			return matched[i].seq > matched[j].seq
		}
		return matched[i].outpoint.String() > matched[j].outpoint.String()
	})
}

// Lookup class names for bcommon/termsroute (`live` is always free; `history`, `export`, and `search` may be priced).
const (
	LookupClassLive    = "live"
	LookupClassHistory = "history"
	LookupClassExport  = "export"
	LookupClassSearch  = "search"
)

// ClassifyMarketQuery parses raw JSON query bytes strictly (rejecting unknown fields & trailing tokens)
// and classifies the lookup question into one of Nektar's four classes ("live", "history", "export", "search")
// per bcommon/docs/host-module.md and 1BSV Paper 012 §4.3 (DEV-11).
func ClassifyMarketQuery(raw json.RawMessage) (string, MarketQuery, error) {
	var q MarketQuery
	if len(bytes.TrimSpace(raw)) > 0 {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&q); err != nil {
			return "", MarketQuery{}, fmt.Errorf("ls_nektar: invalid query: %w", err)
		}
		var trailing any
		if err := dec.Decode(&trailing); err != io.EOF {
			return "", MarketQuery{}, errors.New("ls_nektar: invalid query: unexpected trailing tokens")
		}
	}
	switch {
	case q.SinceMs > 0 || q.SinceSeq > 0 || q.AfterSeq > 0:
		return LookupClassHistory, q, nil
	case q.Limit > 100:
		return LookupClassExport, q, nil
	case q.OntologyID != "" || q.TargetOntologyID != "" || q.MinGrade != "" || q.PricingMode != "" || q.UsageRights != "" || q.FreshnessClass != "" || q.MaxSatsPer1kUnits > 0:
		return LookupClassSearch, q, nil
	default:
		return LookupClassLive, q, nil
	}
}

func (s *MarketLookupService) Lookup(ctx context.Context, question *lookup.LookupQuestion) (*lookup.LookupAnswer, error) {
	return s.lookupInternal(ctx, question, false)
}

// LookupAuthorized executes a lookup question after bcommon/termsroute has verified BRC-104/105 payment.
func (s *MarketLookupService) LookupAuthorized(ctx context.Context, question *lookup.LookupQuestion) (*lookup.LookupAnswer, error) {
	return s.lookupInternal(ctx, question, true)
}

func (s *MarketLookupService) lookupInternal(ctx context.Context, question *lookup.LookupQuestion, paid bool) (*lookup.LookupAnswer, error) {
	var raw json.RawMessage
	if question != nil {
		raw = question.Query
	}
	cls, q, err := ClassifyMarketQuery(raw)
	if err != nil {
		return nil, err
	}
	if !paid && cls != LookupClassLive {
		s.mu.RLock()
		isPriced := s.priced[cls]
		routeHint := s.termsRoute
		s.mu.RUnlock()
		if isPriced {
			if routeHint == "" {
				routeHint = HostTermsRoute
			}
			return nil, fmt.Errorf("ls_nektar: class %q is priced on this host; ask over BRC-104 on the terms route (%s)", cls, routeHint)
		}
	}
	if q.Limit <= 0 {
		q.Limit = 100
	} else if q.Limit > 2000 {
		q.Limit = 2000
	}
	filter := compileMarketFilter(q, time.Now().UnixMilli())
	needSort := q.SinceSeq > 0

	s.mu.RLock()
	matched := s.collectMatchedLocked(&filter, needSort, q.Limit)
	loader := s.beefLoader
	s.mu.RUnlock()

	sortMatchedRecords(matched, q)
	if len(matched) > q.Limit {
		matched = matched[:q.Limit]
	}

	results := make([]MarketEvent, 0, len(matched))
	formulas := make([]lookup.LookupFormula, 0, len(matched))
	for _, rec := range matched {
		rawBEEF := rec.beef
		if len(rawBEEF) == 0 && loader != nil {
			if loaded, lErr := loader(ctx, rec.outpoint, rec.topic); lErr == nil && len(loaded) > 0 {
				rawBEEF = loaded
			}
		} else if len(rawBEEF) > 0 {
			rawBEEF = append([]byte(nil), rawBEEF...)
		}
		results = append(results, MarketEvent{
			Seq:        rec.seq,
			Topic:      rec.topic,
			TxID:       rec.outpoint.Txid.String(),
			Vout:       rec.outpoint.Index,
			AdmittedAt: rec.admittedAt,
			Payload:    rec.payload,
			BEEF:       rawBEEF,
		})
		opCopy := rec.outpoint
		formulas = append(formulas, lookup.LookupFormula{Outpoint: &opCopy})
	}

	return &lookup.LookupAnswer{
		Type:     lookup.AnswerTypeFreeform,
		Formulas: formulas,
		Result:   results,
	}, nil
}

func hasDomain(domains []string, want string) bool {
	for _, d := range domains {
		if strings.ToLower(strings.TrimSpace(d)) == want {
			return true
		}
	}
	return false
}

func (s *MarketLookupService) GetDocumentation() string {
	return "Nektar v0.1 market lookup service (`ls_nektar`) indexing wants, offers, and directory announcements across all 16 nibble lanes."
}

func (s *MarketLookupService) GetMetaData() *overlay.MetaData {
	return &overlay.MetaData{
		Name:        LookupService,
		Description: "Nektar v0.1 market lookup service",
		Version:     "0.1.0",
	}
}

var _ module.Replayer = (*MarketLookupService)(nil)

type marketReplaySeqTracker struct {
	startSeq int64
	maxSeq   int64
}

type marketReplaySeqKey struct{}

// ReplaySince executes MarketLookupService.Replay (`bcommon/replay.Run`) starting at `startSeq`
// and returns the replay answer alongside the highest peer sequence number observed.
func (s *MarketLookupService) ReplaySince(ctx context.Context, req *module.ReplayRequest, startSeq int64) (*module.ReplayAnswer, int64, error) {
	tr := &marketReplaySeqTracker{startSeq: startSeq, maxSeq: startSeq}
	ans, err := s.Replay(context.WithValue(ctx, marketReplaySeqKey{}, tr), req)
	return ans, tr.maxSeq, err
}

// Replay implements lightwebinc/bcommon/module.Replayer using bcommon/replay.Run so offline
// or newly booted Hubs converge via bounded BRC-24 /lookup walks (RFC-004 Phase 4).
func (s *MarketLookupService) Replay(ctx context.Context, req *module.ReplayRequest) (*module.ReplayAnswer, error) {
	if req == nil || req.Ask == nil {
		return &module.ReplayAnswer{Done: true}, nil
	}
	tr, _ := ctx.Value(marketReplaySeqKey{}).(*marketReplaySeqTracker)
	return replay.Run(ctx, req, replay.Phase{
		Name: "nektar_market",
		Items: func(_ context.Context, _ *replay.Walk) ([]string, error) {
			return []string{"all"}, nil
		},
		Do: func(ctx context.Context, w *replay.Walk, _ string, page *string) (bool, error) {
			var sinceSeq int64
			if tr != nil {
				sinceSeq = tr.startSeq
			}
			if page != nil && *page != "" {
				sinceSeq, _ = strconv.ParseInt(*page, 10, 64)
			}
			qBytes, err := json.Marshal(MarketQuery{SinceSeq: sinceSeq, Limit: 200})
			if err != nil {
				return false, err
			}
			ans, err := req.Ask(ctx, &lookup.LookupQuestion{
				Service: LookupService,
				Query:   qBytes,
			})
			if err != nil {
				return false, err
			}
			if ans == nil {
				return true, nil
			}
			var events []MarketEvent
			switch v := ans.Result.(type) {
			case []MarketEvent:
				events = v
			default:
				if raw, mErr := json.Marshal(ans.Result); mErr == nil {
					_ = json.Unmarshal(raw, &events)
				}
			}
			if len(events) == 0 {
				return true, nil
			}
			var maxSeq int64
			for _, ev := range events {
				if ev.Seq > maxSeq {
					maxSeq = ev.Seq
				}
				if tr != nil && ev.Seq > tr.maxSeq {
					tr.maxSeq = ev.Seq
				}
				if len(ev.BEEF) == 0 {
					continue
				}
				var txidHash chainhash.Hash
				if ev.TxID != "" {
					if parsed, hErr := chainhash.NewHashFromHex(ev.TxID); hErr == nil && parsed != nil {
						txidHash = *parsed
					}
				}
				if txidHash == (chainhash.Hash{}) {
					if _, tx, _, tErr := guard.ParseBEEF(ev.BEEF, guard.DefaultBound); tErr == nil && tx != nil {
						txidHash = *tx.TxID()
					} else {
						// Still emit corrupt BEEF with synthetic hash so host ARCH-F5 poison skip counts & skips it cleanly.
						txidHash[0] = 0xff
						txidHash[1] = byte(ev.Seq)
					}
				}
				wanted, wErr := w.Wanted(ctx, txidHash)
				if wErr != nil {
					return false, wErr
				}
				if !wanted {
					continue
				}
				topic := ev.Topic
				if topic == "" {
					topic = req.Topic
				}
				if eErr := w.Emit(module.ReplayObject{
					Txid: txidHash,
					BEEF: ev.BEEF,
					Kind: topic,
				}); eErr != nil {
					if errors.Is(eErr, replay.ErrBudget) {
						if page != nil && maxSeq > sinceSeq {
							*page = strconv.FormatInt(maxSeq, 10)
						}
						return false, nil
					}
					return false, eErr
				}
			}
			if len(events) < 200 || maxSeq <= sinceSeq {
				return true, nil
			}
			if page != nil {
				*page = strconv.FormatInt(maxSeq, 10)
			}
			return false, nil
		},
	})
}

// DomainDensityStat summarizes active indexed wants and offers per domain in ls_nektar.
type DomainDensityStat struct {
	Domain string `json:"domain"`
	Wants  int64  `json:"wants"`
	Offers int64  `json:"offers"`
}

// DomainDensityStats returns live want and offer counts per domain from the indexed ls_nektar records.
func (s *MarketLookupService) DomainDensityStats() []DomainDensityStat {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]DomainDensityStat, 0, len(s.byDomain))
	for dom, ops := range s.byDomain {
		var wants, offers int64
		for op := range ops {
			rec, ok := s.records[op]
			if !ok {
				continue
			}
			switch rec.payload.Kind {
			case KindWant:
				wants++
			case KindOffer:
				offers++
			}
		}
		if wants > 0 || offers > 0 {
			out = append(out, DomainDensityStat{Domain: dom, Wants: wants, Offers: offers})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Domain < out[j].Domain })
	return out
}
