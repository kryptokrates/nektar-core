package bstack

import (
	"context"
	"fmt"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	policy "github.com/kryptokrates/nektar-core/guard"
	"github.com/lightwebinc/bcommon/guard"
	"github.com/lightwebinc/bcommon/module"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// MarketLookupService implements lightwebinc/bcommon/module.LookupService + SpendListener + Restorer
// for `ls_nektar` with O(1) FIFO eviction, secondary inverted indexes for O(matches) queries, and
// on-demand BEEF hydration via beefLoader so raw BEEF bytes are never pinned in Go heap.
type MarketLookupService struct {
	mu                sync.RWMutex
	records           map[string]indexedRecord // outpoint string -> record
	order             []string
	orderHead         int
	byWantID          map[string]map[string]struct{}
	byOfferID         map[string]map[string]struct{}
	byBoxID           map[string]map[string]struct{}
	byBoxName         map[string]map[string]struct{}
	byDomain          map[string]map[string]struct{}
	byPub               map[string]map[string]struct{}
	bySubjectPub        map[string]map[string]struct{}
	byShardTag          map[string]map[string]struct{}
	byAnchorSlot        map[string]string // shardTag -> opKey (keeps highest SPV-verified BatchN)
	anchorEquivocations map[string]string // "shardTag|batchN" -> conflicting anchorTxids
	byAttestSlot        map[string]string // issuer|dealId|role -> opKey (keeps highest Seq)
	byKind            map[ArtifactKind]map[string]struct{}
	fundingToCarrier  map[string]string
	fundingToTxid     map[string]string // persists retired/consumed slot locks even when not in s.records
	unminedRootToTree map[string]string // mined root outpoint -> single allowed 0-conf funding tree txid
	retractedFunding  map[string]bool
	retractedOrder    []string
	deny              *policy.DenyList
	onAdmit           func(MarketEvent)
	onJournalAdd      func(op transaction.Outpoint, topic string, admittedAt int64)
	onJournalDel      func(op transaction.Outpoint)
	onStorageEvict    func(ctx context.Context, op transaction.Outpoint, topic string)
	beefLoader        func(ctx context.Context, op transaction.Outpoint, topic string) ([]byte, error)
	priced            map[string]bool
	termsRoute        string
	nextSeq           atomic.Int64
	restored          atomic.Bool
	host              module.Host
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
	shardTag          string
	anchorBatchN      uint64
	anchorTxID        string
	domains           []string
	ontologyIDs       []string
	targetOntologyIDs []string
	exp               int64
}

// NewMarketLookupService creates an ls_nektar lookup service.
func NewMarketLookupService(host module.Host, onAdmit func(MarketEvent)) *MarketLookupService {
	s := &MarketLookupService{
		records:           make(map[string]indexedRecord, 1024),
		byWantID:          make(map[string]map[string]struct{}),
		byOfferID:         make(map[string]map[string]struct{}),
		byBoxID:           make(map[string]map[string]struct{}),
		byBoxName:         make(map[string]map[string]struct{}),
		byDomain:          make(map[string]map[string]struct{}),
		byPub:               make(map[string]map[string]struct{}),
		bySubjectPub:        make(map[string]map[string]struct{}),
		byShardTag:          make(map[string]map[string]struct{}),
		byAnchorSlot:        make(map[string]string),
		anchorEquivocations: make(map[string]string),
		byAttestSlot:        make(map[string]string),
		byKind:            make(map[ArtifactKind]map[string]struct{}),
		fundingToCarrier:  make(map[string]string),
		fundingToTxid:     make(map[string]string),
		unminedRootToTree: make(map[string]string),
		retractedFunding:  make(map[string]bool),
		onAdmit:           onAdmit,
		host:              host,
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
	if rec.shardTag != "" {
		tagL := strings.ToLower(strings.TrimSpace(rec.shardTag))
		addStrSet(s.byShardTag, tagL, opKey)
		s.byAnchorSlot[tagL] = opKey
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
	if rec.shardTag != "" {
		tagL := strings.ToLower(strings.TrimSpace(rec.shardTag))
		delStrSet(s.byShardTag, tagL, opKey)
		if s.byAnchorSlot[tagL] == opKey {
			delete(s.byAnchorSlot, tagL)
		}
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
