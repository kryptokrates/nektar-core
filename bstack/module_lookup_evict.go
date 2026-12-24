package bstack

import (
	"context"
	"fmt"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/lightwebinc/bcommon/module"
	"strings"
	"time"
)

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
		// Monotonic anchor_head lattice per ShardTag: never roll back BatchN and flag equivocations.
		if rec.shardTag != "" {
			tagL := strings.ToLower(strings.TrimSpace(rec.shardTag))
			if prevKey, exists := s.byAnchorSlot[tagL]; exists {
				if prevRec, ok := s.records[prevKey]; ok {
					if rec.anchorBatchN < prevRec.anchorBatchN {
						return evicted
					}
					if rec.anchorBatchN == prevRec.anchorBatchN && !strings.EqualFold(rec.anchorTxID, prevRec.anchorTxID) {
						eqKey := fmt.Sprintf("%s|%d", tagL, rec.anchorBatchN)
						s.anchorEquivocations[eqKey] = prevRec.anchorTxID + "," + rec.anchorTxID
						return evicted
					}
					if rec.anchorBatchN == prevRec.anchorBatchN {
						return evicted
					}
					evicted = append(evicted, evictedRecordItem{op: prevRec.outpoint, topic: prevRec.topic})
					s.removeRecordLocked(prevKey)
				}
			}
		}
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
	case KindAnchorHead:
		ad, err := DecodeAnchorHeadPayload(p.Body)
		if err != nil {
			return err
		}
		tagL := strings.ToLower(strings.TrimSpace(ad.ShardTag))
		rec.shardTag = tagL
		rec.anchorBatchN = ad.BatchN
		rec.anchorTxID = strings.ToLower(strings.TrimSpace(ad.AnchorTxID))
		rec.domains = []string{tagL}
		rec.exp = ad.Exp
		return nil
	default:
		return nil
	}
}

// HasAnchorEquivocation reports whether two conflicting NektarAnchor txids were observed at (shardTag, batchN).
func (s *MarketLookupService) HasAnchorEquivocation(shardTag string, batchN uint64) (string, bool) {
	if s == nil {
		return "", false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	v, ok := s.anchorEquivocations[fmt.Sprintf("%s|%d", strings.ToLower(strings.TrimSpace(shardTag)), batchN)]
	return v, ok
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
