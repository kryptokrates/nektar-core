package bstack

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/overlay"
	"github.com/bsv-blockchain/go-sdk/overlay/lookup"
	"github.com/lightwebinc/bcommon/guard"
	"github.com/lightwebinc/bcommon/module"
	"github.com/lightwebinc/bcommon/replay"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"
)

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
	ShardTag          string       `json:"shardTag,omitempty"`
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
	if q.ShardTag != "" && !strings.EqualFold(rec.shardTag, strings.TrimSpace(q.ShardTag)) {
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
	if f.q.ShardTag != "" {
		considerSet(s.byShardTag[strings.ToLower(strings.TrimSpace(f.q.ShardTag))])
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
