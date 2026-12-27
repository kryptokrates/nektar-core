package memrepo

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/store"
)

// CrossUserProvenance exposes the unbroken cross-user lineage chain (`Origin -> TransferHop[] -> Local Refines`)
// whenever a recalled fragment was adopted from another user or locally refined from an adopted fragment.
type CrossUserProvenance struct {
	IsCrossUser         bool              `json:"isCrossUser"`
	Relation            string            `json:"relation"` // adopted | refined_from_adopted
	OriginShard         string            `json:"originShard"`
	OriginSeq           int64             `json:"originSeq"`
	OriginRef           string            `json:"originRef"`
	OriginHDP           string            `json:"originHdp"`
	OriginSignerPub     string            `json:"originSignerPub,omitempty"`
	OriginHandle        string            `json:"originHandle,omitempty"`
	OriginAnchorTxID    string            `json:"originAnchorTxid,omitempty"`
	HopCount            int               `json:"hopCount"`
	ViaHub              string            `json:"viaHub,omitempty"`
	OfferID             string            `json:"offerId,omitempty"`
	PaymentCommitment   string            `json:"paymentCommitment,omitempty"`
	Hops                []TransferHop     `json:"hops,omitempty"`
	ParentRefs          []PacketParentRef `json:"parentRefs,omitempty"`
	DerivedFromLocalRef string            `json:"derivedFromLocalRef,omitempty"`
	TrustState          string            `json:"trustState"`
	Summary             string            `json:"summary"`
}

// ParentOriginLookup resolves a parent fragment by `(shard, seq)` or `hdp` so local refinements
// of adopted cross-user fragments retain their upstream creator & hop trace in `Recall`.
type ParentOriginLookup func(shard string, seq int64, hdp string) (store.FragmentRecord, bool)

// BuildCrossUserProvenance constructs a structured cross-user provenance trace if `r` carries
// immutable `OriginJSON` or locally `Refines` / `Supersedes` / derives from an adopted fragment.
func BuildCrossUserProvenance(r store.FragmentRecord, refines []core.RefinementEdge, lookup ParentOriginLookup) *CrossUserProvenance {
	if raw := strings.TrimSpace(r.OriginJSON); raw != "" {
		rec, err := ParsePacketOriginRecord(raw)
		if err == nil {
			return provenanceFromRecord(rec, "adopted", "", r.Tainted || strings.HasPrefix(strings.ToLower(r.Shard), "market/"))
		}
	}
	if lookup == nil {
		return nil
	}
	// Check local Supersedes, Provenance.Refines, and DerivedFromIDs (1-2 hops) so local follow-up
	// edits or refinements of a market-adopted fragment never lose cross-user attribution!
	for _, cand := range collectLocalParentCandidates(r, refines) {
		parent, ok := lookup(cand.shard, cand.seq, cand.hdp)
		if !ok || strings.TrimSpace(parent.OriginJSON) == "" {
			continue
		}
		rec, err := ParsePacketOriginRecord(parent.OriginJSON)
		if err != nil {
			continue
		}
		localRef := fmt.Sprintf("%s#%d", parent.Shard, parent.Seq)
		return provenanceFromRecord(rec, "refined_from_adopted", localRef, parent.Tainted)
	}
	return nil
}

type parentCand struct {
	shard string
	seq   int64
	hdp   string
}

func collectLocalParentCandidates(r store.FragmentRecord, refines []core.RefinementEdge) []parentCand {
	var out []parentCand
	if r.Supersedes > 0 {
		out = append(out, parentCand{shard: r.Shard, seq: r.Supersedes})
	}
	for _, e := range refines {
		sh := strings.TrimSpace(e.TargetShard)
		if sh == "" {
			sh = r.Shard
		}
		if e.TargetSeq > 0 || strings.TrimSpace(e.TargetHDP) != "" {
			out = append(out, parentCand{shard: sh, seq: e.TargetSeq, hdp: strings.ToLower(strings.TrimSpace(e.TargetHDP))})
		}
	}
	for _, id := range r.DerivedFromIDs {
		raw := strings.TrimSpace(id)
		if raw == "" {
			continue
		}
		if sh, sqStr, ok := strings.Cut(raw, "#"); ok {
			if sq, err := strconv.ParseInt(strings.TrimSpace(sqStr), 10, 64); err == nil && sq > 0 {
				sp := strings.TrimSpace(sh)
				if sp == "" {
					sp = r.Shard
				}
				out = append(out, parentCand{shard: sp, seq: sq})
			}
			continue
		}
		if sq, err := strconv.ParseInt(raw, 10, 64); err == nil && sq > 0 {
			out = append(out, parentCand{shard: r.Shard, seq: sq})
		}
	}
	return out
}

func provenanceFromRecord(rec PacketOriginRecord, relation, derivedLocalRef string, quarantined bool) *CrossUserProvenance {
	orig := rec.Origin
	originRef := orig.OriginShard
	if orig.OriginSeq > 0 {
		if originRef != "" {
			originRef = fmt.Sprintf("%s#%d", originRef, orig.OriginSeq)
		} else {
			originRef = fmt.Sprintf("#%d", orig.OriginSeq)
		}
	}
	var originHandle, viaHub, offerID, payCommit string
	if len(orig.Hops) > 0 {
		if orig.Hops[0].FromHandle != "" {
			originHandle = orig.Hops[0].FromHandle
		}
		last := orig.Hops[len(orig.Hops)-1]
		viaHub = last.ViaHub
		offerID = last.OfferID
		payCommit = last.PaymentCommitment
	}
	if originHandle == "" && len(orig.OriginSignerPub) >= 14 {
		originHandle = orig.OriginSignerPub[:8] + "..." + orig.OriginSignerPub[len(orig.OriginSignerPub)-4:]
	}
	trust := "verified_cross_user"
	if relation == "refined_from_adopted" {
		trust = "local_refinement_of_cross_user"
	} else if quarantined {
		trust = "quarantined_cross_user"
	}

	var sum strings.Builder
	if relation == "refined_from_adopted" && derivedLocalRef != "" {
		fmt.Fprintf(&sum, "Refines %s <- ", derivedLocalRef)
	}
	fmt.Fprintf(&sum, "Origin %s (%s", firstTraceStr(originHandle, "peer"), firstTraceStr(originRef, "foreign"))
	if len(orig.OriginHDP) >= 12 {
		fmt.Fprintf(&sum, ", hdp:%s...", orig.OriginHDP[:12])
	}
	sum.WriteString(")")
	if len(orig.Hops) > 0 {
		fmt.Fprintf(&sum, " -> %d signed hop(s)", len(orig.Hops))
		if viaHub != "" {
			fmt.Fprintf(&sum, " via %s", viaHub)
		}
	}

	return &CrossUserProvenance{
		IsCrossUser:         true,
		Relation:            relation,
		OriginShard:         orig.OriginShard,
		OriginSeq:           orig.OriginSeq,
		OriginRef:           originRef,
		OriginHDP:           orig.OriginHDP,
		OriginSignerPub:     orig.OriginSignerPub,
		OriginHandle:        originHandle,
		OriginAnchorTxID:    orig.OriginAnchorTxID,
		HopCount:            len(orig.Hops),
		ViaHub:              viaHub,
		OfferID:             offerID,
		PaymentCommitment:   payCommit,
		Hops:                orig.Hops,
		ParentRefs:          rec.Parents,
		DerivedFromLocalRef: derivedLocalRef,
		TrustState:          trust,
		Summary:             sum.String(),
	}
}

func firstTraceStr(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return strings.TrimSpace(a)
	}
	return b
}
