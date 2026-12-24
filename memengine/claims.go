package memengine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	verifycore "github.com/kryptokrates/nektar-core/archive"
	"github.com/kryptokrates/nektar-core/core"
	policy "github.com/kryptokrates/nektar-core/guard"
	reasoning "github.com/kryptokrates/nektar-core/receipt"
	"github.com/kryptokrates/nektar-core/store"

	"github.com/kryptokrates/nektar-core/protocol"
)

// ClaimSpec supplies an explicit atomic claim (and optional per-claim AORG premises or typed assertion) to Remember.
type ClaimSpec struct {
	Text      string                       `json:"text"`
	Literal   string                       `json:"literal,omitempty"`
	Premises  []core.RefinementEdge        `json:"premises,omitempty"`
	Assertion *protocol.CanonicalAssertion `json:"assertion,omitempty"`
}

// RecalledClaim represents one atomic assertion inside a RecalledFragment with its live AORG validity status.
type RecalledClaim struct {
	Index        int                          `json:"index"`
	Text         string                       `json:"text"`
	Literal      string                       `json:"literal,omitempty"`
	ClaimHash    string                       `json:"claimHash"`
	Assertion    *protocol.CanonicalAssertion `json:"assertion,omitempty"`
	StartOffset  int                          `json:"startOffset"`
	EndOffset    int                          `json:"endOffset"`
	Active       bool                         `json:"active"`
	SupersededBy string                       `json:"supersededBy,omitempty"`
	Contradicted string                       `json:"contradicted,omitempty"`
}

// DisclosedClaimOpening accompanies a SelectiveDisclosureProof for an MPE "claim/<04d>" field,
// carrying the claim payload and (for CLKA/Borg-encrypted fragments) its per-claim PRF blinding token B_k.
type DisclosedClaimOpening = verifycore.DisclosedClaimOpening

// DisclosedAssertionOpening accompanies a SelectiveDisclosureProof for an MPE "assert/<04d>" field,
// carrying the typed CanonicalAssertion and (for CLKA/Borg-encrypted fragments) its per-claim PRF blinding token B_k.
type DisclosedAssertionOpening = verifycore.DisclosedAssertionOpening

func populateCompiledAssertions(claims []protocol.AtomicClaim) []protocol.AtomicClaim {
	for i := range claims {
		if claims[i].Assertion != nil {
			norm := protocol.NormalizeAssertion(*claims[i].Assertion)
			norm.Index = claims[i].Index
			norm.AssertionHash = protocol.ComputeAssertionHash(norm)
			claims[i].Assertion = &norm
		}
	}
	return claims
}

func attachShardSeqEvidenceRefs(shard string, seq int64, claims []protocol.AtomicClaim) []protocol.AtomicClaim {
	if len(claims) == 0 || strings.TrimSpace(shard) == "" || seq <= 0 {
		return claims
	}
	out := make([]protocol.AtomicClaim, len(claims))
	copy(out, claims)
	for i := range out {
		if out[i].Assertion == nil {
			continue
		}
		cp := *out[i].Assertion
		if cp.EvidenceRef == "" {
			cp.EvidenceRef = fmt.Sprintf("%s#%d#%d", shard, seq, out[i].Index)
		}
		out[i].Assertion = &cp
	}
	return out
}

// FragmentValidity captures both fragment-wide and claim-granular AORG ViewSound state at a consensus height.
type FragmentValidity struct {
	FragmentSupersededBy string
	FragmentContradicted string
	ClaimSupersededBy    map[int]string
	ClaimContradictedBy  map[int]string
}

// FragmentInvalid reports whether the entire fragment is invalidated (superseded or contradicted).
func (v FragmentValidity) FragmentInvalid() bool {
	return v.FragmentSupersededBy != "" || v.FragmentContradicted != ""
}

// IsClaimSuperseded reports whether claimIdx (or the whole fragment) has been superseded.
func (v FragmentValidity) IsClaimSuperseded(claimIdx int) (string, bool) {
	if v.FragmentSupersededBy != "" {
		return v.FragmentSupersededBy, true
	}
	if by, ok := v.ClaimSupersededBy[claimIdx]; ok && by != "" {
		return by, true
	}
	return "", false
}

// IsClaimContradicted reports whether claimIdx (or the whole fragment) has an unresolved contradiction.
func (v FragmentValidity) IsClaimContradicted(claimIdx int) (string, bool) {
	if v.FragmentContradicted != "" {
		return v.FragmentContradicted, true
	}
	if reason, ok := v.ClaimContradictedBy[claimIdx]; ok && reason != "" {
		return reason, true
	}
	return "", false
}

// IsClaimInvalid reports whether claimIdx is either superseded or contradicted.
func (v FragmentValidity) IsClaimInvalid(claimIdx int) bool {
	if _, sup := v.IsClaimSuperseded(claimIdx); sup {
		return true
	}
	_, contra := v.IsClaimContradicted(claimIdx)
	return contra
}

// HasPartialClaimInvalidation reports whether at least one individual claim is invalidated while the whole fragment is not.
func (v FragmentValidity) HasPartialClaimInvalidation() bool {
	if v.FragmentInvalid() {
		return false
	}
	return len(v.ClaimSupersededBy) > 0 || len(v.ClaimContradictedBy) > 0
}

func resolveStoredClaimRowText(row store.FragmentClaimRow, plain []byte, segmented []protocol.AtomicClaim) string {
	if row.Text != "" || len(plain) == 0 {
		return row.Text
	}
	if row.StartOffset >= 0 && row.EndOffset > row.StartOffset && row.EndOffset <= len(plain) {
		return string(plain[row.StartOffset:row.EndOffset])
	}
	if row.ClaimIdx >= 0 && row.ClaimIdx < len(segmented) {
		return segmented[row.ClaimIdx].Text
	}
	return ""
}

// reconstructFragmentAtomicClaims rebuilds the canonical ordered AtomicClaims for r from persisted
// fragment_claims rows (re-slicing decrypted plain bytes for CLKA/Borg fragments where SQLite stores zero plaintext)
// or falls back to deterministic SegmentAtomicClaims on legacy fragments.
func (s *Service) reconstructFragmentAtomicClaims(r store.FragmentRecord, plain []byte) []protocol.AtomicClaim {
	if IsSystemShard(r.Shard) {
		return nil
	}
	plainStr := string(plain)
	if s != nil && s.db != nil {
		rows, err := s.db.ListFragmentClaims(r.Shard, r.Seq)
		if err == nil && len(rows) > 0 {
			segmented := protocol.SegmentAtomicClaims(plainStr)
			out := make([]protocol.AtomicClaim, 0, len(rows))
			for _, row := range rows {
				txt := resolveStoredClaimRowText(row, plain, segmented)
				var assertion *protocol.CanonicalAssertion
				if strings.TrimSpace(row.AssertionJSON) != "" {
					var parsed protocol.CanonicalAssertion
					if uErr := json.Unmarshal([]byte(row.AssertionJSON), &parsed); uErr == nil {
						norm := protocol.NormalizeAssertion(parsed)
						assertion = &norm
					}
				}
				if assertion != nil && assertion.EvidenceRef == "" && r.Shard != "" && r.Seq > 0 {
					cp := *assertion
					cp.EvidenceRef = fmt.Sprintf("%s#%d#%d", r.Shard, r.Seq, row.ClaimIdx)
					assertion = &cp
				}
				out = append(out, protocol.AtomicClaim{
					Index:       row.ClaimIdx,
					Text:        txt,
					StartOffset: row.StartOffset,
					EndOffset:   row.EndOffset,
					Literal:     row.Literal,
					ClaimHash:   row.ClaimHash,
					Assertion:   assertion,
				})
			}
			return out
		}
	}
	if strings.TrimSpace(plainStr) == "" {
		return nil
	}
	return attachShardSeqEvidenceRefs(r.Shard, r.Seq, populateCompiledAssertions(protocol.SegmentAtomicClaims(plainStr)))
}

func (s *Service) knownClaimCount(shard string, seq int64, outgoing []core.RefinementEdge) int {
	if s != nil && s.db != nil {
		if rows, err := s.db.ListFragmentClaims(shard, seq); err == nil && len(rows) > 0 {
			return len(rows)
		}
		if rec, err := s.db.GetFragment(shard, seq); err == nil && !rec.Forgotten && len(rec.Data) > 0 {
			if seg := protocol.SegmentAtomicClaims(string(rec.Data)); len(seg) > 0 {
				return len(seg)
			}
		}
	}
	maxSrc := -1
	for _, e := range outgoing {
		if e.SourceClaim != nil && *e.SourceClaim > maxSrc {
			maxSrc = *e.SourceClaim
		}
	}
	if maxSrc >= 0 {
		return maxSrc + 1
	}
	return 0
}

type validityEvalCtx struct {
	svc            *Service
	maxBlockHeight int64
	maxSeqByShard  map[string]int64
	maxTimestamp   int64
	heightsByShard map[string]map[int64]int64
	memo           map[string]FragmentValidity
	visiting       map[string]bool
}

func (vc *validityEvalCtx) hasHistoricalWatermark() bool {
	return vc.maxBlockHeight > 0 || len(vc.maxSeqByShard) > 0 || vc.maxTimestamp > 0
}

func (vc *validityEvalCtx) heights(shard string) map[int64]int64 {
	if m, ok := vc.heightsByShard[shard]; ok {
		return m
	}
	m := vc.svc.anchorHeightMap(shard)
	vc.heightsByShard[shard] = m
	return m
}

func (vc *validityEvalCtx) edgeVisibleAtHeight(e store.AORGEdgeRow) bool {
	if vc.maxBlockHeight > 0 {
		if e.FromBatchN < 0 {
			return false
		}
		h := vc.heights(e.FromShard)[e.FromBatchN]
		if h <= 0 || h > vc.maxBlockHeight {
			return false
		}
	}
	if len(vc.maxSeqByShard) > 0 || vc.maxTimestamp > 0 {
		if maxSeq, ok := vc.maxSeqByShard[e.FromShard]; ok {
			if maxSeq <= 0 || e.FromSeq <= 0 || e.FromSeq > maxSeq {
				return false
			}
		} else if vc.maxTimestamp > 0 && e.CreatedAt > vc.maxTimestamp {
			return false
		}
	}
	return true
}

func (vc *validityEvalCtx) isSourceActiveContradictor(fromShard string, fromSeq int64) bool {
	key := fmt.Sprintf("%s#%d", fromShard, fromSeq)
	if vc.visiting[key] {
		return true
	}
	v := vc.eval(fromShard, fromSeq)
	return v.FragmentSupersededBy == ""
}

func (vc *validityEvalCtx) applyIncomingEdges(shard string, seq int64, hdp string, res *FragmentValidity) {
	children, err := vc.svc.db.ListAORGChildrenOpts(shard, seq, hdp, vc.maxBlockHeight > 0)
	if err != nil {
		return
	}
	for _, ch := range children {
		if !vc.edgeVisibleAtHeight(ch) {
			continue
		}
		byRef := fmt.Sprintf("%s#%d", ch.FromShard, ch.FromSeq)
		switch core.RefinementKind(ch.Kind) {
		case core.RefinementSupersedes:
			if ch.ToClaimIdx < 0 {
				res.FragmentSupersededBy = byRef
			} else {
				res.ClaimSupersededBy[ch.ToClaimIdx] = byRef
			}
		case core.RefinementContradicts:
			if !vc.isSourceActiveContradictor(ch.FromShard, ch.FromSeq) {
				continue
			}
			if ch.ToClaimIdx < 0 {
				res.FragmentContradicted = fmt.Sprintf("%s#%d contradicted by %s", shard, seq, byRef)
			} else {
				res.ClaimContradictedBy[ch.ToClaimIdx] = fmt.Sprintf("%s#%d#%d contradicted by %s", shard, seq, ch.ToClaimIdx, byRef)
			}
		}
	}
}

func evaluateOutgoingPremiseReasons(tShard string, e core.RefinementEdge, parentVal FragmentValidity) (string, string) {
	if e.TargetClaim != nil {
		var supReason string
		if e.Kind == core.RefinementDerivedFrom {
			if by, ok := parentVal.IsClaimSuperseded(*e.TargetClaim); ok {
				supReason = fmt.Sprintf("premise %s#%d#%d superseded (%s)", tShard, e.TargetSeq, *e.TargetClaim, by)
			}
		}
		contraReason, _ := parentVal.IsClaimContradicted(*e.TargetClaim)
		return supReason, contraReason
	}
	var supReason string
	if e.Kind == core.RefinementDerivedFrom && parentVal.FragmentSupersededBy != "" {
		supReason = fmt.Sprintf("premise %s#%d superseded (%s)", tShard, e.TargetSeq, parentVal.FragmentSupersededBy)
	}
	return supReason, parentVal.FragmentContradicted
}

func recordPremiseInvalidation(sourceClaim *int, supReason, contraReason string, res *FragmentValidity) {
	if supReason != "" {
		if sourceClaim != nil {
			if res.ClaimSupersededBy[*sourceClaim] == "" {
				res.ClaimSupersededBy[*sourceClaim] = supReason
			}
		} else if res.FragmentSupersededBy == "" {
			res.FragmentSupersededBy = supReason
		}
	}
	if contraReason != "" {
		if sourceClaim != nil {
			if res.ClaimContradictedBy[*sourceClaim] == "" {
				res.ClaimContradictedBy[*sourceClaim] = contraReason
			}
		} else if res.FragmentContradicted == "" {
			res.FragmentContradicted = contraReason
		}
	}
}

func (vc *validityEvalCtx) resolveOutgoingPremiseCoord(shard string, e core.RefinementEdge) (string, int64) {
	tShard := strings.TrimSpace(e.TargetShard)
	if tShard == "" {
		tShard = shard
	}
	wantHDP := strings.ToLower(strings.TrimSpace(e.TargetHDP))
	if rec, err := vc.svc.db.GetFragment(tShard, e.TargetSeq); err == nil {
		if wantHDP == "" || strings.EqualFold(rec.HDP, wantHDP) {
			return tShard, e.TargetSeq
		}
	}
	// Imported/merged .nkt capsules preserve original signed Provenance (TargetShard / TargetSeq),
	// while locally storing the premise inside shard at a new seq bound by identical TargetHDP.
	if wantHDP != "" {
		if localRec, lErr := vc.svc.db.GetFragmentByHDP(shard, wantHDP); lErr == nil {
			return shard, localRec.Seq
		}
	}
	return tShard, e.TargetSeq
}

func (vc *validityEvalCtx) applyOutgoingPremiseEdges(shard string, outgoing []core.RefinementEdge, res *FragmentValidity) {
	for _, e := range outgoing {
		if e.Kind == core.RefinementSupersedes || e.Kind == core.RefinementContradicts || e.TargetSeq <= 0 {
			continue
		}
		tShard, tSeq := vc.resolveOutgoingPremiseCoord(shard, e)
		resolvedEdge := e
		resolvedEdge.TargetSeq = tSeq
		parentVal := vc.eval(tShard, tSeq)
		supReason, contraReason := evaluateOutgoingPremiseReasons(tShard, resolvedEdge, parentVal)
		recordPremiseInvalidation(e.SourceClaim, supReason, contraReason, res)
	}
}

func (vc *validityEvalCtx) rollUpAllClaimsInvalid(shard string, seq int64, outgoing []core.RefinementEdge, res *FragmentValidity) {
	if res.FragmentInvalid() || (len(res.ClaimSupersededBy) == 0 && len(res.ClaimContradictedBy) == 0) {
		return
	}
	claimCount := vc.svc.knownClaimCount(shard, seq, outgoing)
	if claimCount <= 0 {
		return
	}
	firstSup, firstContra := "", ""
	for idx := range claimCount {
		sup, hasSup := res.ClaimSupersededBy[idx]
		con, hasCon := res.ClaimContradictedBy[idx]
		if !hasSup && !hasCon {
			return
		}
		if hasSup && firstSup == "" {
			firstSup = sup
		}
		if hasCon && firstContra == "" {
			firstContra = con
		}
	}
	if firstContra != "" {
		res.FragmentContradicted = firstContra
	} else if firstSup != "" {
		res.FragmentSupersededBy = firstSup
	}
}

func (vc *validityEvalCtx) eval(shard string, seq int64) FragmentValidity {
	key := fmt.Sprintf("%s#%d", shard, seq)
	if cached, ok := vc.memo[key]; ok {
		return cached
	}
	if vc.visiting[key] {
		return FragmentValidity{}
	}
	vc.visiting[key] = true
	defer delete(vc.visiting, key)

	res := FragmentValidity{
		ClaimSupersededBy:   make(map[int]string),
		ClaimContradictedBy: make(map[int]string),
	}
	rec, err := vc.svc.db.GetFragment(shard, seq)
	if err != nil {
		res.FragmentSupersededBy = "missing"
		vc.memo[key] = res
		return res
	}
	if !vc.hasHistoricalWatermark() && rec.Forgotten {
		res.FragmentSupersededBy = "forgotten"
		vc.memo[key] = res
		return res
	}

	vc.applyIncomingEdges(shard, seq, rec.HDP, &res)

	var outgoing []core.RefinementEdge
	if len(rec.Provenance) > 0 {
		if prov, pErr := core.ParseProvenance(rec.Provenance); pErr == nil {
			outgoing = prov.Refines
		}
	}
	vc.applyOutgoingPremiseEdges(shard, outgoing, &res)
	vc.rollUpAllClaimsInvalid(shard, seq, outgoing, &res)

	vc.memo[key] = res
	return res
}

// EvaluateFragmentValidity computes the live tip AORG ViewSound validity of (shard, seq) and its individual claims.
func (s *Service) EvaluateFragmentValidity(shard string, seq int64) FragmentValidity {
	return s.EvaluateFragmentValidityAtHeight(shard, seq, 0)
}

// EvaluateFragmentValidityAtHeight computes the AORG ViewSound validity of (shard, seq) as of maxBlockHeight (0 = tip).
func (s *Service) EvaluateFragmentValidityAtHeight(shard string, seq int64, maxBlockHeight int64) FragmentValidity {
	if s == nil || s.db == nil {
		return FragmentValidity{}
	}
	vc := &validityEvalCtx{
		svc:            s,
		maxBlockHeight: maxBlockHeight,
		heightsByShard: make(map[string]map[int64]int64),
		memo:           make(map[string]FragmentValidity),
		visiting:       make(map[string]bool),
	}
	return vc.eval(shard, seq)
}

// EvaluateFragmentValidityAtWatermark computes AORG ViewSound validity restricted to commit watermarks
// (maxSeqByShard for tracked shards, falling back to CreatedAt <= maxTimestamp for cross-shard edges).
func (s *Service) EvaluateFragmentValidityAtWatermark(shard string, seq int64, maxSeqByShard map[string]int64, maxTimestamp int64) FragmentValidity {
	if s == nil || s.db == nil {
		return FragmentValidity{}
	}
	vc := &validityEvalCtx{
		svc:            s,
		maxSeqByShard:  maxSeqByShard,
		maxTimestamp:   maxTimestamp,
		heightsByShard: make(map[string]map[int64]int64),
		memo:           make(map[string]FragmentValidity),
		visiting:       make(map[string]bool),
	}
	return vc.eval(shard, seq)
}

// EvaluateFragmentValidityUpTo evaluates single-shard historical commit-watermark AORG ViewSound validity.
func (s *Service) EvaluateFragmentValidityUpTo(shard string, seq, maxSeq, maxTimestamp int64) FragmentValidity {
	return s.EvaluateFragmentValidityAtWatermark(shard, seq, map[string]int64{shard: maxSeq}, maxTimestamp)
}

// buildRecalledClaims combines reconstructed AtomicClaims with their live FragmentValidity annotations.
func (s *Service) buildRecalledClaims(r store.FragmentRecord, plain []byte, val FragmentValidity) []RecalledClaim {
	atomic := s.reconstructFragmentAtomicClaims(r, plain)
	if len(atomic) == 0 {
		return nil
	}
	out := make([]RecalledClaim, len(atomic))
	for i, c := range atomic {
		supBy, isSup := val.IsClaimSuperseded(c.Index)
		conBy, isCon := val.IsClaimContradicted(c.Index)
		out[i] = RecalledClaim{
			Index:        c.Index,
			Text:         c.Text,
			Literal:      c.Literal,
			ClaimHash:    c.ClaimHash,
			Assertion:    c.Assertion,
			StartOffset:  c.StartOffset,
			EndOffset:    c.EndOffset,
			Active:       !isSup && !isCon,
			SupersededBy: supBy,
			Contradicted: conBy,
		}
	}
	return out
}

func projectActiveRecalledText(rawText string, claims []RecalledClaim, val FragmentValidity, includeSuperseded bool) string {
	if includeSuperseded || !val.HasPartialClaimInvalidation() || len(claims) == 0 {
		return rawText
	}
	var active []string
	for _, cl := range claims {
		if cl.Active && strings.TrimSpace(cl.Text) != "" {
			active = append(active, strings.TrimSpace(cl.Text))
		}
	}
	if len(active) == 0 {
		return rawText
	}
	return strings.Join(active, " ")
}

func buildHistoricalRecalledClaims(text string) []RecalledClaim {
	atomic := populateCompiledAssertions(protocol.SegmentAtomicClaims(text))
	if len(atomic) == 0 {
		return nil
	}
	out := make([]RecalledClaim, len(atomic))
	for i, c := range atomic {
		out[i] = RecalledClaim{
			Index:       c.Index,
			Text:        c.Text,
			Literal:     c.Literal,
			ClaimHash:   c.ClaimHash,
			Assertion:   c.Assertion,
			StartOffset: c.StartOffset,
			EndOffset:   c.EndOffset,
			Active:      true,
		}
	}
	return out
}

// InspectDashboardFragmentClaims resolves AORG vertex kind, committed provenance edges, and live
// per-claim validity annotations for dashboard feed / inspector views (passing empty plain when encrypted/redacted).
func (s *Service) InspectDashboardFragmentClaims(r store.FragmentRecord, plain string) (protocol.AORGKind, []RecalledClaim, []core.RefinementEdge, string) {
	var refines []core.RefinementEdge
	if len(r.Provenance) > 0 {
		if prov, pErr := core.ParseProvenance(r.Provenance); pErr == nil {
			refines = prov.Refines
		}
	}
	kind := protocol.ClassifyAORGKind(refines)
	if strings.TrimSpace(plain) == "" || IsSystemShard(r.Shard) {
		return kind, nil, refines, plain
	}
	val := s.EvaluateFragmentValidity(r.Shard, r.Seq)
	claims := s.buildRecalledClaims(r, []byte(plain), val)
	projected := projectActiveRecalledText(plain, claims, val, false)
	return kind, claims, refines, projected
}

// filterPlaintextForClaimRef extracts either the exact single claim selected by ref.Claim (failing closed if
// that claim is out-of-range or invalidated) OR the active non-invalidated claim subset when ref.Claim is unset.
func (s *Service) filterPlaintextForClaimRef(r store.FragmentRecord, rawPlain []byte, ref reasoning.FragmentRef, val FragmentValidity) (string, bool) {
	if ref.Claim.HasIndex() {
		idx := ref.Claim.Index()
		if val.IsClaimInvalid(idx) {
			return "", false
		}
		claims := s.reconstructFragmentAtomicClaims(r, rawPlain)
		if idx < 0 || idx >= len(claims) {
			return "", false
		}
		c := claims[idx]
		if ref.ClaimHash != "" && !strings.EqualFold(ref.ClaimHash, c.ClaimHash) {
			return "", false
		}
		txt := c.Text
		if c.Literal != "" && !strings.Contains(txt, c.Literal) {
			txt = strings.TrimRight(txt, "\n") + "\n" + c.Literal
		}
		return txt, true
	}
	if val.FragmentInvalid() {
		return "", false
	}
	if !val.HasPartialClaimInvalidation() {
		return string(rawPlain), true
	}
	claims := s.reconstructFragmentAtomicClaims(r, rawPlain)
	if len(claims) == 0 {
		return string(rawPlain), true
	}
	var activeParts []string
	for _, c := range claims {
		if !val.IsClaimInvalid(c.Index) {
			part := c.Text
			if c.Literal != "" && !strings.Contains(part, c.Literal) {
				part = strings.TrimRight(part, "\n") + "\n" + c.Literal
			}
			activeParts = append(activeParts, part)
		}
	}
	if len(activeParts) == 0 {
		return "", false
	}
	return strings.Join(activeParts, "\n"), true
}

// ProveFragmentClaims builds an L1-bound selective-disclosure MPE proof (\text{Proof}_{M_i}) over specific
// 0-based atomic claim indices inside (shard, seq), disclosing ONLY the requested claims.
func (s *Service) ProveFragmentClaims(ctx context.Context, shard string, seq int64, claimIndices []int) (*FragmentFieldProof, error) {
	return s.ProveFragmentClaimsAuthorized(ctx, shard, seq, claimIndices, ownerPrincipal())
}

func normalizeClaimProofIndices(claimIndices []int) ([]int, error) {
	if len(claimIndices) == 0 {
		return nil, errors.New("memory: at least one claim index is required")
	}
	dedup := make(map[int]bool, len(claimIndices))
	normIdx := make([]int, 0, len(claimIndices))
	for _, idx := range claimIndices {
		if idx < 0 || idx >= core.MaxClaimsPerFragment {
			return nil, fmt.Errorf("memory: claim index %d out of bounds [0, %d)", idx, core.MaxClaimsPerFragment)
		}
		if !dedup[idx] {
			dedup[idx] = true
			normIdx = append(normIdx, idx)
		}
	}
	sort.Ints(normIdx)
	return normIdx, nil
}

// ProveFragmentClaimsAuthorized enforces Cedar read authorization and produces a selective-disclosure MPE proof
// plus DisclosedClaimOpening records for the requested 0-based claim indices.
func (s *Service) ProveFragmentClaimsAuthorized(ctx context.Context, shard string, seq int64, claimIndices []int, principal policy.Principal) (*FragmentFieldProof, error) {
	normIdx, err := normalizeClaimProofIndices(claimIndices)
	if err != nil {
		return nil, err
	}
	fields := make([]string, len(normIdx))
	for i, idx := range normIdx {
		fields[i] = protocol.MPEClaimKey(idx)
	}
	return s.ProveFragmentFieldsAuthorized(ctx, shard, seq, fields, principal)
}

// ProveFragmentClaimsAndAssertionsAuthorized proves both "claim/<04d>" and (when committed in the fragment's MPE)
// "assert/<04d>" in a single SelectiveDisclosureProof, returning both DisclosedClaims and DisclosedAssertions.
func (s *Service) ProveFragmentClaimsAndAssertionsAuthorized(ctx context.Context, shard string, seq int64, claimIndices []int, principal policy.Principal) (*FragmentFieldProof, error) {
	normIdx, err := normalizeClaimProofIndices(claimIndices)
	if err != nil {
		return nil, err
	}
	fields := make([]string, len(normIdx))
	optAssertFields := make([]string, len(normIdx))
	for i, idx := range normIdx {
		fields[i] = protocol.MPEClaimKey(idx)
		optAssertFields[i] = protocol.MPEAssertionKey(idx)
	}
	return s.proveFragmentFieldsWithOptionalAuthorized(ctx, shard, seq, fields, optAssertFields, principal)
}
