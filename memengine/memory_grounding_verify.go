package memengine

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-core/contracts"
	"github.com/kryptokrates/nektar-core/core"
	policy "github.com/kryptokrates/nektar-core/guard"
	"github.com/kryptokrates/nektar-core/protocol"
	reasoning "github.com/kryptokrates/nektar-core/receipt"
	"github.com/kryptokrates/nektar-core/store"
)
// ReceiptVerification is the traffic-light verdict returned by VerifyReceipt and GET /v1/verify/{token}.
type ReceiptVerification struct {
	OK                    bool               `json:"ok"`
	Verdict               string             `json:"verdict"`               // green | amber | red
	Finality              string             `json:"finality,omitempty"`    // local_signed | mempool_accepted | block_settled | reorged_orphaned
	LatencyNote           string             `json:"latencyNote,omitempty"` // plain-English explanation of pending grace/batch window or finality state
	Reason                string             `json:"reason"`
	ReceiptHash           string             `json:"receiptHash"`
	ReceiptToken          string             `json:"receiptToken"`
	Receipt               *reasoning.Receipt `json:"receipt,omitempty"`
	ReceiptAnchored       bool               `json:"receiptAnchored"`
	ReceiptBroadcast      bool               `json:"receiptBroadcast,omitempty"`
	PolicyAnchored        bool               `json:"policyAnchored,omitempty"`
	OntologyAnchored      bool               `json:"ontologyAnchored,omitempty"`
	OntologyBroadcast     bool               `json:"ontologyBroadcast,omitempty"`
	DerivationsVerified   int                `json:"derivationsVerified,omitempty"`
	BoxExecutionsVerified int                `json:"boxExecutionsVerified,omitempty"`
	TraceText             string             `json:"traceText,omitempty"`
	CitationsChecked      int                `json:"citationsChecked"`
	CitationsMined        int                `json:"citationsMined"`
	CitationsBroadcast    int                `json:"citationsBroadcast,omitempty"`
	CitationsMissing      int                `json:"citationsMissing"`
	CitationsInvalid      int                `json:"citationsInvalid,omitempty"`
	CitationsUnavailable  int                `json:"citationsUnavailable,omitempty"`
	CitationsSuperseded   int                `json:"citationsSuperseded,omitempty"`
	SupersededRefs        []string           `json:"supersededRefs,omitempty"`
	CitationsContradicted int                `json:"citationsContradicted,omitempty"`
	ContradictedRefs      []string           `json:"contradictedRefs,omitempty"`
	HistoricalMaxHeight   int64              `json:"historicalMaxHeight,omitempty"`
	ZKVerified            bool               `json:"zkVerified,omitempty"`
	ZKCircuitID           string             `json:"zkCircuitId,omitempty"`
	ZKTier                string                        `json:"zkTier,omitempty"`
	SweepCoverage         *reasoning.SweepCoverageProof `json:"sweepCoverage,omitempty"`
	TruthNote             string                        `json:"truthNote"`
}
func filterRulesForPrincipal(rules []reasoning.CommittedRule, principal policy.Principal) []reasoning.CommittedRule {
	if len(rules) == 0 || isOperatorPrincipal(principal) {
		return rules
	}
	filtered := make([]reasoning.CommittedRule, 0, len(rules))
	for _, cr := range rules {
		if int64(cr.Level) <= principal.Level {
			filtered = append(filtered, cr)
		}
	}
	return filtered
}

func verifierOpenOpts(s *Service, principal policy.Principal) openPlaintextOpts {
	if isOperatorPrincipal(principal) {
		callerPub := ""
		if s.port != nil {
			callerPub = s.port.IdentityPubHex()
		}
		return openPlaintextOpts{principal: principal, callerPub: callerPub}
	}
	return openPlaintextOpts{principal: principal, disallowBorg: true}
}

func (s *Service) loadAndCheckReceiptEnvelope(tokenOrHash string) (*store.ReceiptRecord, *reasoning.Receipt, *ReceiptVerification) {
	return s.loadAndCheckReceiptEnvelopeForPrincipal(context.Background(), tokenOrHash, ownerPrincipal())
}

func (s *Service) loadAndCheckReceiptEnvelopeForPrincipal(
	ctx context.Context,
	tokenOrHash string,
	principal policy.Principal,
) (*store.ReceiptRecord, *reasoning.Receipt, *ReceiptVerification) {
	h, err := reasoning.ParseReceiptToken(tokenOrHash)
	if err != nil {
		return nil, nil, &ReceiptVerification{Verdict: "red", Reason: err.Error(), TruthNote: reasoning.TruthNote}
	}
	tok, _ := reasoning.ReceiptToken(h)
	rec, err := s.db.GetReceipt(h)
	if err != nil {
		return nil, nil, &ReceiptVerification{
			Verdict:      "red",
			Reason:       "receipt not found",
			ReceiptHash:  h,
			ReceiptToken: tok,
			TruthNote:    reasoning.TruthNote,
		}
	}
	rcptLevel := 0
	if rec.ShardSeq > 0 {
		if rf, fErr := s.db.GetFragment(ReceiptsShard, rec.ShardSeq); fErr == nil {
			rcptLevel = rf.Level
		}
	}
	if !isOperatorPrincipal(principal) && int64(rcptLevel) > principal.Level {
		s.logAccessEvent(ctx, "verify", ReceiptsShard, rec.ShardSeq, principal, false)
		return nil, nil, &ReceiptVerification{
			OK:           false,
			Verdict:      "red",
			Reason:       "insufficient clearance to verify classified receipt",
			ReceiptHash:  h,
			ReceiptToken: tok,
			TruthNote:    reasoning.TruthNote,
		}
	}
	rawBody := rec.BodyJSON
	if len(rawBody) > 8 && string(rawBody[:8]) == "NKTRENC1" {
		if s.port == nil {
			return nil, nil, &ReceiptVerification{Verdict: "red", Reason: "encrypted receipt requires active wallet custody", ReceiptHash: h, ReceiptToken: tok, TruthNote: reasoning.TruthNote}
		}
		pt, dErr := s.port.DecryptAtRest(ctx, fmt.Sprintf("nektar-rcpt-v1:lvl=%d:%s", rcptLevel, h), rawBody[8:])
		if dErr != nil {
			return nil, nil, &ReceiptVerification{Verdict: "red", Reason: "failed to unseal private receipt body", ReceiptHash: h, ReceiptToken: tok, TruthNote: reasoning.TruthNote}
		}
		rawBody = pt
		rec.BodyJSON = pt
	}
	var rcp reasoning.Receipt
	if err := json.Unmarshal(rawBody, &rcp); err != nil {
		return nil, nil, &ReceiptVerification{Verdict: "red", Reason: "corrupt receipt JSON", ReceiptHash: h, ReceiptToken: tok, TruthNote: reasoning.TruthNote}
	}
	recomputed, err := reasoning.ReceiptHash(rcp)
	if err != nil || recomputed != h {
		return nil, nil, &ReceiptVerification{Verdict: "red", Reason: "receipt hash mismatch", ReceiptHash: h, ReceiptToken: tok, TruthNote: reasoning.TruthNote}
	}
	if err := reasoning.VerifyDelegations(rcp); err != nil {
		return nil, nil, &ReceiptVerification{Verdict: "red", Reason: err.Error(), ReceiptHash: h, ReceiptToken: tok, Receipt: &rcp, TruthNote: reasoning.TruthNote}
	}
	if err := reasoning.VerifyReceiptSignature(rcp); err != nil {
		return nil, nil, &ReceiptVerification{Verdict: "red", Reason: err.Error(), ReceiptHash: h, ReceiptToken: tok, Receipt: &rcp, TruthNote: reasoning.TruthNote}
	}
	if rcp.Network != "" && s.port != nil {
		activeNet := protocol.NormalizeNetwork(s.port.Network())
		rcpNet := protocol.NormalizeNetwork(rcp.Network)
		if activeNet != "" && activeNet != "memory" && rcpNet != "" && rcpNet != "memory" && activeNet != rcpNet {
			return nil, nil, &ReceiptVerification{
				Verdict:      "red",
				Reason:       fmt.Sprintf("%s: receipt network %q does not match verifier network %q", protocol.ErrCrossNetworkArtifact.Error(), rcpNet, activeNet),
				ReceiptHash:  h,
				ReceiptToken: tok,
				Receipt:      &rcp,
				TruthNote:    reasoning.TruthNote,
			}
		}
	}
	if rcp.IssuerPub != "" && !s.IsKeyValidAt(rcp.IssuerPub, rcp.Timestamp) {
		return nil, nil, &ReceiptVerification{
			Verdict:      "red",
			Reason:       "receipt issuer key is revoked or outside deprecation horizon (§19)",
			ReceiptHash:  h,
			ReceiptToken: tok,
			Receipt:      &rcp,
			TruthNote:    reasoning.TruthNote,
		}
	}
	return &rec, &rcp, &ReceiptVerification{
		ReceiptHash:   h,
		ReceiptToken:  tok,
		Receipt:       &rcp,
		SweepCoverage: rcp.SweepCoverage,
		TruthNote:     reasoning.TruthNote,
	}
}

func (s *Service) verifyReceiptPolicyCommitment(ctx context.Context, rcp *reasoning.Receipt, out *ReceiptVerification) bool {
	if rcp.PolicyRef == nil || rcp.PolicyRef.Shard == "" || rcp.PolicyRef.Seq <= 0 {
		return true
	}
	pf, pErr := s.db.GetFragment(rcp.PolicyRef.Shard, rcp.PolicyRef.Seq)
	if pErr != nil || pf.Forgotten || !verifyStoredFragmentLeaf(pf) {
		out.Verdict = "red"
		out.OK = false
		out.Reason = fmt.Sprintf("committed policy fragment %s#%d missing or tampered", rcp.PolicyRef.Shard, rcp.PolicyRef.Seq)
		return false
	}
	if rcp.PolicyCommitHash != "" {
		var pObj struct {
			Hash string `json:"hash"`
		}
		if json.Unmarshal(pf.Data, &pObj) != nil || !s.matchesCommittedPolicyHash(pObj.Hash, rcp.PolicyCommitHash) {
			out.Verdict = "red"
			out.OK = false
			out.Reason = "receipt policyCommitHash mismatches committed __policies__ fragment"
			return false
		}
	}
	if pf.BatchN >= 0 {
		if _, pvr, _, err := s.proveWithMemo(ctx, pf.Shard, pf.Seq, ownerPrincipal(), nil); err == nil && pvr != nil && pvr.OK && pvr.Settled {
			out.PolicyAnchored = true
		}
	}
	return true
}

func (s *Service) extractRuleHashesFromFragment(rr reasoning.FragmentRef, rf store.FragmentRecord) (map[string]bool, string) {
	if h := s.currentHooks(); h.ExtractRuleHashes != nil {
		return h.ExtractRuleHashes(rr, rf.Data)
	}
	return defaultExtractRuleHashesFromData(rr, rf.Data)
}

func (s *Service) extractRuleHashesFromFragmentAuthorized(
	ctx context.Context,
	rr reasoning.FragmentRef,
	rf store.FragmentRecord,
	openOpts openPlaintextOpts,
) (map[string]bool, string) {
	if !isOperatorPrincipal(openOpts.principal) && int64(rf.Level) > openOpts.principal.Level {
		s.logAccessEvent(ctx, "verify_ontology", rr.Shard, rr.Seq, openOpts.principal, false)
		return nil, fmt.Sprintf("insufficient clearance for committed ontology rule %s#%d", rr.Shard, rr.Seq)
	}
	if len(rf.Data) == 0 && len(rf.Ciphertext) > 0 {
		pt, ok := s.openFragmentPlaintext(ctx, rf, openOpts)
		if !ok {
			return nil, fmt.Sprintf("cannot unseal ontology rule fragment %s#%d", rr.Shard, rr.Seq)
		}
		rf.Data = pt
	}
	return s.extractRuleHashesFromFragment(rr, rf)
}

func (s *Service) verifyReceiptOntologyRules(
	ctx context.Context,
	rcp *reasoning.Receipt,
	maxBlockHeight int64,
	principal policy.Principal,
	out *ReceiptVerification,
) (map[reasoning.FragmentRef]map[string]bool, bool) {
	ruleHashesByRef := make(map[reasoning.FragmentRef]map[string]bool)
	if len(rcp.RuleRefs) == 0 && len(rcp.Derivations) == 0 {
		return ruleHashesByRef, true
	}
	seenRR := make(map[reasoning.FragmentRef]bool)
	var allRuleRefs []reasoning.FragmentRef
	for _, rr := range rcp.RuleRefs {
		if !seenRR[rr] {
			seenRR[rr] = true
			allRuleRefs = append(allRuleRefs, rr)
		}
	}
	for i := range rcp.Derivations {
		collectDerivationRuleRefs(&rcp.Derivations[i], seenRR, &allRuleRefs)
	}
	openOpts := verifierOpenOpts(s, principal)
	heightCache := make(map[string]map[int64]int64)
	allRulesMined := len(allRuleRefs) > 0
	allRulesBroadcastOrMined := len(allRuleRefs) > 0
	h := s.currentHooks()
	for _, rr := range allRuleRefs {
		if rr.Seq == 0 {
			if h.ExtractRuleHashes != nil {
				if hset, failReason := h.ExtractRuleHashes(rr, nil); failReason == "" {
					ruleHashesByRef[rr] = hset
					continue
				}
			}
			ruleHashesByRef[rr] = map[string]bool{}
			continue
		}
		rf, rErr := s.db.GetFragment(rr.Shard, rr.Seq)
		if rErr != nil || rf.Forgotten || !verifyStoredFragmentLeaf(rf) || !s.isVisibleAtRequestedHeight(rf, maxBlockHeight, heightCache) {
			out.Verdict = "red"
			out.OK = false
			out.Reason = fmt.Sprintf("committed ontology rule %s#%d missing or tampered", rr.Shard, rr.Seq)
			return nil, false
		}
		hset, failReason := s.extractRuleHashesFromFragmentAuthorized(ctx, rr, rf, openOpts)
		if failReason != "" {
			out.Verdict = "red"
			out.OK = false
			out.Reason = failReason
			return nil, false
		}
		ruleHashesByRef[rr] = hset
		if rf.BatchN < 0 {
			allRulesMined = false
			allRulesBroadcastOrMined = false
		} else if _, rvr, _, err := s.proveWithMemo(ctx, rf.Shard, rf.Seq, ownerPrincipal(), nil); err != nil || rvr == nil {
			allRulesMined = false
			allRulesBroadcastOrMined = false
		} else if !rvr.OK || !rvr.Settled {
			allRulesMined = false
			if !rvr.AncestryVerified && rvr.AnchorState != "broadcast" && rvr.Reason != "Unsettled" && rvr.Reason != "InsufficientDepth" {
				allRulesBroadcastOrMined = false
			}
		}
	}
	out.OntologyAnchored = allRulesMined
	out.OntologyBroadcast = !allRulesMined && allRulesBroadcastOrMined
	return ruleHashesByRef, true
}

func (s *Service) checkJointCitationConsistency(
	refs []reasoning.FragmentRef,
	fetchedTexts map[reasoning.FragmentRef]string,
	committedRules []reasoning.CommittedRule,
) error {
	refSet := make(map[reasoning.FragmentRef]bool, len(refs))
	for _, r := range refs {
		refSet[r] = true
	}
	for _, r := range refs {
		refines, rErr := s.loadFragmentRefines(r.Shard, r.Seq)
		if rErr != nil {
			return fmt.Errorf("memory: load refinement edges for %s#%d: %w", r.Shard, r.Seq, rErr)
		}
		for _, e := range refines {
			if e.Kind != core.RefinementContradicts || e.TargetSeq <= 0 {
				continue
			}
			tShard := e.TargetShard
			if tShard == "" {
				tShard = r.Shard
			}
			if refSet[reasoning.FragmentRef{Shard: tShard, Seq: e.TargetSeq}] {
				return fmt.Errorf("memory: unresolved contradiction between cited premises %s#%d and %s#%d (§15)", r.Shard, r.Seq, tShard, e.TargetSeq)
			}
		}
	}
	if h := s.currentHooks(); h.CheckCitationConsistency != nil {
		return h.CheckCitationConsistency(refs, fetchedTexts, committedRules)
	}
	return nil
}

func (s *Service) recordCitationRefValidity(
	ref reasoning.FragmentRef,
	val FragmentValidity,
	maxBlockHeight int64,
	supCache map[string]map[int64]int64,
	out *ReceiptVerification,
) {
	if ref.Claim.HasIndex() {
		if supBy, okSup := val.IsClaimSuperseded(ref.Claim.Index()); okSup {
			out.CitationsSuperseded++
			out.SupersededRefs = append(out.SupersededRefs, fmt.Sprintf("%s->%s", ref.String(), supBy))
		}
		if contraBy, okCon := val.IsClaimContradicted(ref.Claim.Index()); okCon {
			out.CitationsContradicted++
			out.ContradictedRefs = append(out.ContradictedRefs, contraBy)
		}
		return
	}
	m, cached := supCache[ref.Shard]
	if !cached {
		m = s.CollectSupersededSeqsAtHeight(ref.Shard, maxBlockHeight)
		supCache[ref.Shard] = m
	}
	if newerSeq := m[ref.Seq]; newerSeq > 0 {
		out.CitationsSuperseded++
		out.SupersededRefs = append(out.SupersededRefs, fmt.Sprintf("%s#%d->#%d", ref.Shard, ref.Seq, newerSeq))
	} else if val.FragmentSupersededBy != "" {
		out.CitationsSuperseded++
		out.SupersededRefs = append(out.SupersededRefs, fmt.Sprintf("%s#%d->%s", ref.Shard, ref.Seq, val.FragmentSupersededBy))
	}
	if val.FragmentContradicted != "" {
		out.CitationsContradicted++
		out.ContradictedRefs = append(out.ContradictedRefs, val.FragmentContradicted)
	}
}

func (s *Service) isVisibleAtRequestedHeight(
	f store.FragmentRecord,
	maxBlockHeight int64,
	heightCache map[string]map[int64]int64,
) bool {
	if maxBlockHeight <= 0 {
		return true
	}
	hm, ok := heightCache[f.Shard]
	if !ok {
		hm = s.anchorHeightMap(f.Shard)
		heightCache[f.Shard] = hm
	}
	return visibleAtBlockHeight(f, hm, maxBlockHeight)
}

func tallyCitationSPVOutcome(
	ref reasoning.FragmentRef,
	vr *contracts.VerifyResult,
	pErr error,
	settledByRef map[reasoning.FragmentRef]bool,
	out *ReceiptVerification,
) {
	switch {
	case pErr != nil || vr == nil:
		out.CitationsInvalid++
	case vr.OK && vr.Settled:
		out.CitationsMined++
		settledByRef[ref] = true
	case vr.OK && !vr.Settled:
		if vr.AncestryVerified || vr.AnchorState == "broadcast" {
			out.CitationsBroadcast++
		}
	case !vr.OK:
		switch vr.Reason {
		case "Unsettled", "InsufficientDepth":
			if vr.AncestryVerified || vr.AnchorState == "broadcast" {
				out.CitationsBroadcast++
			}
		case "TrackerUnavailable":
			out.CitationsUnavailable++
		default:
			out.CitationsInvalid++
		}
	}
}

type receiptHistoricalWatermark struct {
	blobsByShard  map[string]map[string]bool
	maxSeqByShard map[string]int64
	maxTimestamp  int64
}

func (s *Service) resolveReceiptCommitWatermarks(ctx context.Context, commits map[string]string) *receiptHistoricalWatermark {
	if len(commits) == 0 {
		return nil
	}
	hw := &receiptHistoricalWatermark{
		blobsByShard:  make(map[string]map[string]bool, len(commits)),
		maxSeqByShard: make(map[string]int64, len(commits)),
	}
	for shard, cHash := range commits {
		c, tr, _, err := s.RepoTree(ctx, shard, "", strings.TrimSpace(cHash))
		if err != nil || c == nil || tr == nil {
			continue
		}
		blobs := make(map[string]bool, len(tr.Entries)+1)
		maxSeq := c.Seq
		if frags, fErr := s.db.ListFragments(shard); fErr == nil {
			byBlob := make(map[string]int64, len(frags))
			for _, f := range frags {
				if !f.Forgotten && f.BlobHash != "" {
					if _, exists := byBlob[f.BlobHash]; !exists {
						byBlob[f.BlobHash] = f.Seq
					}
				}
			}
			for _, e := range tr.Entries {
				if e.BlobHash != "" {
					blobs[e.BlobHash] = true
					if sq := byBlob[e.BlobHash]; sq > maxSeq {
						maxSeq = sq
					}
				}
			}
		} else {
			for _, e := range tr.Entries {
				if e.BlobHash != "" {
					blobs[e.BlobHash] = true
				}
			}
		}
		if c.FragmentLeaf != "" {
			blobs["leaf:"+strings.ToLower(c.FragmentLeaf)] = true
		}
		hw.blobsByShard[shard] = blobs
		hw.maxSeqByShard[shard] = maxSeq
		if c.Timestamp > hw.maxTimestamp {
			hw.maxTimestamp = c.Timestamp
		}
	}
	return hw
}

func (hw *receiptHistoricalWatermark) containsFragment(f store.FragmentRecord) (checked, ok bool) {
	if hw == nil {
		return false, true
	}
	blobs, tracked := hw.blobsByShard[f.Shard]
	if !tracked {
		return false, true
	}
	if f.BlobHash != "" && blobs[f.BlobHash] {
		return true, true
	}
	return true, f.Leaf != "" && blobs["leaf:"+strings.ToLower(f.Leaf)]
}

func (s *Service) verifyReceiptCitationsAtHeight(
	ctx context.Context,
	rcp *reasoning.Receipt,
	maxBlockHeight int64,
	principal policy.Principal,
	out *ReceiptVerification,
) map[reasoning.FragmentRef]VerifiedFactInfo {
	spvMemos := make(map[recallBatchKey]*contracts.AnchorBatchMemo)
	supCache := make(map[string]map[int64]int64)
	heightCache := make(map[string]map[int64]int64)
	factPlaintextByRef := make(map[reasoning.FragmentRef]VerifiedFactInfo)
	settledByRef := make(map[reasoning.FragmentRef]bool)
	openOpts := verifierOpenOpts(s, principal)
	isOp := isOperatorPrincipal(principal)
	var hw *receiptHistoricalWatermark
	if len(rcp.HistoricalCommits) > 0 {
		hw = s.resolveReceiptCommitWatermarks(ctx, rcp.HistoricalCommits)
	}

	for _, ref := range rcp.FragmentRefs {
		out.CitationsChecked++
		f, fErr := s.db.GetFragment(ref.Shard, ref.Seq)
		if fErr != nil || f.Forgotten || !s.isVisibleAtRequestedHeight(f, maxBlockHeight, heightCache) {
			out.CitationsMissing++
			continue
		}
		if tracked, inTree := hw.containsFragment(f); tracked && !inTree {
			out.CitationsMissing++
			continue
		}
		if !verifyStoredFragmentLeaf(f) {
			out.CitationsInvalid++
			continue
		}
		if !isOp && !s.authorizeRecallRecord("", principal, "read", f) {
			s.logAccessEvent(ctx, "verify_citation", f.Shard, f.Seq, principal, false)
			out.CitationsInvalid++
			continue
		}
		var val FragmentValidity
		if hw != nil {
			if _, tracked := hw.blobsByShard[ref.Shard]; tracked {
				supCache[ref.Shard] = map[int64]int64{}
				val = s.EvaluateFragmentValidityAtWatermark(ref.Shard, ref.Seq, hw.maxSeqByShard, hw.maxTimestamp)
			} else {
				val = s.EvaluateFragmentValidityAtHeight(ref.Shard, ref.Seq, maxBlockHeight)
			}
		} else {
			val = s.EvaluateFragmentValidityAtHeight(ref.Shard, ref.Seq, maxBlockHeight)
		}
		s.recordCitationRefValidity(ref, val, maxBlockHeight, supCache, out)
		if f.BatchN >= 0 {
			bk := recallBatchKey{shard: ref.Shard, n: f.BatchN}
			_, vr, nextMemo, pErr := s.proveWithMemo(ctx, ref.Shard, ref.Seq, ownerPrincipal(), spvMemos[bk])
			if nextMemo != nil {
				spvMemos[bk] = nextMemo
			}
			tallyCitationSPVOutcome(ref, vr, pErr, settledByRef, out)
			if pErr != nil || vr == nil || (!vr.OK && vr.Reason != "Unsettled" && vr.Reason != "InsufficientDepth") {
				continue
			}
		}
		if pt, ok := s.openFragmentPlaintext(ctx, f, openOpts); ok {
			if filteredTxt, okClaim := s.filterPlaintextForClaimRef(f, pt, ref, val); okClaim {
				txt := filteredTxt
				if bh, tc := s.resolveFragmentConsensusTime(ref.Shard, f.BatchN); bh > 0 {
					if h := s.currentHooks(); h.AppendConsensusTime != nil {
						txt = h.AppendConsensusTime(ref, bh, tc, txt)
					}
				}
				factPlaintextByRef[ref] = VerifiedFactInfo{Text: txt, HDP: f.HDP}
			}
		}
	}
	return factPlaintextByRef
}

func (s *Service) verifyReceiptDerivations(
	ctx context.Context,
	rcp *reasoning.Receipt,
	factPlaintextByRef map[reasoning.FragmentRef]VerifiedFactInfo,
	ruleHashesByRef map[reasoning.FragmentRef]map[string]bool,
	maxBlockHeight int64,
	principal policy.Principal,
	out *ReceiptVerification,
) bool {
	if len(rcp.Derivations) == 0 {
		return true
	}
	h := s.currentHooks()
	if h.VerifyDerivations == nil {
		out.Verdict = "red"
		out.OK = false
		out.Reason = "receipt carries formal Datalog derivations which require a nektar Rules (:18420) verifier"
		return false
	}
	n, err := h.VerifyDerivations(ctx, rcp, factPlaintextByRef, ruleHashesByRef, maxBlockHeight, principal)
	if err != nil {
		out.Verdict = "red"
		out.OK = false
		out.Reason = err.Error()
		return false
	}
	out.DerivationsVerified += n
	return true
}

func (s *Service) verifyReceiptClaimsAndAnswer(
	ctx context.Context,
	rcp *reasoning.Receipt,
	factPlaintextByRef map[reasoning.FragmentRef]VerifiedFactInfo,
	principal policy.Principal,
	out *ReceiptVerification,
) bool {
	_ = ctx
	if len(rcp.GroundedClaims) == 0 {
		return true
	}
	texts := make([]string, len(rcp.GroundedClaims))
	for i, c := range rcp.GroundedClaims {
		texts[i] = c.Text
	}
	if rcp.Answer != strings.Join(texts, " ") {
		out.Verdict = "red"
		out.OK = false
		out.Reason = "receipt answer does not match committed groundedClaims"
		return false
	}
	if out.CitationsMissing > 0 || out.CitationsInvalid > 0 {
		return true
	}
	rules := filterRulesForPrincipal(s.CommittedRules(), principal)
	h := s.currentHooks()
	rep, err := reasoning.GroundWithProofsAndEntailer(rcp.GroundedClaims, func(ref reasoning.FragmentRef) (bool, string, string) {
		info, ok := factPlaintextByRef[ref]
		if !ok && ref.ClaimHash == "" {
			for k, v := range factPlaintextByRef {
				if k.Shard == ref.Shard && k.Seq == ref.Seq && k.Claim == ref.Claim {
					info, ok = v, true
					break
				}
			}
		}
		if !ok {
			return false, "", ""
		}
		return true, info.Text, info.HDP
	}, "remove", rules, h.Entail)
	if err != nil || len(rep.Kept) != len(rcp.GroundedClaims) {
		out.Verdict = "red"
		out.OK = false
		out.Reason = "receipt claims failed re-grounding against verified cited fragments"
		return false
	}
	return true
}

// VerifyReceipt validates a nektarr1.* token or 64-hex hash at current consensus tip (failing closed if
// any cited fragment was superseded, contradicted, retracted, or failed SPV verification per Paper §§8, 15).
func (s *Service) verifyReceiptShardTransitions(rcp *reasoning.Receipt, out *ReceiptVerification) bool {
	if s == nil || s.db == nil || rcp == nil {
		return true
	}
	seenShards := make(map[string]bool)
	for _, ref := range rcp.FragmentRefs {
		if ref.Shard == "" || IsSystemShard(ref.Shard) || seenShards[ref.Shard] {
			continue
		}
		seenShards[ref.Shard] = true
		rows, err := s.db.ListAllTransitions(ref.Shard)
		if err != nil {
			out.Verdict = "red"
			out.OK = false
			out.Reason = fmt.Sprintf("read transitions for shard %s: %v", ref.Shard, err)
			return false
		}
		if len(rows) == 0 {
			continue
		}
		records := make([]core.TransitionRecord, 0, len(rows))
		for _, r := range rows {
			dec, dErr := core.DecodeTransitionCBOR(r.BodyCBOR)
			if dErr != nil {
				out.Verdict = "red"
				out.OK = false
				out.Reason = fmt.Sprintf("corrupt transition CBOR in shard %s#%d: %v", ref.Shard, r.Seq, dErr)
				return false
			}
			records = append(records, dec)
		}
		if err := s.verifyShardTransitionsAccepting(ref.Shard, records); err != nil {
			out.Verdict, out.OK = "red", false
			out.Reason = fmt.Sprintf("shard %s automaton transition chain invalid: %v", ref.Shard, err)
			return false
		}
	}
	return true
}

func (s *Service) VerifyReceipt(ctx context.Context, tokenOrHash string) (*ReceiptVerification, error) {
	return s.VerifyReceiptAtHeight(ctx, tokenOrHash, 0)
}

// VerifyReceiptAtHeight validates a nektarr1.* token or 64-hex hash against consensus state up to
// maxBlockHeight (when maxBlockHeight > 0, revisions anchored strictly above maxBlockHeight do not invalidate historical validity).
func (s *Service) VerifyReceiptAtHeight(ctx context.Context, tokenOrHash string, maxBlockHeight int64) (*ReceiptVerification, error) {
	return s.VerifyReceiptAuthorized(ctx, tokenOrHash, maxBlockHeight, ownerPrincipal())
}

// VerifyReceiptAuthorized validates a nektarr1.* token or 64-hex hash while strictly enforcing
// the caller's clearance level and Cedar read policy on the receipt, ontology rules, citations, and ABox negation facts.
func (s *Service) VerifyReceiptAuthorized(
	ctx context.Context,
	tokenOrHash string,
	maxBlockHeight int64,
	principal policy.Principal,
) (*ReceiptVerification, error) {
	if principal.ID == "" {
		principal = policy.Principal{Type: "Agent", ID: "verifier", Level: 0}
	}
	rec, rcp, out := s.loadAndCheckReceiptEnvelopeForPrincipal(ctx, tokenOrHash, principal)
	if rec == nil || rcp == nil {
		return out, nil
	}
	out.HistoricalMaxHeight = maxBlockHeight
	if rec.ShardSeq > 0 {
		if _, rvr, _, rpErr := s.proveWithMemo(ctx, ReceiptsShard, rec.ShardSeq, ownerPrincipal(), nil); rpErr == nil && rvr != nil {
			if rvr.OK && rvr.Settled {
				out.ReceiptAnchored = true
			} else if rvr.AncestryVerified || rvr.AnchorState == "broadcast" || rvr.Reason == "Unsettled" || rvr.Reason == "InsufficientDepth" {
				out.ReceiptBroadcast = true
			}
		}
	}
	if !s.verifyReceiptPolicyCommitment(ctx, rcp, out) {
		return out, nil
	}
	ruleHashesByRef, ok := s.verifyReceiptOntologyRules(ctx, rcp, maxBlockHeight, principal, out)
	if !ok {
		return out, nil
	}
	factPlaintextByRef := s.verifyReceiptCitationsAtHeight(ctx, rcp, maxBlockHeight, principal, out)
	if !s.verifyReceiptShardTransitions(rcp, out) {
		return out, nil
	}
	if !s.verifyReceiptDerivations(ctx, rcp, factPlaintextByRef, ruleHashesByRef, maxBlockHeight, principal, out) {
		return out, nil
	}
	if !s.verifyReceiptClaimsAndAnswer(ctx, rcp, factPlaintextByRef, principal, out) {
		return out, nil
	}
	finalizeReceiptVerificationVerdict(rcp, out)
	return out, nil
}

func finalizeReceiptVerificationVerdict(rcp *reasoning.Receipt, out *ReceiptVerification) {
	switch {
	case out.CitationsInvalid > 0:
		out.Verdict = "red"
		out.OK = false
		out.Reason = fmt.Sprintf("%d cited fragment(s) failed cryptographic SPV proof verification", out.CitationsInvalid)
	case out.CitationsMissing > 0:
		out.Verdict = "red"
		out.OK = false
		out.Reason = fmt.Sprintf("%d cited fragment(s) missing, forgotten, or not yet anchored at requested height", out.CitationsMissing)
	case out.CitationsContradicted > 0:
		out.Verdict = "red"
		out.OK = false
		out.Reason = fmt.Sprintf("%d cited fragment(s) have unresolved contradictions (§15)", out.CitationsContradicted)
	case out.CitationsSuperseded > 0:
		out.Verdict = "red"
		out.OK = false
		out.Reason = fmt.Sprintf("%d cited fragment(s) were superseded by a newer revision (§8/§15); use VerifyReceiptAtHeight for historical state", out.CitationsSuperseded)
	case out.CitationsUnavailable > 0:
		out.Verdict = "amber"
		out.OK = true
		out.Reason = fmt.Sprintf("header tracker unavailable while verifying %d cited fragment(s); retryable", out.CitationsUnavailable)
	case out.ZKVerified && out.CitationsChecked == 0:
		out.Verdict = "green"
		out.OK = true
		out.Reason = fmt.Sprintf("ZK private receipt verified (%s, %s)", out.ZKCircuitID, out.ZKTier)
	case rcp.GroundingTier == "quote-synthesis":
		out.Verdict = "amber"
		out.OK = true
		out.Reason = "receipt uses lexical quote synthesis without formal Mangle derivation or full verbatim span containment (§18)"
	case (len(rcp.RuleRefs) > 0 || len(rcp.Derivations) > 0) && !out.OntologyAnchored:
		out.Verdict = "amber"
		out.OK = true
		out.Reason = "cited fragments verified, but one or more cited ontology rules are not yet anchored on-chain"
	case out.CitationsChecked > 0 && out.CitationsMined == out.CitationsChecked:
		out.Verdict = "green"
		out.Finality = "block_settled"
		out.OK = true
		out.Reason = "all cited fragments SPV-verified against mined anchors"
	default:
		out.Verdict = "amber"
		out.OK = true
		out.Reason = "receipt valid locally; one or more cited fragments are not yet mined"
	}
	if out.OK && out.Finality == "" {
		switch {
		case out.Verdict == "green":
			out.Finality = "block_settled"
		case out.CitationsBroadcast > 0 || out.OntologyBroadcast || out.ReceiptBroadcast || out.CitationsMined > 0 || out.OntologyAnchored || out.ReceiptAnchored:
			out.Finality = "mempool_accepted"
			out.LatencyNote = "Anchor transaction is broadcast to the network; awaiting block confirmation."
		default:
			out.Finality = "local_signed"
			out.LatencyNote = "Locally signed only; awaiting 5-minute undo grace window and/or 20-second Hub Clock Anchoring batch (not yet settled on BSV)."
		}
	}
	if !out.OK && out.Finality == "" && strings.Contains(strings.ToLower(out.Reason), "pow") {
		out.Finality = "reorged_orphaned"
	}
}

// OnRevision traverses the full unbounded transitive cross-shard AORG descendant closure of (shard, seq)
// via SQLite aorg_edges, reconciles any invalidated receipts by appending signed withdrawal vertices into
// __receipts__, and returns all citing receipt hashes in the affected subgraph.
func (s *Service) OnRevision(ctx context.Context, shard string, seq int64) ([]string, error) {
	type coord struct {
		shard string
		seq   int64
	}
	startKey := fmt.Sprintf("%s#%d", shard, seq)
	visited := map[string]bool{startKey: true}
	queue := []coord{{shard: shard, seq: seq}}
	seenReceipts := make(map[string]bool)
	var out []string

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		rcps, err := s.db.CitingReceipts(cur.shard, cur.seq)
		if err != nil && cur.shard == shard && cur.seq == seq {
			return nil, err
		}
		for _, rh := range rcps {
			if !seenReceipts[rh] {
				seenReceipts[rh] = true
				out = append(out, rh)
			}
		}
		var curHDP string
		if f, fErr := s.db.GetFragment(cur.shard, cur.seq); fErr == nil {
			curHDP = f.HDP
		}
		if children, cErr := s.db.ListAORGChildren(cur.shard, cur.seq, curHDP); cErr == nil {
			for _, ch := range children {
				if IsSystemShard(ch.FromShard) {
					continue
				}
				k := fmt.Sprintf("%s#%d", ch.FromShard, ch.FromSeq)
				if !visited[k] {
					visited[k] = true
					queue = append(queue, coord{shard: ch.FromShard, seq: ch.FromSeq})
				}
			}
		}
	}
	if ctx != nil && len(out) > 0 {
		s.reconcileImpactedReceipts(ctx, shard, seq, out)
	}
	return out, nil
}

// ReconcileRevisedReceipts walks the full OnRevision closure for (shard, seq) and commits signed
// receipt:withdrawal vertices in __receipts__ for every receipt whose claims no longer ground at tip.
func (s *Service) ReconcileRevisedReceipts(ctx context.Context, shard string, seq int64) ([]string, error) { //nolint:contextcheck // defensive nil-ctx fallback
	if ctx == nil {
		ctx = context.Background()
	}
	return s.OnRevision(ctx, shard, seq)
}

func (s *Service) reconcileImpactedReceipts(ctx context.Context, shard string, seq int64, receiptHashes []string) {
	if s == nil || s.db == nil || s.port == nil {
		return
	}
	now := time.Now().Unix()
	authorPub := s.commitAuthorPubHex(ctx)
	for _, rh := range receiptHashes {
		kvKey := "rcpt_withdrawn:" + strings.ToLower(strings.TrimSpace(rh))
		var already bool
		if okKV, _ := s.db.GetJSON(kvKey, &already); okKV && already {
			continue
		}
		vr, err := s.VerifyReceipt(ctx, rh)
		if err != nil || vr == nil || vr.OK {
			continue
		}
		bodyJSON, bErr := core.CanonicalJSON(map[string]any{
			"kind":         "receipt_withdrawal",
			"receiptHash":  rh,
			"triggerShard": shard,
			"triggerSeq":   seq,
			"reason":       vr.Reason,
			"timestamp":    now,
		})
		if bErr != nil {
			continue
		}
		prov := core.Provenance{
			Source:      "receipt_withdrawal",
			Time:        now,
			ModelID:     s.modelID.Provider + "/" + s.modelID.Release,
			SignerPub:   authorPub,
			SignerEpoch: s.SignerEpochForPub(authorPub),
		}
		sigBytes, sErr := s.port.SignDigest(ctx, core.ProvenanceDigest(bodyJSON, prov))
		if sErr != nil {
			continue
		}
		prov.Signature = sigBytes
		provBytes := core.SerializeProvenance(prov)
		hdp := core.ComputeHDPV2(bodyJSON, prov)
		hdpHex := core.ToHex(hdp)
		mpe, mErr := buildCommittedFragmentMPE(fragmentMPESpec{
			shard:       ReceiptsShard,
			hdpHex:      hdpHex,
			prov:        prov,
			level:       0,
			class:       "receipt:withdrawal",
			dataHashHex: core.ToHex(core.SHA256(bodyJSON)),
		})
		if mErr != nil || mpe == nil {
			continue
		}
		leaf := core.ComputeLeaf(core.Fragment{
			Data:       bodyJSON,
			Provenance: prov,
			HDP:        hdp,
			MPERoot:    mpe.Root,
			Public:     true,
		})
		if _, _, aErr := s.db.AppendFragment(store.FragmentRecord{
			Shard:      ReceiptsShard,
			HDP:        hdpHex,
			Leaf:       core.ToHex(leaf),
			MPERoot:    mpe.RootHex,
			Data:       bodyJSON,
			Provenance: provBytes,
			Class:      "receipt:withdrawal",
			Public:     true,
			BatchN:     -1,
			LeafIndex:  -1,
			CreatedAt:  now,
		}); aErr == nil {
			_ = s.db.SetJSON(kvKey, true)
			s.notifyRemember(ReceiptsShard)
		}
	}
}
