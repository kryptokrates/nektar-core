package memengine

import (
	"context"
	"fmt"
	"github.com/kryptokrates/nektar-core/contracts"
	"github.com/kryptokrates/nektar-core/core"
	policy "github.com/kryptokrates/nektar-core/guard"
	reasoning "github.com/kryptokrates/nektar-core/receipt"
	"github.com/kryptokrates/nektar-core/store"
	"log"
	"strings"
	"time"
)

func (gf *groundingFetcher) verifyTransitiveAncestrySPV(ctx context.Context, root store.FragmentRecord) bool {
	visited := map[string]bool{fmt.Sprintf("%s#%d", root.Shard, root.Seq): true}
	rootRefines, rErr := gf.svc.loadFragmentRefines(root.Shard, root.Seq)
	if rErr != nil {
		gf.spvFailedRejected++
		return false
	}
	queue := append([]core.RefinementEdge(nil), rootRefines...)
	for steps := 0; len(queue) > 0 && steps < 64; steps++ {
		e := queue[0]
		queue = queue[1:]
		if (e.Kind != core.RefinementDerivedFrom && e.Kind != core.RefinementRefines) || e.TargetSeq <= 0 {
			continue
		}
		tShard := strings.TrimSpace(e.TargetShard)
		if tShard == "" {
			tShard = root.Shard
		}
		if IsSystemShard(tShard) {
			continue
		}
		key := fmt.Sprintf("%s#%d", tShard, e.TargetSeq)
		if visited[key] {
			continue
		}
		visited[key] = true
		anc, err := gf.svc.db.GetFragment(tShard, e.TargetSeq)
		if err != nil || anc.Forgotten || !verifyStoredFragmentLeaf(anc) {
			gf.spvFailedRejected++
			return false
		}
		if anc.BatchN < 0 {
			if gf.requireSettledSPV || !gf.allowUnanchoredDraft {
				gf.unanchoredRejected++
				return false
			}
		} else if !gf.verifySettledSPV(ctx, anc) {
			return false
		}
		parentRefines, pErr := gf.svc.loadFragmentRefines(tShard, anc.Seq)
		if pErr != nil {
			gf.spvFailedRejected++
			return false
		}
		for _, pe := range parentRefines {
			if pe.TargetShard == "" {
				pe.TargetShard = tShard
			}
			queue = append(queue, pe)
		}
	}
	return true
}

func (gf *groundingFetcher) verifySettledSPV(ctx context.Context, r store.FragmentRecord) bool {
	if r.BatchN < 0 {
		return false
	}
	spvCtx := ctx
	var cancel context.CancelFunc
	if !gf.requireSettledSPV {
		spvCtx, cancel = context.WithTimeout(ctx, 600*time.Millisecond)
		defer cancel()
	}
	bk := recallBatchKey{shard: r.Shard, n: r.BatchN}
	_, vr, nextMemo, pErr := gf.svc.proveWithMemo(spvCtx, r.Shard, r.Seq, ownerPrincipal(), gf.spvMemos[bk])
	if nextMemo != nil {
		gf.spvMemos[bk] = nextMemo
	}
	if pErr != nil || vr == nil {
		gf.spvFailedRejected++
		return false
	}
	if vr.OK {
		if gf.requireSettledSPV && !vr.Settled {
			gf.unsettledRejected++
			return false
		}
		return true
	}
	if vr.Reason == "Unsettled" || vr.Reason == "InsufficientDepth" || vr.Reason == "TrackerUnavailable" {
		// On live networks, a freshly broadcast 0-conf anchor or airplane-mode local anchor with
		// cryptographically verified SPV ancestry (Leaf -> R_n -> NektarAnchor -> funded BEEF)
		// is eligible for default grounding (VerifyReceipt reports amber until mined/online);
		// callers requiring mined finality set RequireSettledSPV: true.
		if !gf.requireSettledSPV && (vr.AncestryVerified || gf.allowUnanchoredDraft) {
			return true
		}
		gf.unsettledRejected++
		return false
	}
	gf.spvFailedRejected++
	return false
}

func (gf *groundingFetcher) diagnoseUngrounded() (status, reason string) {
	switch {
	case gf.unsettledRejected > 0:
		return "unsettled_anchor_pending_block", "cited anchor is broadcast (0-conf) and awaiting its first mined block for settled SPV"
	case gf.unanchoredRejected > 0:
		return "unanchored_draft", "cited fragment is not yet anchored on-chain"
	case gf.spvFailedRejected > 0:
		return "spv_verification_failed", "cited fragment failed SPV anchor verification"
	case gf.authzRejected > 0:
		return "unauthorized_citation", "caller is not authorized to read cited fragment"
	default:
		return "no_grounded_claims", "no claims could be grounded against verified memory fragments"
	}
}

func (s *Service) autoAnchorCitedShards(ctx context.Context, claims []reasoning.Claim) {
	if s.port == nil {
		return
	}
	seen := make(map[string]bool)
	for _, cl := range claims {
		for _, ref := range cl.Cites {
			sh := strings.TrimSpace(ref.Shard)
			if sh == "" || seen[sh] {
				continue
			}
			seen[sh] = true
			if unanc, err := s.db.ListUnanchored(sh); err == nil && len(unanc) > 0 {
				if _, aErr := s.AnchorShard(ctx, sh); aErr != nil {
					log.Printf("memory: auto-anchor cited shard %s: %v", sh, aErr)
				}
			}
		}
	}
}

func (s *Service) autoAnchorLawShards(ctx context.Context, ruleRefs []reasoning.FragmentRef) {
	if s.port == nil || s.db == nil {
		return
	}
	shards := []string{PoliciesShard}
	seen := map[string]bool{PoliciesShard: true}
	for _, rr := range ruleRefs {
		if rr.Shard != "" && !seen[rr.Shard] {
			seen[rr.Shard] = true
			shards = append(shards, rr.Shard)
		}
	}
	for _, sh := range shards {
		if unanc, err := s.db.ListUnanchored(sh); err == nil && len(unanc) > 0 {
			if _, aErr := s.AnchorShard(ctx, sh); aErr != nil {
				log.Printf("memory: auto-anchor law shard %s: %v", sh, aErr)
			}
		}
	}
}

func classifyReceiptGroundingTier(report *reasoning.GroundingReport) string {
	if report == nil {
		return "mangle+quote"
	}
	hasSynth := false
	hasQuote := false
	hasEntailed := len(report.Derivations) > 0
	for _, gc := range report.Claims {
		if !gc.Grounded {
			continue
		}
		switch gc.Reason {
		case "grounded:quote-backed":
			hasSynth = true
		case "grounded:quote":
			hasQuote = true
		case "grounded:entailed":
			hasEntailed = true
		}
	}
	switch {
	case hasSynth:
		return "quote-synthesis"
	case hasEntailed && hasQuote:
		return "mangle+proof+quote"
	case hasEntailed:
		return "formal+proof"
	default:
		return "exact+quote"
	}
}

// GroundedAnswer verifies claims against authorized, cryptographically verified fragments,
// evaluates committed __ontology__ Mangle rules with proof-carrying derivations, strips ungrounded claims,
// commits the receipt to __receipts__, and returns the nektarr1.* receipt footer.
func (s *Service) GroundedAnswer(ctx context.Context, in GroundedAnswerInput) (*GroundedAnswerResult, error) {
	if in.ValidateCitation != nil {
		for _, cl := range in.Claims {
			for _, ref := range cl.Cites {
				if err := in.ValidateCitation(ref.BaseRef()); err != nil {
					return nil, err
				}
			}
			for _, q := range cl.Quotes {
				if err := in.ValidateCitation(reasoning.FragmentRef{Shard: q.Shard, Seq: q.Seq}); err != nil {
					return nil, err
				}
			}
		}
	}
	principal := in.Principal
	if principal.ID == "" {
		// Never silently elevate zero-value Principal{} to Vault (80/100): cap at Context (25).
		principal = policy.Principal{Type: "Agent", ID: "default-agent", Level: DefaultPrivateNoteLevel}
	}
	callerPub := in.CallerPub
	if callerPub == "" && !in.DisallowBorg {
		callerPub = s.port.IdentityPubHex()
	}

	h := s.currentHooks()
	s.mu.RLock()
	polText := s.policyText
	cedarHash := ""
	if s.policyCommit != nil {
		cedarHash = s.policyCommit.Hash
	}
	var polRef *reasoning.FragmentRef
	if s.policyRef != nil {
		cp := *s.policyRef
		polRef = &cp
	}
	ontHead := s.ontologyHead
	s.mu.RUnlock()
	dagRoot := ""
	if h.PolicyDAGRoot != nil {
		dagRoot = h.PolicyDAGRoot()
	}
	polCommitHash := ComputeJointPolicyHash(cedarHash, dagRoot)
	committedRules := s.CommittedRules()

	if in.AutoAnchor && !in.RequireSettledSPV {
		s.autoAnchorCitedShards(ctx, in.Claims)
	}
	committedRules = filterRulesForPrincipal(committedRules, principal)

	gf := &groundingFetcher{
		svc:       s,
		polText:   polText,
		principal: principal,
		openOpts: openPlaintextOpts{
			principal:       principal,
			callerPub:       callerPub,
			keyRing:         in.KeyRing,
			disallowBorg:    in.DisallowBorg,
			disallowPrivate: in.DisallowPrivate,
		},
		requireSettledSPV:    in.RequireSettledSPV,
		allowUnanchoredDraft: in.AllowUnanchoredDraft,
		atCommit:             strings.TrimSpace(in.AtCommit),
		atCommits:            in.AtCommits,
		restrictAtCommits:    in.RestrictAtCommits || len(in.AtCommits) > 0,
		spvMemos:             make(map[recallBatchKey]*contracts.AnchorBatchMemo),
		supCache:             make(map[string]map[int64]int64),
		fetchedTexts:         make(map[reasoning.FragmentRef]string),
	}
	detailedFetch := func(ref reasoning.FragmentRef) (bool, string, string) {
		return gf.fetch(ctx, ref)
	}

	mode := in.Mode
	if in.StrictFormalGrounding {
		mode = "strict"
	}
	report, err := reasoning.GroundWithProofsAndEntailer(in.Claims, detailedFetch, mode, committedRules, h.Entail)
	if err != nil {
		return nil, err
	}

	parts, refs, ruleRefs := collectGroundedClaimOutputs(report)
	if len(refs) > 1 {
		if cErr := s.checkJointCitationConsistency(refs, gf.fetchedTexts, committedRules); cErr != nil {
			return nil, cErr
		}
	}
	// Honesty rule: if nothing grounded, never emit a receipt footer!
	if len(parts) == 0 {
		status, reason := gf.diagnoseUngrounded()
		return &GroundedAnswerResult{
			Answer:           "",
			Ungrounded:       true,
			ReceiptStatus:    status,
			UngroundedReason: reason,
			Report:           report,
			TruthNote:        reasoning.TruthNote,
		}, nil
	}
	if in.AutoAnchor && s.port != nil {
		s.autoAnchorLawShards(ctx, ruleRefs)
	}

	tier := classifyReceiptGroundingTier(report)
	answer := strings.Join(parts, " ")
	rcp := reasoning.Receipt{
		Answer:              answer,
		FragmentRefs:        refs,
		CheckResult:         "verified",
		ModelID:             s.modelID,
		Timestamp:           time.Now().Unix(),
		ConsensusTime:       gf.maxConsensusTime,
		GroundingReportHash: report.ReportHash,
		GroundingTier:       tier,
		PolicyCommitHash:    polCommitHash,
		PolicyRef:           polRef,
		OntologyCommitHash:  ontHead,
		RuleRefs:            ruleRefs,
		Derivations:         report.Derivations,
		GroundedClaims:      report.Kept,
		PrivateCitations:    gf.hasPrivateCite,
		TruthNote:           reasoning.TruthNote,
		Delegations:         in.Delegations,
		Payment:             in.Payment,
		HistoricalCommits:   gf.resolvedHistoricalCommits(refs),
		SweepCoverage:       in.SweepCoverage,
	}
	if h.RecordGroundedDecision != nil {
		if decHash := h.RecordGroundedDecision(ctx, &rcp, refs, in.AutoAnchor); decHash != "" {
			rcp.DecisionHash = decHash
		}
	}
	rcpHash, tok, anchorTxID, err := s.signAndCommitReceipt(ctx, &rcp, refs, in.AutoAnchor, in.QuorumSign)
	if err != nil {
		return nil, err
	}
	s.emitGroundedTransitions(ctx, refs, rcpHash)

	verifyURL := formatVerifyURL(s.verifyBaseURL, tok)
	footer := fmt.Sprintf("receipt: %s\nverify: %s", tok, verifyURL)

	derivedVertex, dErr := s.maybePersistGroundedDerivedVertex(ctx, in, rcp.FragmentRefs, tok, callerPub, principal)
	if dErr != nil {
		return nil, dErr
	}

	return &GroundedAnswerResult{
		Answer:        answer,
		Ungrounded:    false,
		ReceiptStatus: "ok",
		ReceiptHash:   rcpHash,
		ReceiptToken:  tok,
		VerifyURL:     verifyURL,
		Footer:        footer,
		Report:        report,
		Receipt:       &rcp,
		AnchorTxID:    anchorTxID,
		TruthNote:     reasoning.TruthNote,
		DerivedVertex: derivedVertex,
		SweepCoverage: in.SweepCoverage,
	}, nil
}

func resolveDefaultDerivedMemory(explicit string, refs []reasoning.FragmentRef) string {
	if target := strings.TrimSpace(explicit); target != "" {
		return target
	}
	target := ""
	for _, ref := range refs {
		if IsSystemShard(ref.Shard) || IsPrivilegedSchemaShard(ref.Shard) {
			continue
		}
		if target == "" {
			target = ref.Shard
		} else if target != ref.Shard {
			return "default"
		}
	}
	if target == "" {
		return "default"
	}
	return target
}

func (s *Service) maybePersistGroundedDerivedVertex(
	ctx context.Context,
	in GroundedAnswerInput,
	refs []reasoning.FragmentRef,
	tok, callerPub string,
	principal policy.Principal,
) (*RememberResult, error) {
	if !in.PersistDerived && strings.TrimSpace(in.DerivedMemory) == "" {
		return nil, nil
	}
	targetMem := resolveDefaultDerivedMemory(in.DerivedMemory, refs)
	derivedPath := strings.TrimSpace(in.DerivedPath)
	if derivedPath == "" {
		shortH, _ := reasoning.ParseReceiptToken(tok)
		if len(shortH) > 12 {
			shortH = shortH[:12]
		}
		derivedPath = fmt.Sprintf("derived/%s.md", shortH)
	}
	remRes, remErr := s.Remember(ctx, RememberInput{
		Shard:       targetMem,
		Branch:      in.DerivedBranch,
		Path:        derivedPath,
		FromReceipt: tok,
		Public:      in.DerivedPublic,
		AutoAnchor:  in.AutoAnchor,
		CallerPub:   callerPub,
		Principal:   &principal,
	})
	if remErr != nil {
		return nil, fmt.Errorf("memory: persist derived AORG vertex: %w", remErr)
	}
	return remRes, nil
}

func formatVerifyURL(base, tok string) string {
	if strings.HasSuffix(base, "#") {
		return base + tok
	}
	return strings.TrimRight(base, "/") + "/" + tok
}
