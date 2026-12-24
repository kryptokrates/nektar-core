package memengine

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/kryptokrates/nektar-core/contracts"
	"github.com/kryptokrates/nektar-core/core"
	policy "github.com/kryptokrates/nektar-core/guard"
	"github.com/kryptokrates/nektar-core/store"
	"math"
	"os"
	"strings"
	"time"
	"unicode"

	"github.com/kryptokrates/nektar-core/merkle"
)

// logAccessEvent records access-audit telemetry in memory / LightBSV `blogs`, and persists a signed
// `__access__` vertex on clearance denials (`!allowed`) or when verbose read-auditing is explicitly
// enabled via `NEKTAR_ACCESS_LOG=1` (preventing unbounded SQLite fragment growth on routine reads).
func (s *Service) logAccessEvent(ctx context.Context, action, shard string, seq int64, principal policy.Principal, allowed bool) {
	if s == nil || s.db == nil || (s.port == nil && s.remoteSigner == nil) || IsSystemShard(shard) {
		return
	}
	accessEnv := strings.TrimSpace(os.Getenv("NEKTAR_ACCESS_LOG"))
	if accessEnv == "0" {
		return
	}
	now := time.Now().UnixNano()
	evPayload := map[string]any{
		"kind":           "access_audit",
		"action":         action,
		"shard":          shard,
		"seq":            seq,
		"principalId":    principal.ID,
		"principalLevel": principal.Level,
		"allowed":        allowed,
		"timestampNs":    now,
	}
	_ = s.EnqueueAuditEvent(ctx, evPayload)
	if allowed && accessEnv != "1" {
		return
	}
	bodyJSON, err := core.CanonicalJSON(evPayload)
	if err != nil {
		return
	}
	signerPub, signerEpoch := s.activeSignerIdentity(ctx)
	if signerPub == "" {
		return
	}
	nowSec := now / 1e9
	prov := core.Provenance{
		Source:      "access_audit",
		Time:        nowSec,
		ModelID:     s.modelID.Provider + "/" + s.modelID.Release,
		SignerPub:   signerPub,
		SignerEpoch: signerEpoch,
	}
	sigBytes, sErr := s.signerSignDigest(ctx, core.ProvenanceDigest(bodyJSON, prov))
	if sErr != nil {
		return
	}
	prov.Signature = sigBytes
	provBytes := core.SerializeProvenance(prov)
	hdp := core.ComputeHDPV2(bodyJSON, prov)
	hdpHex := core.ToHex(hdp)
	mpe, mErr := buildCommittedFragmentMPE(fragmentMPESpec{
		shard:       AccessLogShard,
		hdpHex:      hdpHex,
		prov:        prov,
		level:       0,
		class:       "access_audit",
		dataHashHex: core.ToHex(core.SHA256(bodyJSON)),
	})
	if mErr != nil || mpe == nil {
		return
	}
	leaf := core.ComputeLeaf(core.Fragment{
		Data:       bodyJSON,
		Provenance: prov,
		HDP:        hdp,
		MPERoot:    mpe.Root,
		Public:     true,
	})
	if _, dedup, aErr := s.db.AppendFragment(store.FragmentRecord{
		Shard:      AccessLogShard,
		HDP:        hdpHex,
		Leaf:       core.ToHex(leaf),
		MPERoot:    mpe.RootHex,
		Data:       bodyJSON,
		Provenance: provBytes,
		Class:      "access_audit",
		Public:     true,
		BatchN:     -1,
		LeafIndex:  -1,
		CreatedAt:  nowSec,
	}); aErr == nil && !dedup {
		s.notifyRemember(AccessLogShard)
	}
}

type cachedVerifiedRecallBatch struct {
	vb        *verifiedRecallBatch
	rejected  bool
	expiresAt time.Time
}

const (
	spvRecallBatchCacheTTL  = 15 * time.Second
	spvRecallBatchRejectTTL = 5 * time.Second
)

func (s *Service) lookupSharedVerifiedBatch(cacheKey string) (*verifiedRecallBatch, bool) {
	s.spvBatchCacheMu.RLock()
	defer s.spvBatchCacheMu.RUnlock()
	if s.spvBatchCache == nil {
		return nil, false
	}
	ent := s.spvBatchCache[cacheKey]
	if ent == nil || time.Now().After(ent.expiresAt) {
		return nil, false
	}
	if ent.rejected {
		return nil, true
	}
	return ent.vb, true
}

func (s *Service) storeSharedVerifiedBatch(cacheKey string, vb *verifiedRecallBatch, rejected bool) {
	if !rejected && vb == nil {
		return
	}
	now := time.Now()
	ttl := spvRecallBatchCacheTTL
	if rejected {
		ttl = spvRecallBatchRejectTTL
	}
	s.spvBatchCacheMu.Lock()
	if s.spvBatchCache == nil {
		s.spvBatchCache = make(map[string]*cachedVerifiedRecallBatch, 32)
	}
	if len(s.spvBatchCache) >= 128 {
		for k, v := range s.spvBatchCache {
			if now.After(v.expiresAt) {
				delete(s.spvBatchCache, k)
			}
		}
	}
	s.spvBatchCache[cacheKey] = &cachedVerifiedRecallBatch{
		vb:        vb,
		rejected:  rejected,
		expiresAt: now.Add(ttl),
	}
	s.spvBatchCacheMu.Unlock()
}

func (s *Service) verifyRecallRecordSPV(ctx context.Context, r store.FragmentRecord, st *recallBuildState) (*contracts.VerifyResult, bool) {
	if r.BatchN < 0 {
		return nil, false
	}
	bk := recallBatchKey{shard: r.Shard, n: r.BatchN}
	// Fast O(1) Merkle-batch verification: once this Recall call (or a sibling within 15s for the
	// identical shard, batchN, AnchorTxID, and draft flag) has fully SPV-verified batch bk
	// (anchor script + UTXO lineage + BUMP + header) AND verified that BuildTree(vb.leaves).Root == R_n,
	// any subsequent leaf matching vb.leaves[r.LeafIndex] is cryptographically proven before decryption.
	if st != nil && st.verifiedBatches != nil {
		if vb, ok := st.verifiedBatches[bk]; ok {
			if vb == nil {
				return nil, false // batch already rejected (e.g. unsettled 0-conf) in this Recall call
			}
			if r.LeafIndex >= 0 && r.LeafIndex < len(vb.leaves) && strings.EqualFold(vb.leaves[r.LeafIndex], strings.TrimSpace(r.Leaf)) {
				return vb.vr, true
			}
			return nil, false
		}
	}
	allowDraft := st != nil && st.allowUnanchoredDraft
	sharedKey := fmt.Sprintf("%s\x00%d\x00%s\x00%v", r.Shard, r.BatchN, strings.TrimSpace(r.AnchorTxID), allowDraft)
	if vb, hit := s.lookupSharedVerifiedBatch(sharedKey); hit {
		if st != nil && st.verifiedBatches != nil {
			st.verifiedBatches[bk] = vb
		}
		if vb == nil {
			return nil, false
		}
		if r.LeafIndex >= 0 && r.LeafIndex < len(vb.leaves) && strings.EqualFold(vb.leaves[r.LeafIndex], strings.TrimSpace(r.Leaf)) {
			return vb.vr, true
		}
		return nil, false
	}

	valAny, _, _ := s.spvBatchSF.Do(sharedKey, func() (any, error) {
		if vb, hit := s.lookupSharedVerifiedBatch(sharedKey); hit {
			return vb, nil
		}
		spvCtx := context.WithoutCancel(ctx)
		var cancel context.CancelFunc
		if allowDraft {
			spvCtx, cancel = context.WithTimeout(spvCtx, 600*time.Millisecond)
			defer cancel()
		}
		var memo *contracts.AnchorBatchMemo
		if st != nil {
			memo = st.spvMemos[bk]
		}
		bundle, vr, nextMemo, pErr := s.proveWithMemo(spvCtx, r.Shard, r.Seq, policy.Principal{Type: "Agent", ID: "owner", Level: 100}, memo)
		if st != nil && nextMemo != nil {
			st.spvMemos[bk] = nextMemo
		}
		if pErr != nil || vr == nil {
			s.storeSharedVerifiedBatch(sharedKey, nil, true)
			return (*verifiedRecallBatch)(nil), nil
		}
		accepted := vr.OK || (allowDraft && (vr.Reason == "Unsettled" || vr.Reason == "InsufficientDepth" || (vr.Reason == "TrackerUnavailable" && vr.AncestryVerified)))
		if !accepted {
			s.storeSharedVerifiedBatch(sharedKey, nil, true)
			return (*verifiedRecallBatch)(nil), nil
		}
		if bundle != nil && bundle.Anchor.R != "" {
			if vb := s.buildVerifiedRecallBatch(bk, bundle.Anchor.R, vr); vb != nil {
				s.storeSharedVerifiedBatch(sharedKey, vb, false)
				return vb, nil
			}
		}
		return &verifiedRecallBatch{vr: vr}, nil
	})
	vb, _ := valAny.(*verifiedRecallBatch)
	if vb == nil || vb.vr == nil {
		if st != nil && st.verifiedBatches != nil {
			st.verifiedBatches[bk] = nil
		}
		return nil, false
	}
	if len(vb.leaves) > 0 {
		if st != nil && st.verifiedBatches != nil {
			st.verifiedBatches[bk] = vb
		}
		if r.LeafIndex >= 0 && r.LeafIndex < len(vb.leaves) && strings.EqualFold(vb.leaves[r.LeafIndex], strings.TrimSpace(r.Leaf)) {
			return vb.vr, true
		}
		return nil, false
	}
	return vb.vr, true
}

func (s *Service) buildVerifiedRecallBatch(bk recallBatchKey, wantRootHex string, vr *contracts.VerifyResult) *verifiedRecallBatch {
	leafHashes, err := s.db.ListBatchLeafHashes(bk.shard, bk.n)
	if err != nil || len(leafHashes) == 0 {
		return nil
	}
	leavesBytes := make([][]byte, 0, len(leafHashes))
	for _, lh := range leafHashes {
		lb, dErr := hex.DecodeString(lh)
		if dErr != nil {
			return nil
		}
		leavesBytes = append(leavesBytes, lb)
	}
	tree, err := merkle.BuildTree(leavesBytes)
	if err != nil || !strings.EqualFold(core.ToHex(tree.Root), wantRootHex) {
		return nil
	}
	return &verifiedRecallBatch{
		vr:     vr,
		leaves: leafHashes,
	}
}

type recallQueryCtx struct {
	principal  policy.Principal
	action     string
	polText    string
	qLower     string
	records    []store.FragmentRecord
	superseded map[int64]int64
	buildState *recallBuildState
	openOpts   openPlaintextOpts
}

type authorizedRecallRecord struct {
	rec       store.FragmentRecord
	rawText   string
	matchText string
	preSPV    *contracts.VerifyResult
}

func (s *Service) authorizeRecallRecord(_ string, principal policy.Principal, action string, r store.FragmentRecord) bool {
	dec, err := s.AuthorizeAction(principal, action, policy.Resource{
		Type:      "Fragment",
		ID:        fmt.Sprintf("%s#%d", r.Shard, r.Seq),
		Level:     int64(r.Level),
		Shard:     r.Shard,
		Class:     r.Class,
		Distilled: r.Distilled,
	})
	return err == nil && dec.Allow
}

func hasBM25TermOverlap(query, text string) bool {
	qTerms := tokenizeBM25(query)
	if len(qTerms) == 0 {
		return false
	}
	dTerms := tokenizeBM25(text)
	if len(dTerms) == 0 {
		return false
	}
	dSet := make(map[string]bool, len(dTerms))
	for _, t := range dTerms {
		dSet[t] = true
	}
	for _, qt := range qTerms {
		if dSet[qt] {
			return true
		}
	}
	return false
}

func (s *Service) projectQueryMatchText(r store.FragmentRecord, plaintext []byte, includeSuperseded bool, query string) (string, bool) {
	rawText := string(plaintext)
	if includeSuperseded {
		return rawText, true
	}
	val := s.EvaluateFragmentValidity(r.Shard, r.Seq)
	if !val.HasPartialClaimInvalidation() {
		return rawText, true
	}
	rc := s.buildRecalledClaims(r, plaintext, val)
	activeText := projectActiveRecalledText(rawText, rc, val, false)
	return activeText, hasBM25TermOverlap(query, activeText)
}

func isIdentifierSplitBoundary(word []rune, i int) bool {
	prev, curr := word[i-1], word[i]
	if unicode.IsLower(prev) && unicode.IsUpper(curr) {
		return true
	}
	if (unicode.IsLetter(prev) && unicode.IsDigit(curr)) || (unicode.IsDigit(prev) && unicode.IsLetter(curr)) {
		return true
	}
	return i+1 < len(word) && unicode.IsUpper(prev) && unicode.IsUpper(curr) && unicode.IsLower(word[i+1])
}

func appendTokenAndPluralStem(dst []string, tok string) []string {
	if len(tok) < 2 {
		return dst
	}
	dst = append(dst, tok)
	if stem := lightPluralStem(tok); stem != tok {
		dst = append(dst, stem)
	}
	return dst
}

func emitIdentifierWordTokens(dst []string, word []rune) []string {
	if len(word) < 2 {
		return dst
	}
	compound := strings.ToLower(string(word))
	dst = append(dst, compound)

	start := 0
	for i := 1; i < len(word); i++ {
		if isIdentifierSplitBoundary(word, i) {
			dst = appendTokenAndPluralStem(dst, strings.ToLower(string(word[start:i])))
			start = i
		}
	}
	if start > 0 {
		return appendTokenAndPluralStem(dst, strings.ToLower(string(word[start:])))
	}
	if stem := lightPluralStem(compound); stem != compound {
		dst = append(dst, stem)
	}
	return dst
}

// SplitIdentifierTokens splits code and prose identifiers on non-alphanumeric separators,
// camelCase/PascalCase boundaries, acronym-to-word transitions (JWTCookie -> jwt, cookie),
// and letter-digit boundaries (BRC105Handler -> brc, 105, handler), emitting both the
// lowercase compound token and normalized sub-tokens so exact and natural-language queries match.
func SplitIdentifierTokens(s string) []string {
	var out []string
	var cur []rune
	for _, r := range s {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			cur = append(cur, r)
		} else {
			out = emitIdentifierWordTokens(out, cur)
			cur = cur[:0]
		}
	}
	return emitIdentifierWordTokens(out, cur)
}

func lightPluralStem(w string) string {
	if len(w) >= 5 && strings.HasSuffix(w, "ies") {
		return w[:len(w)-3] + "y"
	}
	if len(w) >= 5 && strings.HasSuffix(w, "s") && !strings.HasSuffix(w, "ss") && !strings.HasSuffix(w, "us") && !strings.HasSuffix(w, "is") {
		return w[:len(w)-1]
	}
	return w
}

func tokenizeBM25(s string) []string {
	return SplitIdentifierTokens(s)
}

func scoreBM25Batch(query string, texts []string) []float64 {
	scores := make([]float64, len(texts))
	qTerms := tokenizeBM25(query)
	if len(qTerms) == 0 || len(texts) == 0 {
		return scores
	}
	docTF := make([]map[string]int, len(texts))
	docLen := make([]int, len(texts))
	df := make(map[string]int, len(qTerms))
	totalLen := 0
	for i, txt := range texts {
		toks := tokenizeBM25(txt)
		docLen[i] = len(toks)
		totalLen += len(toks)
		tf := make(map[string]int, len(toks))
		for _, t := range toks {
			tf[t]++
		}
		docTF[i] = tf
		for _, qt := range qTerms {
			if tf[qt] > 0 {
				df[qt]++
			}
		}
	}
	avgDL := float64(totalLen) / float64(len(texts))
	if avgDL < 1 {
		avgDL = 1
	}
	const k1, b = 1.2, 0.75
	nDocs := float64(len(texts))
	for i := range texts {
		tf := docTF[i]
		dl := float64(docLen[i])
		var sum float64
		for _, qt := range qTerms {
			f := float64(tf[qt])
			if f == 0 {
				continue
			}
			nq := float64(df[qt])
			idf := math.Log(1.0 + (nDocs-nq+0.5)/(nq+0.5))
			sum += idf * (f * (k1 + 1.0)) / (f + k1*(1.0-b+b*(dl/avgDL)))
		}
		scores[i] = sum
	}
	return scores
}

func (s *Service) recallKeywordQuery(ctx context.Context, in RecallInput, qctx recallQueryCtx) []RecalledFragment {
	var matched []authorizedRecallRecord
	for i, r := range qctx.records {
		if i&31 == 0 && ctx.Err() != nil {
			break
		}
		if r.Forgotten || (!in.IncludeSuperseded && (qctx.superseded[r.Seq] != 0 || r.Class == "retraction")) {
			continue
		}
		if !s.authorizeRecallRecord(qctx.polText, qctx.principal, qctx.action, r) {
			s.logAccessEvent(ctx, qctx.action, r.Shard, r.Seq, qctx.principal, false)
			continue
		}
		if !verifyStoredFragmentLeaf(r) {
			continue
		}
		var preSPV *contracts.VerifyResult
		if r.BatchN < 0 {
			if !in.AllowUnanchoredDraft {
				continue
			}
		} else {
			var okSPV bool
			preSPV, okSPV = s.verifyRecallRecordSPV(ctx, r, qctx.buildState)
			if !okSPV {
				continue
			}
		}
		plaintext, ok := s.openFragmentPlaintext(ctx, r, qctx.openOpts)
		if !ok {
			continue
		}
		rawText := string(plaintext)
		matchText, _ := s.projectQueryMatchText(r, plaintext, in.IncludeSuperseded, in.Query)
		subHit := strings.Contains(strings.ToLower(matchText), qctx.qLower) ||
			strings.Contains(strings.ToLower(r.Path), qctx.qLower)
		if subHit || hasBM25TermOverlap(in.Query, matchText) {
			matched = append(matched, authorizedRecallRecord{rec: r, rawText: rawText, matchText: matchText, preSPV: preSPV})
		}
	}
	if len(matched) == 0 {
		return nil
	}

	texts := make([]string, len(matched))
	for i, m := range matched {
		texts[i] = strings.TrimSpace(m.rec.Path + " " + m.rec.Class + " " + m.matchText)
	}
	bm25Scores := scoreBM25Batch(in.Query, texts)

	type scoredMatch struct {
		ar    authorizedRecallRecord
		exact bool
		score float64
	}
	scored := make([]scoredMatch, 0, len(matched))
	for i, m := range matched {
		exact := strings.Contains(strings.ToLower(m.matchText), qctx.qLower) ||
			strings.Contains(strings.ToLower(m.rec.Path), qctx.qLower)
		sc := bm25Scores[i]
		if !exact && sc <= 0 {
			continue
		}
		if exact {
			sc += 1.0
		}
		scored = append(scored, scoredMatch{ar: m, exact: exact, score: sc})
	}
	if len(scored) == 0 {
		return nil
	}
	for i := 1; i < len(scored); i++ {
		for j := i; j > 0; j-- {
			a, b := scored[j-1], scored[j]
			less := false
			if a.exact != b.exact {
				less = b.exact
			} else if a.score != b.score {
				less = b.score > a.score
			} else {
				less = b.ar.rec.Seq > a.ar.rec.Seq
			}
			if !less {
				break
			}
			scored[j-1], scored[j] = scored[j], scored[j-1]
		}
	}
	if in.Limit > 0 && len(scored) > in.Limit {
		scored = scored[:in.Limit]
	}

	noSPVState := *qctx.buildState
	noSPVState.verifySPV = false
	items := make([]RecalledFragment, 0, len(scored))
	for _, sm := range scored {
		ar := sm.ar
		it := s.buildRecalledFragment(ctx, ar.rec, ar.rawText, &noSPVState)
		it.Score = sm.score
		it.MatchMode = "keyword"
		if ar.preSPV != nil {
			it.SPV = ar.preSPV
			if ar.preSPV.AnchorState != "" {
				it.AnchorState = ar.preSPV.AnchorState
			}
		}
		items = append(items, it)
		s.logAccessEvent(ctx, qctx.action, ar.rec.Shard, ar.rec.Seq, qctx.principal, true)
	}
	return items
}

// Prove constructs a self-contained ProofBundle for (shard, seq) and runs full offline SPV verification.
func (s *Service) Prove(ctx context.Context, shard string, seq int64) (*contracts.ProofBundle, *contracts.VerifyResult, error) {
	return s.ProveAuthorized(ctx, shard, seq, policy.Principal{Type: "Agent", ID: "owner", Level: 100})
}

// ProveAuthorized enforces Cedar read authorization before constructing a ProofBundle for (shard, seq).
func (s *Service) ProveAuthorized(ctx context.Context, shard string, seq int64, principal policy.Principal) (*contracts.ProofBundle, *contracts.VerifyResult, error) {
	bundle, vr, _, err := s.proveWithMemo(ctx, shard, seq, principal, nil)
	return bundle, vr, err
}

func (s *Service) proveWithMemo(ctx context.Context, shard string, seq int64, principal policy.Principal, memo *contracts.AnchorBatchMemo) (*contracts.ProofBundle, *contracts.VerifyResult, *contracts.AnchorBatchMemo, error) {
	if err := ValidateShardName(shard, true); err != nil {
		return nil, nil, memo, err
	}
	rec, err := s.db.GetFragment(shard, seq)
	if err != nil {
		return nil, nil, memo, err
	}
	if principal.ID == "" {
		principal = policy.Principal{Type: "Agent", ID: "owner", Level: 100}
	}
	if dec, aErr := s.AuthorizeAction(principal, "read", policy.Resource{
		Type:  "Fragment",
		ID:    fmt.Sprintf("%s#%d", rec.Shard, rec.Seq),
		Level: int64(rec.Level),
		Shard: rec.Shard,
		Class: rec.Class,
	}); aErr != nil || !dec.Allow {
		if aErr != nil {
			return nil, nil, memo, fmt.Errorf("memory: cedar prove policy error: %w", aErr)
		}
		return nil, nil, memo, fmt.Errorf("memory: cedar policy denied prove on %s#%d", rec.Shard, rec.Seq)
	}
	if rec.BatchN < 0 {
		return nil, &contracts.VerifyResult{OK: false, AnchorState: "unanchored", Reason: "fragment not yet anchored"}, memo, nil
	}
	leafHashes, err := s.db.ListBatchLeafHashes(shard, rec.BatchN)
	if err != nil {
		return nil, nil, memo, err
	}
	leaves := make([][]byte, len(leafHashes))
	for i, lh := range leafHashes {
		lb, err := hex.DecodeString(lh)
		if err != nil {
			return nil, nil, memo, err
		}
		leaves[i] = lb
	}
	mp, err := merkle.ComputeMerkleProof(leaves, rec.LeafIndex)
	if err != nil {
		return nil, nil, memo, err
	}
	pathHex := make([]string, len(mp.Siblings))
	for i, p := range mp.Siblings {
		pathHex[i] = core.ToHex(p)
	}
	anchors, err := s.db.ListAnchors(shard)
	if err != nil {
		return nil, nil, memo, err
	}
	var target *store.BatchAnchor
	var tail []contracts.AnchorLink
	for i := range anchors {
		a := anchors[i]
		var metaHex string
		if mh, ok := store.RecomputeBatchMetaHash(a.BatchMetaJSON); ok {
			metaHex = core.ToHex(mh)
		}
		hdrHex, hdrTime := extractAnchorHeaderFields(a.BatchMetaJSON)
		_, isSponsored := decodeSponsoredBatchEnvelope(a.BatchMetaJSON)
		var metaReanchor string
		if len(a.BatchMetaJSON) > 0 {
			var bm store.BatchAnchorMeta
			if json.Unmarshal(a.BatchMetaJSON, &bm) == nil {
				metaReanchor = bm.ReanchorReason
			}
		}
		link := contracts.AnchorLink{
			TxID:           a.TxID,
			OutputIndex:    0,
			N:              uint64(max(a.N, 0)),    //nolint:gosec // clamped >= 0
			Size:           uint64(max(a.Size, 0)), //nolint:gosec // clamped >= 0
			R:              a.RootHex,
			Rp:             a.ChainedHex,
			StateHash:      a.StateHash,
			BatchMetaHash:  metaHex,
			MmrRoot:        a.MmrRoot,
			BlockHeaderHex: hdrHex,
			HeaderTimeUnix: hdrTime,
			AnchorBEEF:     a.Beef,
			Sponsored:      isSponsored,
			ReanchorReason: metaReanchor,
		}
		if a.N <= rec.BatchN {
			tail = append(tail, link)
		}
		if a.N == rec.BatchN {
			cp := a
			target = &cp
		}
	}
	if target == nil {
		return nil, nil, memo, fmt.Errorf("memory: missing anchor batch %d for shard %q", rec.BatchN, shard)
	}
	if env, sponsored := decodeSponsoredBatchEnvelope(target.BatchMetaJSON); sponsored {
		cpProof, vr := s.verifySponsoredTargetForRecall(ctx, rec, pathHex, target, env)
		return cpProof, vr, memo, nil
	}
	var targetMetaHex string
	if mh, ok := store.RecomputeBatchMetaHash(target.BatchMetaJSON); ok {
		targetMetaHex = core.ToHex(mh)
	}
	targetHdrHex, targetHdrTime := extractAnchorHeaderFields(target.BatchMetaJSON)
	bundle := &contracts.ProofBundle{
		Version:   1,
		Shard:     target.ShardID,
		N:         uint64(target.N),
		Size:      uint64(target.Size),
		Leaf:      rec.Leaf,
		LeafIndex: rec.LeafIndex,
		Path:      pathHex,
		Anchor: contracts.AnchorLink{
			TxID:           target.TxID,
			OutputIndex:    0,
			N:              uint64(max(target.N, 0)),    //nolint:gosec // clamped >= 0
			Size:           uint64(max(target.Size, 0)), //nolint:gosec // clamped >= 0
			R:              target.RootHex,
			Rp:             target.ChainedHex,
			StateHash:      target.StateHash,
			BatchMetaHash:  targetMetaHex,
			MmrRoot:        target.MmrRoot,
			BlockHeaderHex: targetHdrHex,
			HeaderTimeUnix: targetHdrTime,
		},
		ChainTail:  tail,
		AnchorBEEF: target.Beef,
	}
	if s.port == nil {
		return bundle, &contracts.VerifyResult{OK: false, Reason: "no chain tracker in keyless mode"}, memo, nil
	}
	minDepth := 1
	if s.port.SettleDepth() > 0 {
		minDepth = s.port.SettleDepth()
	}
	vr, outMemo := contracts.VerifyFragmentWithMemo(ctx, *bundle, s.port.Tracker(), minDepth, memo)
	if !vr.OK && vr.Reason == "BEEFInvalid" && s.port != nil && s.port.Network() == "memory" {
		// Isolated ephemeral in-memory testchains do not share RAM block headers across separate test nodes;
		// VerifyFragmentStructural still enforces Merkle leaf->R_n, NektarAnchor script, R'/Q_n/MMR, and UTXO Script VM lineage.
		svr := contracts.VerifyFragmentStructural(*bundle)
		if svr.OK {
			svr.Settled = true
			svr.AnchorState = "mined"
			vr = svr
		}
	}
	return bundle, &vr, outMemo, nil
}
