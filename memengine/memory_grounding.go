package memengine

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/kryptokrates/nektar-core/contracts"
	"github.com/kryptokrates/nektar-core/core"
	policy "github.com/kryptokrates/nektar-core/guard"
	"github.com/kryptokrates/nektar-core/lattice"
	"github.com/kryptokrates/nektar-core/memrepo"
	reasoning "github.com/kryptokrates/nektar-core/receipt"
	"github.com/kryptokrates/nektar-core/store"
	"strings"

	"github.com/kryptokrates/nektar-core/protocol"
)

// GroundedAnswerInput requests a grounded, receipt-backed answer from claims citing memory fragments.
type GroundedAnswerInput struct {
	Claims                []reasoning.Claim                                        `json:"claims"`
	Mode                  string                                                   `json:"mode,omitempty"` // remove (default) | flag
	Principal             policy.Principal                                         `json:"principal"`
	KeyRing               *lattice.KeyRing                                         `json:"keyRing,omitempty"`
	CallerPub             string                                                   `json:"callerPub,omitempty"`
	DisallowBorg          bool                                                     `json:"-"`
	DisallowPrivate       bool                                                     `json:"-"`
	RequireSettledSPV     bool                                                     `json:"requireSettledSpv,omitempty"`
	AllowUnanchoredDraft  bool                                                     `json:"allowUnanchoredDraft,omitempty"` // explicit opt-in to cite BatchN<0 staging drafts
	StrictFormalGrounding bool                                                     `json:"strictFormalGrounding,omitempty"`
	QuorumSign            func(signDigest []byte) (*core.QuorumAttestation, error) `json:"-"`
	Delegations           []reasoning.Delegation                                   `json:"delegations,omitempty"`
	Payment               *reasoning.PaymentSummary                                `json:"payment,omitempty"`
	AutoAnchor            bool                                                     `json:"autoAnchor,omitempty"`
	PersistDerived        bool                                                     `json:"persistDerived,omitempty"` // when true (or DerivedMemory != ""), commit verified answer as a 'derived' AORG vertex
	DerivedMemory         string                                                   `json:"derivedMemory,omitempty"`  // target Memory for derived AORG vertex (defaults to single cited Memory or "default")
	DerivedBranch         string                                                   `json:"derivedBranch,omitempty"`  // optional target branch (default "main")
	DerivedPath           string                                                   `json:"derivedPath,omitempty"`    // optional path (default "derived/<receiptHash12>.md")
	DerivedPublic         bool                                                     `json:"derivedPublic,omitempty"`  // default false (CLKA-encrypted at rest)
	AtCommit              string                                                   `json:"atCommit,omitempty"`       // optional historical commit SHA/prefix or anchor/<N> tag for time-travel grounding
	AtCommits             map[string]string                                        `json:"atCommits,omitempty"`      // optional per-memory historical commit SHA map (shard -> commitHash)
	RestrictAtCommits     bool                                                     `json:"restrictAtCommits,omitempty"`
	SweepCoverage         *reasoning.SweepCoverageProof                            `json:"sweepCoverage,omitempty"`
	ValidateCitation      func(ref reasoning.FragmentRef) error                    `json:"-"`
}

// GroundedAnswerResult carries the grounded answer text and auditable receipt footer.
type GroundedAnswerResult struct {
	Answer           string                     `json:"answer"`
	Ungrounded       bool                       `json:"ungrounded"`
	ReceiptStatus    string                     `json:"receiptStatus,omitempty"`
	UngroundedReason string                     `json:"ungroundedReason,omitempty"`
	ReceiptHash      string                     `json:"receiptHash,omitempty"`
	ReceiptToken     string                     `json:"receiptToken,omitempty"`
	VerifyURL        string                     `json:"verifyUrl,omitempty"`
	Footer           string                     `json:"footer,omitempty"`
	Report           *reasoning.GroundingReport `json:"report"`
	Receipt          *reasoning.Receipt         `json:"receipt,omitempty"`
	AnchorTxID       string                     `json:"anchorTxid,omitempty"`
	TruthNote        string                        `json:"truthNote,omitempty"`
	DerivedVertex    *RememberResult               `json:"derivedVertex,omitempty"`
	SweepCoverage    *reasoning.SweepCoverageProof `json:"sweepCoverage,omitempty"`
}

// verifyStoredFragmentLeaf checks that r's stored Leaf cryptographically matches unified core.ComputeLeaf.
func verifyStoredFragmentLeaf(r store.FragmentRecord) bool {
	hdpBytes, err := hex.DecodeString(strings.TrimSpace(r.HDP))
	if err != nil || len(hdpBytes) != 32 {
		return false
	}
	mpeBytes, err := hex.DecodeString(strings.TrimSpace(r.MPERoot))
	if err != nil || len(mpeBytes) != 32 {
		return false
	}
	var contentBytes, commitBytes, transBytes []byte
	if strings.TrimSpace(r.ContentSHA256) != "" {
		var cErr error
		contentBytes, cErr = hex.DecodeString(strings.TrimSpace(r.ContentSHA256))
		if cErr != nil || len(contentBytes) != 32 {
			return false
		}
	}
	if strings.TrimSpace(r.CommitHash) != "" {
		cb, cErr := hex.DecodeString(strings.TrimSpace(r.CommitHash))
		if cErr != nil || len(cb) != 32 {
			return false
		}
		commitBytes = cb
	}
	if strings.TrimSpace(r.TransitionHash) != "" {
		tb, tErr := hex.DecodeString(strings.TrimSpace(r.TransitionHash))
		if tErr != nil || len(tb) != 32 {
			return false
		}
		transBytes = tb
	}
	if strings.EqualFold(strings.TrimSpace(r.RecordClass), string(core.RecordClassTrace)) {
		if len(transBytes) != 32 {
			return false
		}
		want := core.ToHex(protocol.ComputeTraceLeafEnvelope(hdpBytes, core.SHA256(r.Ciphertext), transBytes))
		return strings.EqualFold(want, r.Leaf)
	}
	var deltaBytes []byte
	if s := strings.TrimSpace(r.DeltaPatchHash); s != "" {
		db, dErr := hex.DecodeString(s)
		if dErr != nil || len(db) != 32 {
			return false
		}
		deltaBytes = db
	}
	want := core.ToHex(core.ComputeLeaf(core.Fragment{
		HDP: hdpBytes, Ciphertext: r.Ciphertext, MPERoot: mpeBytes, ContentSHA256: contentBytes,
		CommitHash: commitBytes, TransitionHash: transBytes, RecordClass: r.RecordClass, Level: r.Level,
		Public: r.Public, Tainted: r.Tainted, Distilled: r.Distilled, DeltaPatchHash: deltaBytes, OriginHash: originHashOrNil(r.OriginJSON),
	}))
	return strings.EqualFold(want, r.Leaf)
}

func collectDerivationRuleRefs(step *reasoning.DerivationStep, seen map[reasoning.FragmentRef]bool, out *[]reasoning.FragmentRef) {
	if step == nil {
		return
	}
	if step.RuleRef != nil && step.RuleRef.Shard != "" && step.RuleRef.Seq > 0 {
		if !seen[*step.RuleRef] {
			seen[*step.RuleRef] = true
			*out = append(*out, *step.RuleRef)
		}
	}
	if step.Aggregation != nil {
		for _, row := range step.Aggregation.SortedBodyRows {
			for i := range row.Premises {
				if row.Premises[i].Step != nil {
					collectDerivationRuleRefs(row.Premises[i].Step, seen, out)
				}
			}
		}
	}
	for _, p := range step.Premises {
		if p.Step != nil {
			collectDerivationRuleRefs(p.Step, seen, out)
		}
	}
}

func collectGroundedClaimOutputs(report *reasoning.GroundingReport) ([]string, []reasoning.FragmentRef, []reasoning.FragmentRef) {
	type refCoord struct {
		shard string
		seq   int64
		claim reasoning.ClaimSelector
	}
	var parts []string
	seenCoords := make(map[refCoord]bool)
	var refs []reasoning.FragmentRef
	seenRuleRefs := make(map[reasoning.FragmentRef]bool)
	var ruleRefs []reasoning.FragmentRef
	for _, gc := range report.Claims {
		if !gc.Grounded {
			continue
		}
		parts = append(parts, gc.Text)
		for _, r := range gc.Cites {
			rc := refCoord{shard: r.Shard, seq: r.Seq, claim: r.Claim}
			if !seenCoords[rc] {
				seenCoords[rc] = true
				refs = append(refs, r)
			}
		}
		for _, q := range gc.Quotes {
			r := reasoning.FragmentRef{Shard: q.Shard, Seq: q.Seq, Claim: q.Claim}
			rc := refCoord{shard: r.Shard, seq: r.Seq, claim: r.Claim}
			if !seenCoords[rc] {
				seenCoords[rc] = true
				refs = append(refs, r)
			}
		}
		if gc.Derivation != nil {
			collectDerivationRuleRefs(gc.Derivation, seenRuleRefs, &ruleRefs)
		}
	}
	return parts, refs, ruleRefs
}

func (s *Service) signAndCommitReceipt(
	ctx context.Context,
	rcp *reasoning.Receipt,
	refs []reasoning.FragmentRef,
	autoAnchor bool,
	quorumSign func(signDigest []byte) (*core.QuorumAttestation, error),
) (rcpHash, tok, anchorTxID string, err error) {
	if err := reasoning.VerifyDelegations(*rcp); err != nil {
		return "", "", "", err
	}
	// F-32: strictly sign every receipt under core.TagReceiptSig using the node's BRC-43 signing key (fail closed).
	signPubHex, pErr := s.signerSigningPubHex(ctx)
	if pErr != nil || signPubHex == "" {
		if pErr == nil {
			pErr = errors.New("empty signing public key")
		}
		return "", "", "", fmt.Errorf("memory: load receipt signing key: %w", pErr)
	}
	if s.port != nil {
		if n := protocol.NormalizeNetwork(s.port.Network()); n == "main" || n == "testnet" {
			rcp.Network = n
		}
	}
	rcp.IssuerPub = signPubHex
	signDigest, dErr := reasoning.ReceiptSignDigest(*rcp)
	if dErr != nil {
		return "", "", "", fmt.Errorf("memory: compute receipt sign digest: %w", dErr)
	}
	issuerSig, sErr := s.signerSignDigest(ctx, signDigest)
	if sErr != nil || len(issuerSig) == 0 {
		if sErr == nil {
			sErr = errors.New("empty signature")
		}
		return "", "", "", fmt.Errorf("memory: sign receipt: %w", sErr)
	}
	rcp.IssuerSig = hex.EncodeToString(issuerSig)
	if quorumSign != nil {
		qa, qErr := quorumSign(signDigest)
		if qErr != nil {
			return "", "", "", fmt.Errorf("memory: sign receipt quorum: %w", qErr)
		}
		if qa != nil {
			if vErr := core.VerifyQuorumAttestation(*qa, signDigest); vErr != nil {
				return "", "", "", fmt.Errorf("memory: verify receipt quorum: %w", vErr)
			}
			rcp.Quorum = qa
		}
	}
	rcpHash, err = reasoning.ReceiptHash(*rcp)
	if err != nil {
		return "", "", "", err
	}
	tok, err = reasoning.ReceiptToken(rcpHash)
	if err != nil {
		return "", "", "", err
	}
	bodyJSON, err := core.CanonicalJSON(*rcp)
	if err != nil {
		return "", "", "", err
	}

	// Atomically commit receipt fragment (__receipts__), receipts index, and citation edges in ONE SQLite tx!
	now := rcp.Timestamp
	prov := core.Provenance{
		Source:      "receipt",
		Time:        now,
		ModelID:     s.modelID.Provider + "/" + s.modelID.Release,
		SignerPub:   rcp.IssuerPub,
		SignerEpoch: s.SignerEpochForPub(rcp.IssuerPub),
	}
	sigBytes, err := s.signerSignDigest(ctx, core.ProvenanceDigest(bodyJSON, prov))
	if err != nil {
		return "", "", "", fmt.Errorf("memory: sign receipt provenance: %w", err)
	}
	prov.Signature = sigBytes
	provBytes := core.SerializeProvenance(prov)
	hdp := core.ComputeHDPV2(bodyJSON, prov)
	hdpHex := core.ToHex(hdp)
	maxCitedLevel := 0
	hasPrivateCite := false
	for _, r := range refs {
		if cf, fErr := s.db.GetFragment(r.Shard, r.Seq); fErr == nil {
			if cf.Level > maxCitedLevel {
				maxCitedLevel = cf.Level
			}
			if !cf.Public || cf.Level > 0 || cf.LatticeEpoch > 0 || cf.BorgGroup != "" {
				hasPrivateCite = true
			}
		}
	}
	mpe, mErr := buildCommittedFragmentMPE(fragmentMPESpec{
		shard:       ReceiptsShard,
		hdpHex:      hdpHex,
		prov:        prov,
		level:       maxCitedLevel,
		class:       "receipt",
		dataHashHex: core.ToHex(core.SHA256(bodyJSON)),
		encrypted:   hasPrivateCite,
		data:        bodyJSON,
	})
	if mErr != nil || mpe == nil {
		return "", "", "", fmt.Errorf("memory: build receipt L1 MPE: %w", mErr)
	}
	storeData := bodyJSON
	storeReceiptBody := bodyJSON
	var storeCiphertext []byte
	isPublicReceipt := !hasPrivateCite
	if hasPrivateCite {
		if s.port == nil {
			return "", "", "", errors.New("memory: private receipt encryption unavailable in keyless-broker mode")
		}
		ct, eErr := s.port.EncryptAtRest(ctx, fmt.Sprintf("nektar-rcpt-v1:lvl=%d:%s", maxCitedLevel, rcpHash), bodyJSON)
		if eErr != nil {
			return "", "", "", fmt.Errorf("memory: seal private receipt body: %w", eErr)
		}
		storeData = nil
		storeCiphertext = ct
		storeReceiptBody = append([]byte("NKTRENC1"), ct...)
	}
	leaf := core.ComputeLeaf(core.Fragment{
		Data:       storeData,
		Ciphertext: storeCiphertext,
		Provenance: prov,
		HDP:        hdp,
		MPERoot:    mpe.Root,
		Level:      maxCitedLevel,
		Public:     isPublicReceipt,
	})
	fragRec := store.FragmentRecord{
		Shard:      ReceiptsShard,
		HDP:        hdpHex,
		Leaf:       core.ToHex(leaf),
		MPERoot:    mpe.RootHex,
		Data:       storeData,
		Ciphertext: storeCiphertext,
		Provenance: provBytes,
		Level:      maxCitedLevel,
		Class:      "receipt",
		Public:     isPublicReceipt,
		BatchN:     -1,
		LeafIndex:  -1,
		CreatedAt:  now,
	}
	cites := make([]store.CitationEdge, 0, len(refs))
	for _, r := range refs {
		cites = append(cites, store.CitationEdge{Shard: r.Shard, Seq: r.Seq, ReceiptHash: rcpHash})
	}
	if _, err := s.db.CommitReceiptAtomic(fragRec, store.ReceiptRecord{
		ReceiptHash: rcpHash,
		BodyJSON:    storeReceiptBody,
		CreatedAt:   now,
	}, cites); err != nil {
		return "", "", "", err
	}
	if autoAnchor {
		a, aErr := s.AnchorShard(ctx, ReceiptsShard)
		if aErr != nil {
			return "", "", "", aErr
		}
		if a != nil {
			anchorTxID = a.TxID
		}
	} else {
		s.notifyRemember(ReceiptsShard)
	}
	return rcpHash, tok, anchorTxID, nil
}

type groundingFetcher struct {
	svc                  *Service
	polText              string
	principal            policy.Principal
	openOpts             openPlaintextOpts
	requireSettledSPV    bool
	allowUnanchoredDraft bool
	atCommit             string
	atCommits            map[string]string
	restrictAtCommits    bool
	atCommitBlobs        map[string]map[string]bool
	atCommitMeta         map[string]memrepo.CommitObject
	atCommitMaxSeq       map[string]int64
	spvMemos             map[recallBatchKey]*contracts.AnchorBatchMemo
	supCache             map[string]map[int64]int64
	fetchedTexts         map[reasoning.FragmentRef]string
	maxConsensusTime     int64
	hasPrivateCite       bool
	unanchoredRejected   int
	unsettledRejected    int
	spvFailedRejected    int
	authzRejected        int
}

func (gf *groundingFetcher) commitRefForShard(shard string) (string, bool) {
	if gf.restrictAtCommits || len(gf.atCommits) > 0 {
		if ref, ok := gf.atCommits[shard]; ok {
			return strings.TrimSpace(ref), true
		}
		if IsSystemShard(shard) {
			return "", false
		}
		return "", true
	}
	if ref := strings.TrimSpace(gf.atCommit); ref != "" {
		if IsSystemShard(shard) {
			return "", false
		}
		return ref, true
	}
	return "", false
}

func (gf *groundingFetcher) ensureAtCommitLoaded(ctx context.Context, shard string) map[string]bool {
	if gf.atCommitBlobs == nil {
		gf.atCommitBlobs = make(map[string]map[string]bool)
	}
	if gf.atCommitMeta == nil {
		gf.atCommitMeta = make(map[string]memrepo.CommitObject)
	}
	if gf.atCommitMaxSeq == nil {
		gf.atCommitMaxSeq = make(map[string]int64)
	}
	blobs, cached := gf.atCommitBlobs[shard]
	if !cached {
		blobs = gf.loadAtCommitBlobSet(ctx, shard)
		gf.atCommitBlobs[shard] = blobs
	}
	return blobs
}

func (gf *groundingFetcher) isFragmentInAtCommitTree(ctx context.Context, r store.FragmentRecord) bool {
	blobs := gf.ensureAtCommitLoaded(ctx, r.Shard)
	if r.BlobHash != "" && blobs[r.BlobHash] {
		return true
	}
	return r.Leaf != "" && blobs["leaf:"+strings.ToLower(r.Leaf)]
}

func (gf *groundingFetcher) loadAtCommitBlobSet(ctx context.Context, shard string) map[string]bool {
	blobs := make(map[string]bool)
	commitRef, restricted := gf.commitRefForShard(shard)
	if !restricted || commitRef == "" {
		return blobs
	}
	c, tr, _, err := gf.svc.RepoTree(ctx, shard, "", commitRef)
	if err != nil || c == nil || tr == nil {
		return blobs
	}
	anchoredOK := (c.AnchorN < 0 && strings.TrimSpace(c.AnchorTxID) == "" && gf.allowUnanchoredDraft) ||
		gf.svc.verifyAnchoredCommitSPV(ctx, shard, *c, gf.allowUnanchoredDraft)
	if !anchoredOK {
		return blobs
	}
	maxSeq := c.Seq
	var fragByBlob map[string]int64
	if frags, fErr := gf.svc.db.ListFragments(shard); fErr == nil {
		fragByBlob = make(map[string]int64, len(frags))
		for _, f := range frags {
			if !f.Forgotten && f.BlobHash != "" {
				if _, exists := fragByBlob[f.BlobHash]; !exists {
					fragByBlob[f.BlobHash] = f.Seq
				}
			}
		}
	}
	for _, e := range tr.Entries {
		if e.BlobHash != "" {
			blobs[e.BlobHash] = true
			if sq := fragByBlob[e.BlobHash]; sq > maxSeq {
				maxSeq = sq
			}
		}
	}
	if c.FragmentLeaf != "" {
		blobs["leaf:"+strings.ToLower(c.FragmentLeaf)] = true
	}
	gf.atCommitMeta[shard] = *c
	gf.atCommitMaxSeq[shard] = maxSeq
	return blobs
}

func (gf *groundingFetcher) historicalWatermark() (map[string]int64, int64) {
	maxSeqByShard := make(map[string]int64, len(gf.atCommitMaxSeq)+len(gf.atCommits))
	for sh := range gf.atCommits {
		maxSeqByShard[sh] = 0
	}
	var maxTS int64
	for sh, sq := range gf.atCommitMaxSeq {
		maxSeqByShard[sh] = sq
		if meta, ok := gf.atCommitMeta[sh]; ok && meta.Timestamp > maxTS {
			maxTS = meta.Timestamp
		}
	}
	return maxSeqByShard, maxTS
}

func (gf *groundingFetcher) resolvedHistoricalCommits(refs []reasoning.FragmentRef) map[string]string {
	if !gf.restrictAtCommits && len(gf.atCommits) == 0 && strings.TrimSpace(gf.atCommit) == "" {
		return nil
	}
	out := make(map[string]string)
	for _, ref := range refs {
		if meta, ok := gf.atCommitMeta[ref.Shard]; ok && meta.CommitHash != "" {
			out[ref.Shard] = meta.CommitHash
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (gf *groundingFetcher) checkCitationValidity(ctx context.Context, ref reasoning.FragmentRef, r store.FragmentRecord) (FragmentValidity, bool) {
	if commitRef, restricted := gf.commitRefForShard(ref.Shard); restricted {
		if commitRef == "" || !gf.isFragmentInAtCommitTree(ctx, r) {
			return FragmentValidity{}, false
		}
		for sh := range gf.atCommits {
			gf.ensureAtCommitLoaded(ctx, sh)
		}
		maxSeqMap, maxTS := gf.historicalWatermark()
		val := gf.svc.EvaluateFragmentValidityAtWatermark(ref.Shard, ref.Seq, maxSeqMap, maxTS)
		gf.supCache[ref.Shard] = map[int64]int64{}
		if ref.Claim.HasIndex() {
			return val, !val.IsClaimInvalid(ref.Claim.Index())
		}
		return val, !val.FragmentInvalid()
	}
	val := gf.svc.EvaluateFragmentValidity(ref.Shard, ref.Seq)
	if ref.Claim.HasIndex() {
		return val, !val.IsClaimInvalid(ref.Claim.Index())
	}
	m, cached := gf.supCache[ref.Shard]
	if !cached {
		m = gf.svc.CollectSupersededSeqs(ref.Shard)
		gf.supCache[ref.Shard] = m
	}
	return val, m[ref.Seq] == 0 && !val.FragmentInvalid()
}

func (s *Service) resolveFragmentConsensusTime(shard string, batchN int64) (blockHeight, consensusUnix int64) {
	if batchN < 0 {
		return 0, 0
	}
	anc, err := s.db.GetAnchor(shard, batchN)
	if err != nil || anc.BlockHeight <= 0 {
		return 0, 0
	}
	_, hdrUnix := extractAnchorHeaderFields(anc.BatchMetaJSON)
	return anc.BlockHeight, reasoning.ConsensusTimeForAnchor(anc.BlockHeight, hdrUnix)
}

func (gf *groundingFetcher) fetch(ctx context.Context, ref reasoning.FragmentRef) (bool, string, string) {
	r, err := gf.svc.db.GetFragment(ref.Shard, ref.Seq)
	if err != nil || r.Forgotten {
		return false, "", ""
	}
	val, okValid := gf.checkCitationValidity(ctx, ref, r)
	if !okValid {
		return false, "", ""
	}
	dec, err := gf.svc.AuthorizeAction(gf.principal, "read", policy.Resource{
		Type:  "Fragment",
		ID:    fmt.Sprintf("%s#%d", r.Shard, r.Seq),
		Level: int64(r.Level),
		Shard: r.Shard,
		Class: r.Class,
	})
	if err != nil || !dec.Allow {
		gf.authzRejected++
		return false, "", ""
	}
	if !verifyStoredFragmentLeaf(r) {
		gf.spvFailedRejected++
		return false, "", ""
	}
	// Paper §6 & §13 Verify-before-decrypt: unanchored references are void ab initio unless
	// AllowUnanchoredDraft is explicitly set (and RequireSettledSPV is false); anchored fragments
	// ALWAYS verify SPV settlement BEFORE opening encrypted payloads.
	if r.BatchN < 0 {
		if gf.requireSettledSPV || !gf.allowUnanchoredDraft {
			gf.unanchoredRejected++
			return false, "", ""
		}
	} else if !gf.verifySettledSPV(ctx, r) {
		return false, "", ""
	}
	if !gf.verifyTransitiveAncestrySPV(ctx, r) {
		return false, "", ""
	}
	pt, ok := gf.svc.openFragmentPlaintext(ctx, r, gf.openOpts)
	if !ok {
		return false, "", ""
	}
	filteredPlain, okClaim := gf.svc.filterPlaintextForClaimRef(r, pt, ref, val)
	if !okClaim {
		return false, "", ""
	}
	if !r.Public || r.Level > 0 || r.BorgGroup != "" || r.LatticeEpoch > 0 {
		gf.hasPrivateCite = true
	}
	quarantineFacts := r.Tainted
	h := gf.svc.currentHooks()
	sanitizedPT := filteredPlain
	if h.SanitizeForEntailment != nil {
		sanitizedPT = h.SanitizeForEntailment(filteredPlain, quarantineFacts)
	}
	fullText := sanitizedPT
	if bh, tc := gf.svc.resolveFragmentConsensusTime(r.Shard, r.BatchN); bh > 0 {
		if h.AppendConsensusTime != nil {
			fullText = h.AppendConsensusTime(ref, bh, tc, fullText)
		}
		if tc > gf.maxConsensusTime {
			gf.maxConsensusTime = tc
		}
	}
	if gf.fetchedTexts != nil {
		gf.fetchedTexts[ref] = fullText
	}
	gf.svc.logAccessEvent(ctx, "ground_read", ref.Shard, ref.Seq, gf.principal, true)
	return true, fullText, r.HDP
}
