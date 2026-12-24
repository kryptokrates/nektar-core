package memengine

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/kryptokrates/nektar-core/core"
	policy "github.com/kryptokrates/nektar-core/guard"
	"github.com/kryptokrates/nektar-core/memrepo"
	"github.com/kryptokrates/nektar-core/store"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-core/protocol"
)

type rememberTxParams struct {
	in              RememberInput
	branch          string
	normPath        string
	mediaType       string
	commitMsg       string
	isEncrypted     bool
	now             int64
	data            []byte
	contentSHA      []byte
	prov            core.Provenance
	hdp             []byte
	hdpHex          string
	mpeRootBytes    []byte
	rec             store.FragmentRecord
	preBuiltBlob    *memrepo.BlobObject
	genPub          string
	genID           string
	authorPubHex    string
	policyHashHex   string
	ontologyHashHex string
	claims          []protocol.AtomicClaim
}

type rememberTxOutcome struct {
	stored         store.FragmentRecord
	dedup          bool
	commitHash     string
	treeHash       string
	transitionHash string
	stateQHex      string
	finalPath      string
}

func (s *Service) buildRememberCommitBlobs(relPath string, p rememberTxParams) (*memrepo.BlobObject, []*memrepo.BlobObject, string, error) {
	rec := p.rec
	msg := p.commitMsg
	if msg == "" {
		switch {
		case rec.BorgGroup != "":
			msg = fmt.Sprintf("borg: encrypted commit (%s)", relPath)
		case rec.LatticeEpoch > 0:
			msg = fmt.Sprintf("lattice: encrypted commit (%s)", relPath)
		default:
			// Never copy raw fragment plaintext into immutable signed CommitObject.Message;
			// forgotten or zone-filtered exports preserve CommitObject headers verbatim.
			msg = fmt.Sprintf("fragment: commit (%s)", relPath)
		}
	}
	if p.in.PreserveTree {
		return nil, nil, msg, nil
	}
	blobObj := p.preBuiltBlob
	if blobObj == nil {
		var bErr error
		blobObj, bErr = s.buildFragmentBlob(fragmentBlobSpec{
			shard:         rec.Shard,
			relPath:       relPath,
			mediaType:     p.mediaType,
			data:          p.data,
			rawBlob:       p.in.Blob,
			chirpURL:      rec.ChirpURL,
			contentSHAHex: rec.ContentSHA256,
			borgGroup:     rec.BorgGroup,
			borgEpoch:     rec.BorgEpoch,
			latticeEpoch:  rec.LatticeEpoch,
			keyedMeta:     rec.KeyedMeta,
			level:         rec.Level,
			class:         rec.Class,
		})
		if bErr != nil {
			return nil, nil, "", fmt.Errorf("memory: build repo blob: %w", bErr)
		}
	}
	return blobObj, nil, msg, nil
}

func persistRememberSystemShardTx(rtx *store.RepoTx, p rememberTxParams) (rememberTxOutcome, error) {
	rec := p.rec
	leaf := core.ComputeLeaf(core.Fragment{
		Data:           p.data,
		Provenance:     p.prov,
		HDP:            p.hdp,
		Ciphertext:     rec.Ciphertext,
		Path:           p.normPath,
		MediaType:      p.mediaType,
		ChirpURL:       rec.ChirpURL,
		ContentSHA256:  p.contentSHA,
		MPERoot:        p.mpeRootBytes,
		RecordClass:    rec.RecordClass,
		Level:          rec.Level,
		Public:         rec.Public,
		Tainted:        rec.Tainted,
		Distilled:      rec.Distilled,
		DeltaPatchHash: decodeHex32(rec.DeltaPatchHash),
	})
	rec.Leaf = core.ToHex(leaf)
	stored, dedup, aErr := rtx.AppendFragment(rec)
	return rememberTxOutcome{stored: stored, dedup: dedup, finalPath: stored.Path}, aErr
}

func (s *Service) persistRememberTx(ctx context.Context, rtx *store.RepoTx, p rememberTxParams) (rememberTxOutcome, error) {
	if existing, gErr := rtx.GetFragmentByHDP(p.in.Shard, p.hdpHex); gErr == nil {
		return rememberTxOutcome{
			stored:         existing,
			dedup:          true,
			commitHash:     existing.CommitHash,
			transitionHash: existing.TransitionHash,
			finalPath:      existing.Path,
		}, nil
	} else if !errors.Is(gErr, sql.ErrNoRows) {
		return rememberTxOutcome{}, gErr
	}
	if IsSystemShard(p.in.Shard) {
		return persistRememberSystemShardTx(rtx, p)
	}

	nextSeq, sErr := rtx.NextFragmentSeq(p.in.Shard)
	if sErr != nil {
		return rememberTxOutcome{}, sErr
	}
	prevQHex, prevTrBody, qErr := rtx.LatestTransitionState(p.in.Shard)
	if qErr != nil {
		return rememberTxOutcome{}, qErr
	}
	prevQBytes := core.Zero32Bytes()
	if qb := decodeHex32(prevQHex); qb != nil {
		prevQBytes = qb
	}
	remSym := core.AutomatonSymRemember
	if p.in.Supersedes > 0 || len(p.in.Refines) > 0 {
		for _, re := range p.in.Refines {
			if re.Kind == core.RefinementSupersedes || re.Kind == core.RefinementContradicts {
				remSym = core.AutomatonSymRevise
				break
			}
		}
		if p.in.Supersedes > 0 {
			remSym = core.AutomatonSymRevise
		}
	}

	relPath := p.normPath
	if relPath == "" {
		relPath = fmt.Sprintf("fragments/%06d", nextSeq)
	}
	blobObj, extraBlobs, msg, bErr := s.buildRememberCommitBlobs(relPath, p)
	if bErr != nil {
		return rememberTxOutcome{}, bErr
	}

	rec := p.rec
	if rec.Domain == "" {
		rec.Domain = strings.TrimSpace(p.in.Domain)
	}
	if blobObj != nil {
		rec.BlobHash = blobObj.BlobHash
	}
	cObj, expectedHead, cErr := s.prepareFragmentCommitWithExtrasTx(ctx, rtx, fragmentCommitReq{
		shard:          p.in.Shard,
		seq:            nextSeq,
		now:            p.now,
		blob:           blobObj,
		extraBlobs:     extraBlobs,
		branch:         p.branch,
		message:        msg,
		extraParents:   p.in.ExtraParents,
		authorPubHex:   p.authorPubHex,
		policyCommit:   p.policyHashHex,
		ontologyCommit: p.ontologyHashHex,
	})
	if cErr != nil {
		return rememberTxOutcome{}, cErr
	}

	nextTrSeq, trSeqErr := rtx.NextTransitionSeq(p.in.Shard)
	if trSeqErr != nil {
		return rememberTxOutcome{}, trSeqErr
	}
	fromPhase, fpErr := resolvePrevAutomatonPhase(prevTrBody)
	if fpErr != nil {
		return rememberTxOutcome{}, fpErr
	}
	if fromPhase == core.AutomatonPhaseHalted {
		return rememberTxOutcome{}, core.ErrShardHalted
	}
	trRow, trHashBytes, trErr := buildStepTransition(stepTransitionSpec{
		shard:        p.in.Shard,
		nextTrSeq:    nextTrSeq,
		prevQBytes:   prevQBytes,
		fromPhase:    fromPhase,
		symbol:       remSym,
		inputDigest:  p.hdp,
		commitHash:   cObj.CommitHash,
		treeHash:     cObj.TreeHash,
		policyHash:   p.policyHashHex,
		ontologyHash: p.ontologyHashHex,
		now:          p.now,
		signerPub:     p.prov.SignerPub,
		signFn:        s.transitionSignFn(ctx),
		allowUnsigned: !s.HasMasterKey(),
	})
	if trErr != nil {
		return rememberTxOutcome{}, trErr
	}
	commitHashBytes, _ := hex.DecodeString(cObj.CommitHash)
	rec.Leaf = core.ToHex(core.ComputeLeaf(core.Fragment{
		Data:           p.data,
		Provenance:     p.prov,
		HDP:            p.hdp,
		Ciphertext:     rec.Ciphertext,
		Path:           p.normPath,
		MediaType:      p.mediaType,
		ChirpURL:       rec.ChirpURL,
		ContentSHA256:  p.contentSHA,
		MPERoot:        p.mpeRootBytes,
		CommitHash:     commitHashBytes,
		TransitionHash: trHashBytes,
		RecordClass:    rec.RecordClass,
		Level:          rec.Level,
		Public:         rec.Public,
		Tainted:        rec.Tainted,
		Distilled:      rec.Distilled,
		DeltaPatchHash: decodeHex32(rec.DeltaPatchHash),
	}))
	rec.CommitHash = cObj.CommitHash
	rec.TransitionHash = trRow.Hash
	cObj.FragmentLeaf = rec.Leaf

	if err := rtx.SaveMemCommit(rowFromCommit(cObj)); err != nil {
		return rememberTxOutcome{}, err
	}
	if rawC, mErr := json.Marshal(cObj); mErr == nil {
		if oErr := rtx.PutMemObject(cObj.CommitHash, "commit", rawC, cObj.Timestamp); oErr != nil {
			return rememberTxOutcome{}, oErr
		}
	}
	if err := rtx.CompareAndSwapMemBranch(store.MemBranchRow{
		Repo: cObj.Repo, Branch: cObj.Branch, HeadCommit: cObj.CommitHash,
		GenesisPub: p.genPub, GenesisShardID: p.genID, UpdatedAt: cObj.Timestamp,
	}, expectedHead); err != nil {
		return rememberTxOutcome{}, err
	}
	if err := rtx.SaveTransition(trRow); err != nil {
		return rememberTxOutcome{}, err
	}
	stored, dedup, aErr := rtx.AppendFragment(rec)
	if aErr != nil {
		return rememberTxOutcome{}, aErr
	}
	if !dedup {
		if len(p.claims) > 0 {
			claimsWithRefs := attachShardSeqEvidenceRefs(stored.Shard, stored.Seq, p.claims)
			if cErr := rtx.SaveFragmentClaims(stored.Shard, stored.Seq, claimsWithRefs, p.isEncrypted, p.now); cErr != nil {
				return rememberTxOutcome{}, cErr
			}
		}
	}
	return rememberTxOutcome{
		stored: stored, dedup: dedup, commitHash: cObj.CommitHash,
		treeHash: cObj.TreeHash, transitionHash: trRow.Hash, stateQHex: trRow.NextQ, finalPath: relPath,
	}, nil
}

func (s *Service) notifyRememberCommitAndSupersessions(
	ctx context.Context,
	in RememberInput,
	stored store.FragmentRecord,
	resolvedRefines []core.RefinementEdge,
	now int64,
) []string {
	s.mu.RLock()
	supHook := s.onSupersede
	bus := s.bus
	s.mu.RUnlock()

	if bus != nil && !IsSystemShard(in.Shard) {
		bus.Publish("shard:"+in.Shard, "fragment_committed", map[string]any{
			"shard":     stored.Shard,
			"seq":       stored.Seq,
			"level":     stored.Level,
			"leaf":      stored.Leaf,
			"hdp":       stored.HDP,
			"distilled": stored.Distilled,
		})
	}
	fireSup := func(targetShard string, targetSeq int64, reason string) {
		if IsSystemShard(targetShard) || (supHook == nil && bus == nil) {
			return
		}
		ev := SupersessionEvent{
			Shard:         targetShard,
			NewSeq:        stored.Seq,
			NewLeaf:       stored.Leaf,
			NewHDP:        stored.HDP,
			SupersededSeq: targetSeq,
			Reason:        reason,
			Timestamp:     now,
		}
		if bus != nil {
			bus.Publish("shard:"+targetShard, "fragment_superseded", ev)
		}
		if supHook != nil {
			s.hookWG.Add(1)
			go func(e SupersessionEvent) {
				defer s.hookWG.Done()
				supHook(e)
			}(ev)
		}
	}
	var impacted []string
	seenSup := make(map[string]bool)
	if in.Supersedes > 0 {
		seenSup[fmt.Sprintf("%s#%d", in.Shard, in.Supersedes)] = true
		if imp, err := s.OnRevision(ctx, in.Shard, in.Supersedes); err == nil {
			impacted = append(impacted, imp...)
		}
		fireSup(in.Shard, in.Supersedes, "superseded")
	}
	for _, e := range resolvedRefines {
		if (e.Kind != core.RefinementSupersedes && e.Kind != core.RefinementContradicts) || e.TargetSeq <= 0 {
			continue
		}
		k := fmt.Sprintf("%s#%d", e.TargetShard, e.TargetSeq)
		if seenSup[k] {
			continue
		}
		seenSup[k] = true
		if imp, err := s.OnRevision(ctx, e.TargetShard, e.TargetSeq); err == nil {
			impacted = append(impacted, imp...)
		}
		if e.Kind == core.RefinementSupersedes {
			fireSup(e.TargetShard, e.TargetSeq, e.Reason)
		}
	}
	return impacted
}

func (s *Service) validateAndAuthorizeRemember(in *RememberInput) (branch, normPath string, err error) {
	if strings.TrimSpace(in.Shard) == "" {
		in.Shard = "default"
	}
	if err := ValidateShardName(in.Shard, false); err != nil {
		return "", "", err
	}
	branch, err = memrepo.NormalizeBranch(in.Branch)
	if err != nil {
		return "", "", err
	}
	if err := appendRememberTriples(in); err != nil {
		return "", "", err
	}
	if in.Text == "" && len(in.Blob) == 0 && strings.TrimSpace(in.ChirpURL) == "" {
		return "", "", errors.New("memory: text, triples, blob, or chirpUrl is required")
	}
	if strings.TrimSpace(in.Path) != "" {
		normPath, err = memrepo.NormalizePath(in.Path)
		if err != nil {
			return "", "", err
		}
	}
	writePrincipal := ownerPrincipal()
	if in.Principal != nil && in.Principal.ID != "" {
		writePrincipal = *in.Principal
	}
	if dec, aErr := s.AuthorizeAction(writePrincipal, "write", policy.Resource{
		Type:  "Fragment",
		ID:    in.Shard + "#new",
		Level: int64(in.Level),
		Shard: in.Shard,
		Class: in.Class,
	}); aErr != nil || !dec.Allow {
		if aErr != nil {
			return "", "", fmt.Errorf("memory: cedar write policy error: %w", aErr)
		}
		return "", "", fmt.Errorf("memory: cedar policy denied write to shard %q (level %d > principal level %d)", in.Shard, in.Level, writePrincipal.Level)
	}
	return branch, normPath, nil
}

func (s *Service) checkRememberOntologyConsistency(
	ctx context.Context,
	in *RememberInput,
	resolvedRefines []core.RefinementEdge,
) error {
	h := s.currentHooks()
	if h.TransformRememberInput != nil {
		if err := h.TransformRememberInput(ctx, in, resolvedRefines); err != nil {
			return err
		}
	}
	if h.CheckRememberConsistency != nil {
		return h.CheckRememberConsistency(ctx, *in, resolvedRefines)
	}
	return nil
}

func (s *Service) enforcePremiseLevelFloor(in *RememberInput, resolvedRefines []core.RefinementEdge) error {
	minFloor := in.Level
	derivedFloor := 0
	if in.Supersedes > 0 {
		if tgt, err := s.db.GetFragment(in.Shard, in.Supersedes); err == nil {
			if !in.AllowOperatorReclassify && tgt.Level > minFloor {
				minFloor = tgt.Level
			}
			if tgt.Tainted {
				in.Tainted = true
			}
		}
	}
	for _, e := range resolvedRefines {
		sh := e.TargetShard
		if sh == "" {
			sh = in.Shard
		}
		if e.TargetSeq > 0 {
			if tgt, err := s.db.GetFragment(sh, e.TargetSeq); err == nil {
				isSupersedeOnly := e.Kind == core.RefinementSupersedes && in.AllowOperatorReclassify
				if !isSupersedeOnly && tgt.Level > minFloor {
					minFloor = tgt.Level
				}
				if e.Kind == core.RefinementDerivedFrom && tgt.Level > derivedFloor {
					derivedFloor = tgt.Level
				}
				if tgt.Tainted && e.Kind != core.RefinementContradicts {
					in.Tainted = true
				}
			}
		}
	}
	for _, pr := range in.PremiseRefs {
		sh := strings.TrimSpace(pr.Shard)
		if sh == "" {
			sh = in.Shard
		}
		if pr.Seq > 0 {
			if tgt, err := s.db.GetFragment(sh, pr.Seq); err == nil {
				if tgt.Level > minFloor {
					minFloor = tgt.Level
				}
				if tgt.Level > derivedFloor {
					derivedFloor = tgt.Level
				}
				if tgt.Tainted {
					in.Tainted = true
				}
			}
		}
	}
	if in.AllowOperatorReclassify && derivedFloor > in.Level {
		return fmt.Errorf("cannot lower access below source note level (L%d) — change the linked source note's access first", derivedFloor)
	}
	if minFloor <= in.Level {
		return nil
	}
	in.Level = minFloor
	writePrincipal := ownerPrincipal()
	if in.Principal != nil && in.Principal.ID != "" {
		writePrincipal = *in.Principal
	}
	if dec, aErr := s.AuthorizeAction(writePrincipal, "write", policy.Resource{
		Type:  "Fragment",
		ID:    in.Shard + "#new",
		Level: int64(in.Level),
		Shard: in.Shard,
		Class: in.Class,
	}); aErr != nil || !dec.Allow {
		if aErr != nil {
			return fmt.Errorf("memory: access write policy error at premise floor %d: %w", in.Level, aErr)
		}
		return fmt.Errorf("memory: premise level floor %d exceeds principal write clearance %d", in.Level, writePrincipal.Level)
	}
	return nil
}

// ReclassifyFragmentOperator appends a new operator-authorized revision of (shard, seq) at newLevel
// (Public = 0, Working Memory = 25, Locked Vault = 80), preserving derived-premise level floors so a derived
// note can never be downgraded below an active higher-clearance premise.
func (s *Service) ReclassifyFragmentOperator(ctx context.Context, shard string, seq int64, newLevel int) (*RememberResult, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("memory: service unavailable")
	}
	if newLevel < 0 || newLevel > 100 {
		return nil, fmt.Errorf("memory: invalid access level %d (must be 0..100)", newLevel)
	}
	if err := ValidateShardName(shard, false); err != nil {
		return nil, err
	}
	rec, err := s.db.GetFragment(shard, seq)
	if err != nil {
		return nil, fmt.Errorf("memory: fragment %s#%d not found: %w", shard, seq, err)
	}
	if rec.Forgotten {
		return nil, fmt.Errorf("memory: fragment %s#%d is forgotten", shard, seq)
	}
	var rawPlain string
	if rec.LatticeEpoch > 0 {
		p, ok := s.OpenLocalFragmentPreview(ctx, rec)
		if !ok || strings.TrimSpace(p) == "" {
			return nil, fmt.Errorf("memory: could not decrypt fragment %s#%d for reclassification", shard, seq)
		}
		rawPlain = p
	} else {
		rawPlain = string(rec.Data)
	}
	_, _, refines, projectedPlain := s.InspectDashboardFragmentClaims(rec, rawPlain)
	text := strings.TrimSpace(projectedPlain)
	if text == "" {
		text = strings.TrimSpace(rawPlain)
	}
	if text == "" {
		return nil, fmt.Errorf("memory: fragment %s#%d has no active text to reclassify", shard, seq)
	}

	var keepDerived []core.RefinementEdge
	for _, e := range refines {
		if e.Kind != core.RefinementDerivedFrom {
			continue
		}
		tSh := e.TargetShard
		if tSh == "" {
			tSh = shard
		}
		if e.TargetSeq > 0 {
			if parent, gErr := s.db.GetFragment(tSh, e.TargetSeq); gErr == nil && !parent.Forgotten && parent.Level > newLevel {
				return nil, fmt.Errorf("cannot lower access below linked source note %s#%d (L%d) — change the source note's access first", tSh, e.TargetSeq, parent.Level)
			}
		}
		keepDerived = append(keepDerived, e)
	}

	p := ownerPrincipal()
	res, err := s.Remember(ctx, RememberInput{
		Shard:                   shard,
		Path:                    rec.Path,
		MediaType:               rec.MediaType,
		Text:                    text,
		Level:                   newLevel,
		Class:                   rec.Class,
		BorgGroup:               rec.BorgGroup,
		Refines:                 keepDerived,
		Principal:               &p,
		Supersedes:              seq,
		Tainted:                 rec.Tainted,
		Distilled:               rec.Distilled,
		AllowOperatorReclassify: true,
		CommitMessage:           fmt.Sprintf("change access scope L%d -> L%d", rec.Level, newLevel),
	})
	if err != nil {
		return nil, err
	}
	return res, nil
}

func (s *Service) buildRememberTxParams(ctx context.Context, in RememberInput, branch, normPath string, resolvedRefines []core.RefinementEdge) (rememberTxParams, error) {
	if err := s.checkRememberOntologyConsistency(ctx, &in, resolvedRefines); err != nil {
		return rememberTxParams{}, err
	}
	src := in.Source
	if src == "" {
		src = "agent"
	}
	class := in.Class
	if class == "" {
		class = "general"
	}
	useCLKA := !in.Public && in.BorgGroup == "" && !IsSystemShard(in.Shard)
	isEncrypted := in.BorgGroup != "" || useCLKA

	modelID := s.modelID.Provider + "/" + s.modelID.Release
	if override := strings.TrimSpace(in.ModelIDOverride); override != "" {
		if len(override) > 128 {
			override = override[:128]
		}
		modelID = override
	}
	signerPubHex, signerEpoch := s.activeSignerIdentity(ctx)
	if signerPubHex == "" {
		return rememberTxParams{}, errors.New("memory: signing public key unavailable for provenance")
	}
	now := time.Now().Unix()
	var notBeforeH uint32
	var notBeforeHash string
	if s.port != nil {
		if h, bh, ok := s.port.LatestCachedTip(); ok {
			notBeforeH = h
			notBeforeHash = bh
		}
	}
	prov := core.Provenance{
		Source:             src,
		Time:               now,
		ModelID:            modelID,
		Modality:           in.Modality,
		Refines:            resolvedRefines,
		CodePins:           in.CodePins,
		SignerPub:          signerPubHex,
		SignerEpoch:        signerEpoch,
		NotBeforeHeight:    notBeforeH,
		NotBeforeBlockHash: notBeforeHash,
	}

	mediaType := strings.TrimSpace(in.MediaType)
	data, contentSHA, chirpURL, err := s.prepareRememberPayload(in, normPath, isEncrypted)
	if err != nil {
		return rememberTxParams{}, err
	}

	sigBytes, err := s.signerSignDigest(ctx, core.ProvenanceDigest(data, prov))
	if err != nil {
		return rememberTxParams{}, fmt.Errorf("memory: sign provenance: %w", err)
	}
	prov.Signature = sigBytes
	hdp := core.ComputeHDPV2(data, prov)
	hdpHex := core.ToHex(hdp)

	rec := store.FragmentRecord{
		Shard:         in.Shard,
		HDP:           hdpHex,
		Data:          data,
		Provenance:    core.SerializeProvenance(prov),
		Level:         in.Level,
		Class:         class,
		Public:        !isEncrypted,
		Supersedes:    in.Supersedes,
		Tainted:       in.Tainted,
		CreatedAt:     now,
		Path:          normPath,
		MediaType:     mediaType,
		ChirpURL:      chirpURL,
		ContentSHA256: hex.EncodeToString(contentSHA),
	}
	if err := s.sealRememberFragment(ctx, in, hdp, data, useCLKA, &rec); err != nil {
		return rememberTxParams{}, err
	}
	dataHashHex := hex.EncodeToString(core.SHA256(data))
	if len(contentSHA) == 32 {
		dataHashHex = hex.EncodeToString(contentSHA)
	}
	var atomicClaims []protocol.AtomicClaim
	if !IsSystemShard(in.Shard) && len(in.Blob) == 0 && len(data) > 0 {
		if len(in.Claims) > 0 {
			explicit := make([]protocol.ExplicitClaimInput, len(in.Claims))
			for i, cs := range in.Claims {
				explicit[i] = protocol.ExplicitClaimInput{Text: cs.Text, Literal: cs.Literal, Assertion: cs.Assertion}
			}
			atomicClaims = populateCompiledAssertions(protocol.BuildExplicitAtomicClaims(string(data), explicit))
		} else {
			atomicClaims = populateCompiledAssertions(protocol.SegmentAtomicClaims(string(data)))
		}
	}

	mpe, mErr := buildCommittedFragmentMPE(fragmentMPESpec{
		shard:       in.Shard,
		hdpHex:      hdpHex,
		hdpBytes:    hdp,
		prov:        prov,
		level:       in.Level,
		class:       class,
		relPath:     normPath,
		mediaType:   mediaType,
		chirpURL:    rec.ChirpURL,
		dataHashHex: dataHashHex,
		claims:      atomicClaims,
		encrypted:   isEncrypted,
		data:        data,
	})
	if mErr != nil || mpe == nil {
		return rememberTxParams{}, fmt.Errorf("memory: build L1 MPE commitment: %w", mErr)
	}
	rec.MPERoot = mpe.RootHex
	rec.Distilled = in.Distilled
	rec.RecordClass = core.RecordClassFragment
	rec.SessionID = strings.TrimSpace(in.SessionID)
	if len(in.DerivedFromIDs) > 0 {
		rec.DerivedFromIDs = append([]string(nil), in.DerivedFromIDs...)
	} else if rec.SessionID != "" && s.db != nil {
		if sessTraces, tErr := s.db.ListSessionTraces(in.Shard, rec.SessionID, 8); tErr == nil && len(sessTraces) > 0 {
			tip := sessTraces[len(sessTraces)-1]
			if tip.TraceID != "" {
				rec.DerivedFromIDs = []string{tip.TraceID}
			}
		}
	}
	if in.Extra != nil && strings.TrimSpace(in.Extra["ontologyId"]) != "" {
		rec.OntologyID = strings.ToLower(strings.TrimSpace(in.Extra["ontologyId"]))
	}
	populateRememberTriplesJSON(in, isEncrypted, &rec)

	genPub, genID, preBuiltBlob, err := s.prepareRememberRepoMeta(ctx, in, normPath, data, rec)
	if err != nil {
		return rememberTxParams{}, err
	}

	policyHashHex := ""
	if pc := s.PolicyCommit(); pc != nil {
		policyHashHex = pc.Hash
	}
	return rememberTxParams{
		in: in, branch: branch, normPath: normPath, mediaType: mediaType,
		commitMsg: strings.TrimSpace(in.CommitMessage), isEncrypted: isEncrypted, now: now,
		data: data, contentSHA: contentSHA, prov: prov, hdp: hdp, hdpHex: hdpHex,
		mpeRootBytes: mpe.Root, rec: rec,
		preBuiltBlob: preBuiltBlob, genPub: genPub, genID: genID,
		authorPubHex: s.commitAuthorPubHex(ctx), policyHashHex: policyHashHex, ontologyHashHex: s.OntologyHead(),
		claims: atomicClaims,
	}, nil
}

// Remember commits a provenance-signed fragment (text, semantic triples, or volumetric blob) into a
// Memory Repo with private-by-default CLKA encryption, cryptographic Knowledge DAG refinement edges,
// an atomic Git/Metanet CommitObject + Merkle Automaton TransitionRecord + unified core.ComputeLeaf,
// and optional immediate BSV NektarAnchor.Append().
func (s *Service) Remember(ctx context.Context, in RememberInput) (*RememberResult, error) {
	prep, err := s.prepareRememberItem(ctx, in)
	if err != nil {
		return nil, err
	}
	out, txErr := s.coalescePersistRemember(ctx, prep.in.Shard, prep.txParams)
	if txErr != nil {
		return nil, txErr
	}
	return s.finalizeRememberOutcome(ctx, prep, out, false, false)
}
