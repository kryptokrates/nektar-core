package memengine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-core/core"
	policy "github.com/kryptokrates/nektar-core/guard"
	"github.com/kryptokrates/nektar-core/lattice"
	"github.com/kryptokrates/nektar-core/memrepo"
	"github.com/kryptokrates/nektar-core/store"

	"github.com/kryptokrates/nektar-core/merkle"
)

// commitSnapshotOpts supplies optional preserved tree entries & Git identity metadata to commitFileSnapshotWithOpts.
type commitSnapshotOpts struct {
	// PreservedEntries are pre-built TreeEntries (e.g. untouched encrypted or imported CHIRP blobs)
	// copied verbatim into the new tree without re-hashing or writing plaintext blobs.
	PreservedEntries map[string]memrepo.TreeEntry
	// ExistingEntries carries prior Level/Class/Encrypted metadata for files whose bytes are updated/kept.
	ExistingEntries map[string]memrepo.TreeEntry
	// ExistingByContent maps "path\x00contentSha256" -> exact persisted TreeEntry so unchanged CLKA blobs keep their BlobHash.
	ExistingByContent map[string]memrepo.TreeEntry
	// GitMeta preserves client Git author/committer/message metadata when present.
	GitMeta *memrepo.GitCommitMeta
	// CallerHoldsLock indicates caller already holds s.lockShard(repo).
	CallerHoldsLock bool
	// ExpectedHead optionally enforces CAS on the target branch head inside RunRepoTx.
	ExpectedHead string
	// HasExpectedHead enables CAS check even when ExpectedHead == "" (new branch).
	HasExpectedHead bool
	// GenesisPub / GenesisShardID optionally supply pre-resolved repo genesis metadata when inside an active RepoTx.
	GenesisPub     string
	GenesisShardID string
	// SkipSyntheticFragment skips inserting a synthetic fragment row when the caller already imported real fragments
	// in the same RepoTx (creating only the signed 2-parent merge CommitObject + TransitionRecord + branch HEAD).
	SkipSyntheticFragment bool
	// ForceTainted marks any synthetic snapshot fragment as Tainted (preventing taint-washing on
	// blob-only archive imports or merges from quarantined fork/* branches).
	ForceTainted bool
}

type preparedFileSnapshot struct {
	now          int64
	blobsToSave  []*memrepo.BlobObject
	bucketTrees  map[string]memrepo.TreeObject
	rootTree     *memrepo.TreeObject
	treeRaw      []byte
	msg          string
	class        string
	payload      []byte
	prov         core.Provenance
	provBytes    []byte
	hdp          []byte
	hdpHex       string
	mpe          *merkle.MPE
	authorPubHex string
	policyHash   string
	ontologyHash string
	gitMeta      *memrepo.GitCommitMeta
}

func (s *Service) buildEncryptedSnapshotEntry(
	ctx context.Context,
	repo, normP string,
	raw []byte,
	prev memrepo.TreeEntry,
	opts *commitSnapshotOpts,
) (*memrepo.BlobObject, memrepo.TreeEntry, error) {
	sum := sha256.Sum256(raw)
	sumHex := hex.EncodeToString(sum[:])
	epoch := uint64(1)
	if s.lattice != nil {
		epoch = s.lattice.CurrentEpoch(repo)
	}
	privDigest, pdErr := s.computePrivateContentDigest(ctx, repo, epoch, prev.Level, raw)
	if pdErr != nil {
		return nil, memrepo.TreeEntry{}, pdErr
	}
	if opts != nil && len(opts.ExistingByContent) > 0 {
		if exact, ok := opts.ExistingByContent[normP+"\x00"+privDigest]; ok && exact.BlobHash != "" {
			return nil, exact, nil
		}
		if exact, ok := opts.ExistingByContent[normP+"\x00"+sumHex]; ok && exact.BlobHash != "" {
			return nil, exact, nil
		}
	}
	if prev.ContentSHA256 != "" && (strings.EqualFold(prev.ContentSHA256, privDigest) || strings.EqualFold(prev.ContentSHA256, sumHex)) && prev.BlobHash != "" {
		return nil, prev, nil
	}
	cls := prev.Class
	if cls == "" {
		cls = "general"
	}
	sctx := s.buildLatticeSealContext(repo, "gitblob:"+normP, time.Now().Unix())
	dom := s.resolveSnapshotBlobDomain(prev.BlobHash)
	env, ck, sErr := s.lattice.SealFragmentGGM(ctx, lattice.GGMSealInput{
		Shard:       repo,
		Level:       prev.Level,
		Domain:      dom,
		SealContext: sctx,
		ContentID:   sum,
		Plaintext:   raw,
	})
	core.Zero32Array(&ck)
	if sErr != nil {
		return nil, memrepo.TreeEntry{}, fmt.Errorf("memory: re-seal merged file %q: %w", normP, sErr)
	}
	km, _ := json.Marshal(env)
	b, err := memrepo.BuildEncryptedBlobWithMeta(normP, "", int64(len(raw)), privDigest, "", "", 0, env.Epoch, km, prev.Level, cls)
	if err != nil {
		return nil, memrepo.TreeEntry{}, err
	}
	return b, treeEntryFromBlob(b), nil
}

func (s *Service) resolveSnapshotBlobDomain(blobHash string) string {
	if blobHash == "" || s.db == nil {
		return lattice.DefaultDomain
	}
	_, rawObj, gErr := s.db.GetMemObject(blobHash)
	if gErr != nil || len(rawObj) == 0 {
		return lattice.DefaultDomain
	}
	var prevBlob memrepo.BlobObject
	if json.Unmarshal(rawObj, &prevBlob) != nil || len(prevBlob.KeyedMeta) == 0 {
		return lattice.DefaultDomain
	}
	var prevEnv lattice.SealedEnvelope
	if json.Unmarshal(prevBlob.KeyedMeta, &prevEnv) != nil {
		return lattice.DefaultDomain
	}
	if dom := strings.TrimSpace(prevEnv.Domain); dom != "" {
		return dom
	}
	return lattice.DefaultDomain
}

func (s *Service) buildSnapshotFileEntry(
	ctx context.Context,
	repo, normP string,
	raw []byte,
	existing map[string]memrepo.TreeEntry,
	opts *commitSnapshotOpts,
) (*memrepo.BlobObject, memrepo.TreeEntry, error) {
	prev, hasPrev := existing[normP]
	if hasPrev && prev.Encrypted && s.lattice != nil {
		return s.buildEncryptedSnapshotEntry(ctx, repo, normP, raw, prev, opts)
	}
	lvl := 0
	cls := ""
	if hasPrev {
		lvl = prev.Level
		cls = prev.Class
	}
	b, _, err := memrepo.BuildBlobWithMeta(s.objects, normP, "", raw, len(raw) > memrepo.InlineBlobMaxBytes, lvl, cls)
	if err != nil {
		return nil, memrepo.TreeEntry{}, err
	}
	return b, treeEntryFromBlob(b), nil
}

func treeEntryFromBlob(b *memrepo.BlobObject) memrepo.TreeEntry {
	return memrepo.TreeEntry{
		Mode:          "100644",
		Path:          b.Path,
		BlobHash:      b.BlobHash,
		MediaType:     b.MediaType,
		Size:          b.Size,
		ContentSHA256: b.ContentSHA256,
		ChirpURL:      b.ChirpURL,
		Encrypted:     b.Encrypted,
		Level:         b.Level,
		Class:         b.Class,
	}
}

func (s *Service) prepareFileSnapshot(
	ctx context.Context,
	repo string,
	files map[string][]byte,
	message, class string,
	opts *commitSnapshotOpts,
) (*preparedFileSnapshot, error) {
	now := time.Now().Unix()
	var preserved map[string]memrepo.TreeEntry
	var existing map[string]memrepo.TreeEntry
	var gitMeta *memrepo.GitCommitMeta
	if opts != nil {
		preserved = opts.PreservedEntries
		existing = opts.ExistingEntries
		gitMeta = opts.GitMeta
	}

	blobsToSave := make([]*memrepo.BlobObject, 0, len(files))
	entriesByPath := make(map[string]memrepo.TreeEntry, len(files)+len(preserved))

	for p, pe := range preserved {
		normP, err := memrepo.NormalizePath(p)
		if err != nil {
			return nil, fmt.Errorf("memory: invalid preserved path %q: %w", p, err)
		}
		pe.Path = normP
		entriesByPath[normP] = pe
	}

	for p, raw := range files {
		normP, err := memrepo.NormalizePath(p)
		if err != nil {
			return nil, fmt.Errorf("memory: invalid file path %q: %w", p, err)
		}
		if _, isPreserved := entriesByPath[normP]; isPreserved {
			continue
		}
		b, entry, bErr := s.buildSnapshotFileEntry(ctx, repo, normP, raw, existing, opts)
		if bErr != nil {
			return nil, bErr
		}
		if b != nil {
			blobsToSave = append(blobsToSave, b)
		}
		entriesByPath[normP] = entry
	}

	entries := make([]memrepo.TreeEntry, 0, len(entriesByPath))
	for _, e := range entriesByPath {
		entries = append(entries, e)
	}
	tr, bucketTrees, err := memrepo.BuildShardedTree(entries)
	if err != nil {
		return nil, err
	}
	treeRaw, err := memrepo.EncodeTreeObjectCBOR(*tr)
	if err != nil {
		return nil, err
	}

	msg := strings.TrimSpace(message)
	if msg == "" {
		msg = fmt.Sprintf("Update tree (%d files)", len(entries))
	}

	signerPubHex, signerEpoch := s.activeSignerIdentity(ctx)
	if signerPubHex == "" {
		return nil, errors.New("memory: signing public key unavailable for commit snapshot provenance")
	}
	payload := []byte(fmt.Sprintf("%s\ntree:%s\nfiles:%d", msg, tr.TreeHash, len(entries)))
	prov := core.Provenance{
		Source:      "git:" + class,
		Time:        now,
		ModelID:     s.modelID.Provider + "/" + s.modelID.Release,
		SignerPub:   signerPubHex,
		SignerEpoch: signerEpoch,
	}
	sigBytes, err := s.port.SignDigest(ctx, core.ProvenanceDigest(payload, prov))
	if err != nil {
		return nil, fmt.Errorf("memory: sign commit fragment: %w", err)
	}
	prov.Signature = sigBytes
	provBytes := core.SerializeProvenance(prov)
	hdp := core.ComputeHDPV2(payload, prov)
	hdpHex := core.ToHex(hdp)
	sum := sha256.Sum256(payload)
	mpe, mErr := buildCommittedFragmentMPE(fragmentMPESpec{
		shard:       repo,
		hdpHex:      hdpHex,
		prov:        prov,
		level:       0,
		class:       class,
		mediaType:   "text/plain",
		dataHashHex: hex.EncodeToString(sum[:]),
	})
	if mErr != nil || mpe == nil {
		return nil, fmt.Errorf("memory: build commit fragment MPE: %w", mErr)
	}

	policyHashHex := ""
	if pc := s.PolicyCommit(); pc != nil {
		policyHashHex = pc.Hash
	}
	return &preparedFileSnapshot{
		now:          now,
		blobsToSave:  blobsToSave,
		bucketTrees:  bucketTrees,
		rootTree:     tr,
		treeRaw:      treeRaw,
		msg:          msg,
		class:        class,
		payload:      payload,
		prov:         prov,
		provBytes:    provBytes,
		hdp:          hdp,
		hdpHex:       hdpHex,
		mpe:          mpe,
		authorPubHex: s.commitAuthorPubHex(ctx),
		policyHash:   policyHashHex,
		ontologyHash: s.OntologyHead(),
		gitMeta:      gitMeta,
	}, nil
}

func persistSnapshotObjectsTx(rtx *store.RepoTx, prep *preparedFileSnapshot) error {
	for _, b := range prep.blobsToSave {
		bRaw, mErr := memrepo.EncodeBlobObjectCBOR(*b)
		if mErr != nil {
			return mErr
		}
		if err := rtx.PutMemObject(b.BlobHash, "blob", bRaw, prep.now); err != nil {
			return err
		}
	}
	for _, bt := range prep.bucketTrees {
		btRaw, mErr := memrepo.EncodeTreeObjectCBOR(bt)
		if mErr != nil {
			return mErr
		}
		if err := rtx.PutMemObject(bt.TreeHash, "tree", btRaw, prep.now); err != nil {
			return err
		}
	}
	return rtx.PutMemObject(prep.rootTree.TreeHash, "tree", prep.treeRaw, prep.now)
}

type stepTransitionSpec struct {
	shard        string
	nextTrSeq    int64
	prevQBytes   []byte
	fromPhase    core.AutomatonPhase
	symbol       core.AutomatonSymbol
	inputDigest  []byte
	commitHash   string
	treeHash     string
	policyHash   string
	ontologyHash string
	now          int64
	signerPub    string
	signFn       func([]byte) ([]byte, error)
}

func resolvePrevAutomatonPhase(bodyCBOR []byte) core.AutomatonPhase {
	if len(bodyCBOR) == 0 {
		return core.AutomatonPhaseGenesis
	}
	if dec, err := core.DecodeTransitionCBOR(bodyCBOR); err == nil && dec.ToPhase != "" {
		return core.AutomatonPhase(dec.ToPhase)
	}
	return core.AutomatonPhaseIngested
}

func (s *Service) transitionSignFn(ctx context.Context) func([]byte) ([]byte, error) {
	if s == nil || s.port == nil {
		return nil
	}
	return func(dig []byte) ([]byte, error) { return s.port.SignDigest(ctx, dig) }
}

func buildStepTransition(spec stepTransitionSpec) (store.TransitionRow, []byte, error) {
	commitHashBytes, _ := hex.DecodeString(spec.commitHash)
	treeHashBytes, _ := hex.DecodeString(spec.treeHash)
	var polBytes, ontBytes []byte
	if spec.policyHash != "" {
		polBytes, _ = hex.DecodeString(spec.policyHash)
	}
	if spec.ontologyHash != "" {
		ontBytes, _ = hex.DecodeString(spec.ontologyHash)
	}
	fromPhase := spec.fromPhase
	if fromPhase == "" {
		fromPhase = core.AutomatonPhaseGenesis
	}
	sym := spec.symbol
	if sym == "" {
		sym = core.AutomatonSymRemember
	}
	toPhase, okP := core.EvalAutomatonPhase(fromPhase, sym)
	if !okP {
		return store.TransitionRow{}, nil, fmt.Errorf("memory: invalid automaton transition delta(%q, %q)", fromPhase, sym)
	}
	nextQBytes, qnErr := core.NextStepStateQ(spec.prevQBytes, spec.inputDigest, commitHashBytes, treeHashBytes, polBytes, ontBytes)
	if qnErr != nil {
		return store.TransitionRow{}, nil, fmt.Errorf("memory: compute commit stateQ: %w", qnErr)
	}
	trRec := core.TransitionRecord{
		Shard:        spec.shard,
		Seq:          spec.nextTrSeq,
		PrevStateQ:   spec.prevQBytes,
		InputDigest:  spec.inputDigest,
		NextStateQ:   nextQBytes,
		CommitHash:   commitHashBytes,
		TreeHash:     treeHashBytes,
		PolicyHash:   polBytes,
		OntologyHash: ontBytes,
		Timestamp:    spec.now,
		FromPhase:    string(fromPhase),
		Symbol:       string(sym),
		ToPhase:      string(toPhase),
	}
	if spec.signFn != nil && strings.TrimSpace(spec.signerPub) != "" {
		if sErr := core.SignTransitionRecord(&trRec, strings.ToLower(strings.TrimSpace(spec.signerPub)), spec.signFn); sErr != nil {
			return store.TransitionRow{}, nil, fmt.Errorf("memory: sign commit transition: %w", sErr)
		}
	}
	trHashBytes, trErr := core.ComputeTransitionHash(trRec)
	if trErr != nil {
		return store.TransitionRow{}, nil, fmt.Errorf("memory: compute commit transition hash: %w", trErr)
	}
	trRec.Hash = trHashBytes
	trCBOR, trErr := core.EncodeTransitionCBOR(trRec)
	if trErr != nil {
		return store.TransitionRow{}, nil, fmt.Errorf("memory: encode commit transition CBOR: %w", trErr)
	}
	return store.TransitionRow{
		Shard:        spec.shard,
		Seq:          spec.nextTrSeq,
		Hash:         core.ToHex(trHashBytes),
		PrevQ:        core.ToHex(spec.prevQBytes),
		NextQ:        core.ToHex(nextQBytes),
		CommitHash:   spec.commitHash,
		TreeHash:     spec.treeHash,
		PolicyHash:   spec.policyHash,
		OntologyHash: spec.ontologyHash,
		BodyCBOR:     trCBOR,
		CreatedAt:    spec.now,
	}, trHashBytes, nil
}

type snapshotTxState struct {
	expectedHead string
	commitSeq    int64
	nextTrSeq    int64
	prevQBytes   []byte
	fromPhase    core.AutomatonPhase
}

func resolveSnapshotTxState(rtx *store.RepoTx, repo, branch string, opts *commitSnapshotOpts) (snapshotTxState, error) {
	var st snapshotTxState
	if opts != nil && opts.HasExpectedHead {
		st.expectedHead = opts.ExpectedHead
	} else if curBr, bErr := rtx.GetMemBranch(repo, branch); bErr == nil {
		st.expectedHead = curBr.HeadCommit
	}
	var err error
	if opts == nil || !opts.SkipSyntheticFragment {
		st.commitSeq, err = rtx.NextFragmentSeq(repo)
		if err != nil {
			return snapshotTxState{}, err
		}
	}
	st.nextTrSeq, err = rtx.NextTransitionSeq(repo)
	if err != nil {
		return snapshotTxState{}, err
	}
	prevQHex, prevBody, qErr := rtx.LatestTransitionState(repo)
	if qErr != nil {
		return snapshotTxState{}, qErr
	}
	st.prevQBytes = core.Zero32Bytes()
	if qb := decodeHex32(prevQHex); qb != nil {
		st.prevQBytes = qb
	}
	st.fromPhase = resolvePrevAutomatonPhase(prevBody)
	return st, nil
}

// commitFileSnapshotTx persists a prepared tree snapshot, CommitObject, Branch CAS, TransitionRecord,
// and L1-MPE FragmentRecord inside an already-open RepoTx (enabling atomic multi-step import+merge).
//
//nolint:revive // internal transactional helper with tightly coupled repo snapshot fields
func (s *Service) commitFileSnapshotTx(
	ctx context.Context,
	rtx *store.RepoTx,
	repo, branch string,
	parents []memrepo.ParentRef,
	prep *preparedFileSnapshot,
	genPub, genID string,
	opts *commitSnapshotOpts,
) (memrepo.CommitObject, error) {
	if err := persistSnapshotObjectsTx(rtx, prep); err != nil {
		return memrepo.CommitObject{}, err
	}
	txState, err := resolveSnapshotTxState(rtx, repo, branch, opts)
	if err != nil {
		return memrepo.CommitObject{}, err
	}
	skipSynthetic := opts != nil && opts.SkipSyntheticFragment

	finalized, err := memrepo.FinalizeCommit(memrepo.CommitObject{
		Version:        1,
		Repo:           repo,
		Branch:         branch,
		Seq:            txState.commitSeq,
		Parents:        parents,
		TreeHash:       prep.rootTree.TreeHash,
		AuthorPub:      prep.authorPubHex,
		ModelID:        s.modelID.Provider + "/" + s.modelID.Release,
		PolicyCommit:   prep.policyHash,
		OntologyCommit: prep.ontologyHash,
		Message:        prep.msg,
		Timestamp:      prep.now,
		AnchorN:        -1,
		GitMeta:        prep.gitMeta,
	}, func(digest []byte) ([]byte, error) {
		return s.port.SignDigest(ctx, digest)
	})
	if err != nil {
		return memrepo.CommitObject{}, err
	}

	trRow, trHashBytes, trErr := buildStepTransition(stepTransitionSpec{
		shard:        repo,
		nextTrSeq:    txState.nextTrSeq,
		prevQBytes:   txState.prevQBytes,
		fromPhase:    txState.fromPhase,
		symbol:       core.AutomatonSymSnapshot,
		inputDigest:  prep.hdp,
		commitHash:   finalized.CommitHash,
		treeHash:     prep.rootTree.TreeHash,
		policyHash:   prep.policyHash,
		ontologyHash: prep.ontologyHash,
		now:          prep.now,
		signerPub:    prep.prov.SignerPub,
		signFn:       s.transitionSignFn(ctx),
	})
	if trErr != nil {
		return memrepo.CommitObject{}, trErr
	}
	forceTainted := opts != nil && opts.ForceTainted
	commitHashBytes, _ := hex.DecodeString(finalized.CommitHash)
	leaf := core.ComputeLeaf(core.Fragment{
		Data:           prep.payload,
		Provenance:     prep.prov,
		HDP:            prep.hdp,
		MPERoot:        prep.mpe.Root,
		CommitHash:     commitHashBytes,
		TransitionHash: trHashBytes,
		Level:          0,
		Public:         true,
		Tainted:        forceTainted,
	})
	leafHex := core.ToHex(leaf)
	finalized.FragmentLeaf = leafHex

	if err := rtx.SaveMemCommit(rowFromCommit(finalized)); err != nil {
		return memrepo.CommitObject{}, err
	}
	if err := rtx.CompareAndSwapMemBranch(store.MemBranchRow{
		Repo:           finalized.Repo,
		Branch:         finalized.Branch,
		HeadCommit:     finalized.CommitHash,
		GenesisPub:     genPub,
		GenesisShardID: genID,
		UpdatedAt:      finalized.Timestamp,
	}, txState.expectedHead); err != nil {
		return memrepo.CommitObject{}, err
	}
	if err := rtx.SaveTransition(trRow); err != nil {
		return memrepo.CommitObject{}, err
	}
	if !skipSynthetic {
		if _, _, err := rtx.AppendFragment(store.FragmentRecord{
			Shard:          repo,
			HDP:            prep.hdpHex,
			Leaf:           leafHex,
			MPERoot:        prep.mpe.RootHex,
			CommitHash:     finalized.CommitHash,
			TransitionHash: trRow.Hash,
			Data:           prep.payload,
			Provenance:     prep.provBytes,
			Level:          0,
			Class:          prep.class,
			Public:         true,
			Tainted:        forceTainted,
			BatchN:         -1,
			LeafIndex:      -1,
			CreatedAt:      prep.now,
		}); err != nil {
			return memrepo.CommitObject{}, err
		}
	}
	return finalized, nil
}

type commitSnapshotReq struct {
	repo       string
	branch     string
	files      map[string][]byte
	parents    []memrepo.ParentRef
	message    string
	class      string
	autoAnchor bool
	principal  *policy.Principal
	opts       *commitSnapshotOpts
}

// commitFileSnapshotWithOpts atomically persists a full tree snapshot, records a signed L1-MPE canonical leaf
// fragment record for anchoring, signs the CommitObject, updates the branch head, and optionally anchors.
func (s *Service) commitFileSnapshotWithOpts(ctx context.Context, req commitSnapshotReq) (*memrepo.CommitObject, error) {
	if err := s.authorizeRepoWrite(req.repo, req.repo+"#commit", req.class, req.principal); err != nil {
		return nil, err
	}
	prep, err := s.prepareFileSnapshot(ctx, req.repo, req.files, req.message, req.class, req.opts)
	if err != nil {
		return nil, err
	}

	var genPub, genID string
	switch {
	case req.opts != nil && req.opts.GenesisPub != "" && req.opts.GenesisShardID != "":
		genPub, genID = req.opts.GenesisPub, req.opts.GenesisShardID
	default:
		if br, bErr := s.db.GetMemBranch(req.repo, "main"); bErr == nil && br.GenesisPub != "" && br.GenesisShardID != "" {
			genPub, genID = br.GenesisPub, br.GenesisShardID
		} else {
			anchors, _ := s.db.ListAnchors(req.repo)
			genPub, genID, _ = s.resolveRepoGenesis(ctx, req.repo, anchors)
		}
	}

	callerHoldsLock := req.opts != nil && req.opts.CallerHoldsLock
	var unlockShard func()
	if !callerHoldsLock {
		unlockShard = s.lockShard(req.repo)
	}
	var c memrepo.CommitObject
	txErr := s.db.RunRepoTx(func(rtx *store.RepoTx) error {
		var cErr error
		c, cErr = s.commitFileSnapshotTx(ctx, rtx, req.repo, req.branch, req.parents, prep, genPub, genID, req.opts)
		return cErr
	})
	if unlockShard != nil {
		unlockShard()
	}
	if txErr != nil {
		return nil, txErr
	}

	if req.autoAnchor {
		batch, aErr := s.AnchorShard(ctx, req.repo)
		if aErr != nil {
			return &c, aErr
		}
		if batch != nil {
			c.AnchorTxID = batch.TxID
			c.AnchorN = batch.N
		}
	} else {
		s.notifyRemember(req.repo)
	}
	return &c, nil
}
