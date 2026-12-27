package memengine

import (
	"context"
	"encoding/hex"
	"fmt"
	"github.com/kryptokrates/nektar-core/core"
	policy "github.com/kryptokrates/nektar-core/guard"
	"github.com/kryptokrates/nektar-core/memrepo"
	"github.com/kryptokrates/nektar-core/store"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-core/merkle"
)

// PacketExportOpts controls canonical MemoryPacket generation.
type PacketExportOpts struct {
	SelfContained   bool                                                                 // default true: inline volumetric CHIRP blobs as <=1 MiB chunks
	WrapDEK         func(dek []byte) (wrappedDEK []byte, recipientPub string, err error) // optional mode 0x01 outer AEAD key wrapper
	RecipientPubHex string                                                               // optional recipient pubkey recorded in outer AEAD envelope header
	SignExport      bool                                                                 // default true: sign PacketTrailer digest with node signing key
	Principal       *policy.Principal                                                    // optional Cedar principal (defaults to owner)
	DisallowBorg    bool                                                                 // when true, redact Borg-encrypted blobs as stubs
	StoreInChirp    bool                                                                 // when true, also store packet bytes in CHIRP
}

// PacketExportResult summarizes an exported canonical MemoryPacket.
type PacketExportResult struct {
	Repo           string `json:"repo"`
	Branch         string `json:"branch"`
	BaseCommit     string `json:"baseCommit,omitempty"`
	HeadCommit     string `json:"headCommit,omitempty"`
	GenesisShardID string `json:"genesisShardId,omitempty"`
	ChirpURL       string `json:"chirpUrl,omitempty"`
	RootHex        string `json:"rootHex,omitempty"`
	CommitCount    int    `json:"commitCount"`
	BlobCount      int    `json:"blobCount"`
	AnchorCount    int    `json:"anchorCount"`
	SizeBytes      int    `json:"sizeBytes"`
	// PIIFlagged lists readable outbound notes where the scrubber detected personal data (emails, phone
	// numbers, IBANs, local paths, private IPs). They are reported, never silently mutated.
	PIIFlagged []string `json:"piiFlagged,omitempty"`
}

// PacketImportOpts controls capsule import authorization, decryption, and 3-way merge behavior.
type PacketImportOpts struct {
	Principal     *policy.Principal
	UnwrapDEK     func(memrepo.PacketEnvelopeHeader) ([]byte, error)
	MergeStrategy string            // "" | "auto" (3-way, quarantine on conflict) | "ours" | "theirs" | "quarantine"
	Resolutions   map[string]string // optional per-path conflict resolutions
}

// PacketImportResult summarizes a verified canonical MemoryPacket import (or fork/merge).
type PacketImportResult struct {
	Repo             string                       `json:"repo"`
	Branch           string                       `json:"branch"`
	ImportedCommits  int                          `json:"importedCommits"`
	ImportedFrags    int                          `json:"importedFragments"`
	ImportedSeqs     []int64                      `json:"importedSeqs,omitempty"`
	MergeCommitHash  string                       `json:"mergeCommitHash,omitempty"`
	QuarantineBranch string                       `json:"quarantineBranch,omitempty"`
	MergeConflicts   []memrepo.MergeConflict      `json:"mergeConflicts,omitempty"`
	Verification     *memrepo.PacketVerifyReport `json:"verification"`
}

// PacketInspectResult is a read-only offline verification & preview summary of a MemoryPacket.
type PacketInspectResult struct {
	Repo           string                        `json:"repo"`
	Branch         string                        `json:"branch"`
	GenesisPub     string                        `json:"genesisPub,omitempty"`
	GenesisShardID string                        `json:"genesisShardId,omitempty"`
	OwnerPub       string                        `json:"ownerPub,omitempty"`
	HeadCommit     string                        `json:"headCommit,omitempty"`
	ExportedAt     int64                         `json:"exportedAt"`
	Verification   *memrepo.PacketVerifyReport  `json:"verification"`
	Commits        []memrepo.CommitObject        `json:"commits"`
	Tree           *memrepo.TreeObject           `json:"tree,omitempty"`
	Blobs          map[string]memrepo.BlobObject `json:"blobs,omitempty"`
	Anchors        []RepoAnchorSummary           `json:"anchors,omitempty"`
	LocalExists    bool                          `json:"localExists"`
	DiffVsLocal    []memrepo.TreeDiffEntry       `json:"diffVsLocal,omitempty"`
}

type deltaAnchorSlice struct {
	anchors           []store.BatchAnchor
	baseAnchorN       int64
	baseAnchorTxID    string
	baseMmrRoot       []byte
	anchorConsistency *merkle.MMRConsistencyProof
}

func (s *Service) slicePacketDeltaAnchors(sinceCommit string, allAnchors []store.BatchAnchor) deltaAnchorSlice {
	res := deltaAnchorSlice{
		anchors:     allAnchors,
		baseAnchorN: -1,
	}
	if sinceCommit == "" || len(allAnchors) == 0 {
		return res
	}
	baseRow, bErr := s.db.GetMemCommit(sinceCommit)
	if bErr != nil || baseRow.AnchorN < 0 {
		return res
	}
	var baseAnc *store.BatchAnchor
	deltaAnchors := make([]store.BatchAnchor, 0)
	allRoots := make([][]byte, 0, len(allAnchors))
	for i := range allAnchors {
		rBytes, _ := hex.DecodeString(allAnchors[i].RootHex)
		allRoots = append(allRoots, rBytes)
		switch {
		case allAnchors[i].N == baseRow.AnchorN && (baseRow.AnchorTxID == "" || allAnchors[i].TxID == baseRow.AnchorTxID):
			cp := allAnchors[i]
			baseAnc = &cp
		case allAnchors[i].N > baseRow.AnchorN:
			deltaAnchors = append(deltaAnchors, allAnchors[i])
		}
	}
	if baseAnc == nil {
		return res
	}
	res.baseAnchorN = baseAnc.N
	res.baseAnchorTxID = baseAnc.TxID
	if baseAnc.MmrRoot != "" {
		res.baseMmrRoot, _ = hex.DecodeString(baseAnc.MmrRoot)
	}
	res.anchors = deltaAnchors
	if len(deltaAnchors) > 0 && baseAnc.N >= -1 && deltaAnchors[0].N >= -1 {
		if mmr, mErr := merkle.NewMMR(allRoots); mErr == nil {
			baseCount := uint64(baseAnc.N + 1)          //nolint:gosec // guarded >= 0 above
			firstDeltaCount := uint64(deltaAnchors[0].N + 1) //nolint:gosec // guarded >= 0 above
			if cp, pErr := mmr.ProveConsistency(baseCount, firstDeltaCount); pErr == nil && cp != nil {
				res.anchorConsistency = cp
			}
		}
	}
	return res
}

func (s *Service) filterPacketActiveFragments(
	frags []store.FragmentRecord,
	sinceCommit string,
	commitSeqSet map[int64]bool,
	commitHashSet map[string]bool,
	principal policy.Principal,
	disallowBorg bool,
) []store.FragmentRecord {
	s.mu.RLock()
	_ = s.policyText
	s.mu.RUnlock()

	activeFrags := make([]store.FragmentRecord, 0, len(frags))
	for _, f := range frags {
		if f.Forgotten {
			if f.BatchN >= 0 && (sinceCommit == "" || commitSeqSet[f.Seq] || commitHashSet[f.CommitHash]) {
				activeFrags = append(activeFrags, store.FragmentRecord{
					Shard:      f.Shard,
					Seq:        f.Seq,
					HDP:        f.HDP,
					Leaf:       f.Leaf,
					PrevLeaf:   f.PrevLeaf,
					ChainHash:  f.ChainHash,
					CommitHash: f.CommitHash,
					BatchN:     f.BatchN,
					LeafIndex:  f.LeafIndex,
					AnchorTxID: f.AnchorTxID,
					Forgotten:  true,
				})
			}
			continue
		}
		if sinceCommit != "" && !commitSeqSet[f.Seq] && !commitHashSet[f.CommitHash] {
			continue
		}
		if disallowBorg && f.BorgGroup != "" {
			continue
		}
		dec, aErr := s.AuthorizeAction(principal, "read", policy.Resource{
			Type:  "Fragment",
			ID:    fmt.Sprintf("%s#%d", f.Shard, f.Seq),
			Level: int64(f.Level),
			Shard: f.Shard,
			Class: f.Class,
		})
		if aErr != nil || !dec.Allow {
			continue
		}
		activeFrags = append(activeFrags, f)
	}
	return activeFrags
}

func (s *Service) collectPacketTransitions(repo, sinceCommit string, commitHashSet map[string]bool) ([]core.TransitionRecord, []byte) {
	trRows, tErr := s.db.ListAllTransitions(repo)
	if tErr != nil || len(trRows) == 0 {
		return nil, nil
	}
	var transitions []core.TransitionRecord
	for _, trRow := range trRows {
		if sinceCommit != "" && !commitHashSet[trRow.CommitHash] {
			continue
		}
		if dec, dErr := core.DecodeTransitionCBOR(trRow.BodyCBOR); dErr == nil {
			transitions = append(transitions, dec)
		}
	}
	var baseStateQ []byte
	if sinceCommit != "" && len(transitions) > 0 && len(transitions[0].PrevStateQ) == 32 {
		baseStateQ = append([]byte(nil), transitions[0].PrevStateQ...)
	}
	return transitions, baseStateQ
}

func (s *Service) collectSinceCommitTreeBlobs(sinceCommit string) map[string]bool {
	trimmed := strings.TrimSpace(sinceCommit)
	if trimmed == "" {
		return nil
	}
	baseRow, bErr := s.db.GetMemCommit(trimmed)
	if bErr != nil || baseRow.TreeHash == "" {
		return nil
	}
	baseTr, tErr := s.loadTreeObject(baseRow.TreeHash)
	if tErr != nil || baseTr == nil {
		return nil
	}
	skipBlobs := make(map[string]bool, len(baseTr.Entries))
	for _, e := range baseTr.Entries {
		if e.BlobHash != "" {
			skipBlobs[e.BlobHash] = true
		}
	}
	return skipBlobs
}

// buildMemoryPacket assembles a self-verifying MemoryPacket (full or incremental sinceCommit..head delta)
// preserving exact TreeHashes, emitting hash-preserving BlobStubs for redacted/forgotten blobs,
// embedding CBOR Merkle Automaton TransitionRecords, and constructing MMR consistency proofs for deltas.
func (s *Service) buildMemoryPacket(
	ctx context.Context,
	repo, branch, sinceCommit string,
	principal policy.Principal,
	disallowBorg bool,
) (*memrepo.MemoryPacket, error) {
	if err := ValidateShardName(repo, false); err != nil {
		return nil, err
	}
	brName, err := memrepo.NormalizeBranch(branch)
	if err != nil {
		return nil, err
	}
	if principal.ID == "" {
		principal = ownerPrincipal()
	}

	var headCommitHash string
	if br, bErr := s.db.GetMemBranch(repo, brName); bErr == nil && br.HeadCommit != "" {
		headCommitHash = br.HeadCommit
	}
	chrono := s.collectReachableCommitsTopo(headCommitHash, sinceCommit)
	if len(chrono) == 0 && sinceCommit == "" {
		rows, err := s.db.ListAllMemCommits(repo)
		if err != nil {
			return nil, err
		}
		for _, r := range rows {
			if r.Branch == brName {
				chrono = append(chrono, commitFromRow(r))
			}
		}
	}

	// On incremental delta exports (sinceCommit != ""), omit unchanged blobs that already
	// exist at sinceCommit so adding 1 note to a 1M-token Memory ships only the new/modified
	// blob(s) instead of re-exporting the entire corpus!
	skipBlobs := s.collectSinceCommitTreeBlobs(sinceCommit)
	trees, blobs, _ := s.collectPacketDAGObjectsSkipping(repo, chrono, principal, disallowBorg, false, skipBlobs)
	allAnchors, _ := s.db.ListAnchors(repo)
	frags, _ := s.db.ListFragments(repo)

	commitSeqSet := make(map[int64]bool, len(chrono))
	commitHashSet := make(map[string]bool, len(chrono))
	for _, c := range chrono {
		commitHashSet[c.CommitHash] = true
		if c.Seq > 0 {
			commitSeqSet[c.Seq] = true
		}
	}

	delta := s.slicePacketDeltaAnchors(sinceCommit, allAnchors)
	activeFrags := s.filterPacketActiveFragments(frags, sinceCommit, commitSeqSet, commitHashSet, principal, disallowBorg)
	transitions, baseStateQ := s.collectPacketTransitions(repo, sinceCommit, commitHashSet)

	genPub, genID, _ := s.resolveRepoGenesis(ctx, repo, allAnchors)
	headHash := ""
	if len(chrono) > 0 {
		headHash = chrono[len(chrono)-1].CommitHash
	}
	return &memrepo.MemoryPacket{
		Format:            memrepo.MemoryPacketFormat,
		Network:           s.port.Network(),
		Repo:              repo,
		Branch:            brName,
		GenesisPub:        genPub,
		GenesisShardID:    genID,
		OwnerPub:          s.port.IdentityPubHex(),
		BaseCommit:        sinceCommit,
		HeadCommit:        headHash,
		BaseAnchorN:       delta.baseAnchorN,
		BaseAnchorTxID:    delta.baseAnchorTxID,
		BaseStateQ:        baseStateQ,
		BasePhase:         basePhaseFromTransitions(baseStateQ, transitions),
		BaseMmrRoot:       delta.baseMmrRoot,
		ExportedAt:        time.Now().Unix(),
		Commits:           chrono,
		Trees:             trees,
		Blobs:             blobs,
		Transitions:       transitions,
		Anchors:           delta.anchors,
		AnchorConsistency: delta.anchorConsistency,
		Fragments:         activeFrags,
		BatchProofs:       s.buildPacketBatchProofs(repo, delta.anchors, activeFrags, chrono),
	}, nil
}

func (s *Service) packetEncodeOpts(ctx context.Context, opts *PacketExportOpts) memrepo.PacketEncodeOpts {
	selfContained := true
	signExport := true
	var wrapDEK func(dek []byte) ([]byte, string, error)
	var recipPub string
	if opts != nil {
		selfContained = opts.SelfContained
		signExport = opts.SignExport
		wrapDEK = opts.WrapDEK
		recipPub = opts.RecipientPubHex
	}
	enc := memrepo.PacketEncodeOpts{
		SelfContained: selfContained,
		Objects:       s.objects,
		WrapDEK:       wrapDEK,
		RecipientPub:  recipPub,
	}
	if signExport && s.port != nil {
		enc.SignerPub = s.commitAuthorPubHex(ctx)
		enc.SignDigest = func(digest []byte) ([]byte, error) {
			return s.port.SignDigest(ctx, digest)
		}
	}
	return enc
}

// ExportPacketStream streams a canonical MemoryPacket directly to w.
func (s *Service) ExportPacketStream(ctx context.Context, w io.Writer, repo, branch, sinceCommit string, opts *PacketExportOpts) (*PacketExportResult, error) {
	principal := ownerPrincipal()
	disallowBorg := false
	if opts != nil {
		if opts.Principal != nil && opts.Principal.ID != "" {
			principal = *opts.Principal
		}
		disallowBorg = opts.DisallowBorg
	}
	capObj, err := s.buildMemoryPacket(ctx, repo, branch, sinceCommit, principal, disallowBorg)
	if err != nil {
		return nil, err
	}
	if err := s.populatePacketOriginsAndHops(ctx, capObj, ForwardMemoryPacketOpts{Repo: repo, OwnerSync: principal.Level >= ownerPrincipal().Level}); err != nil {
		return nil, err
	}
	encOpts := s.packetEncodeOpts(ctx, opts)
	cw := &countingWriter{w: w}
	if err := memrepo.WriteMemoryPacket(cw, capObj, encOpts); err != nil {
		return nil, err
	}
	return &PacketExportResult{
		Repo:           capObj.Repo,
		Branch:         capObj.Branch,
		BaseCommit:     capObj.BaseCommit,
		HeadCommit:     capObj.HeadCommit,
		GenesisShardID: capObj.GenesisShardID,
		CommitCount:    len(capObj.Commits),
		BlobCount:      len(capObj.Blobs),
		AnchorCount:    len(capObj.Anchors),
		SizeBytes:      cw.n,
	}, nil
}

func (s *Service) findSingleFragmentTransition(shard, transitionHash string) ([]core.TransitionRecord, []byte) {
	if transitionHash == "" {
		return nil, nil
	}
	trRows, tErr := s.db.ListAllTransitions(shard)
	if tErr != nil {
		return nil, nil
	}
	for _, trRow := range trRows {
		if !strings.EqualFold(trRow.Hash, transitionHash) {
			continue
		}
		dec, dErr := core.DecodeTransitionCBOR(trRow.BodyCBOR)
		if dErr != nil {
			return nil, nil
		}
		var baseStateQ []byte
		if len(dec.PrevStateQ) == 32 {
			baseStateQ = append([]byte(nil), dec.PrevStateQ...)
		}
		return []core.TransitionRecord{dec}, baseStateQ
	}
	return nil, nil
}

func (s *Service) buildSingleFragmentPacket(ctx context.Context, shard string, seq int64, opts *PacketExportOpts) (*memrepo.MemoryPacket, error) {
	return s.buildSelectedFragmentsPacket(ctx, shard, []int64{seq}, true, opts)
}

func (s *Service) buildSelectedFragmentsPacket( //nolint:gocognit,funlen // selective fragment DAG + lineage + commit + batch-proof assembly
	ctx context.Context,
	shard string,
	seqs []int64,
	includeLineage bool,
	opts *PacketExportOpts,
) (*memrepo.MemoryPacket, error) {
	if err := ValidateShardName(shard, false); err != nil {
		return nil, err
	}
	if len(seqs) == 0 {
		return nil, fmt.Errorf("memory: no fragment seqs selected for %s", shard)
	}
	principal := ownerPrincipal()
	if opts != nil && opts.Principal != nil && opts.Principal.ID != "" {
		principal = *opts.Principal
	}
	bySeq := make(map[int64]store.FragmentRecord, len(seqs))
	var headFrag store.FragmentRecord
	for _, seq := range seqs {
		if seq <= 0 {
			continue
		}
		frag, err := s.db.GetFragment(shard, seq)
		if err != nil {
			return nil, fmt.Errorf("memory: get fragment %s#%d: %w", shard, seq, err)
		}
		if frag.Forgotten {
			return nil, fmt.Errorf("memory: fragment %s#%d is forgotten", shard, seq)
		}
		if frag.BorgGroup != "" {
			return nil, fmt.Errorf("memory: cannot export borg-encrypted fragment %s#%d as plaintext market capsule", shard, seq)
		}
		if frag.LatticeEpoch > 0 && len(frag.Data) == 0 {
			pt, ok := s.openFragmentPlaintext(ctx, frag, openPlaintextOpts{
				principal:    principal,
				callerPub:    s.port.IdentityPubHex(),
				disallowBorg: true,
			})
			if !ok {
				return nil, fmt.Errorf("memory: failed to open fragment %s#%d for capsule export", shard, seq)
			}
			frag.Data = pt
			frag.KeyedMeta = nil
			frag.LatticeEpoch = 0
		}
		if includeLineage {
			for _, lf := range s.collectSinglePacketLineage(ctx, shard, frag, principal) {
				bySeq[lf.Seq] = lf
			}
		} else {
			bySeq[frag.Seq] = frag
		}
		if headFrag.Seq == 0 || frag.Seq > headFrag.Seq {
			headFrag = frag
		}
	}
	if len(bySeq) == 0 {
		return nil, fmt.Errorf("memory: zero valid fragments selected in %s", shard)
	}
	orderedSeqs := make([]int64, 0, len(bySeq))
	for sq := range bySeq {
		orderedSeqs = append(orderedSeqs, sq)
	}
	slices.Sort(orderedSeqs)
	frags := make([]store.FragmentRecord, len(orderedSeqs))
	for i, sq := range orderedSeqs {
		frags[i] = bySeq[sq]
	}
	frag := headFrag
	blobs := make(map[string]memrepo.BlobObject, len(frags))
	treeEntries := make([]memrepo.TreeEntry, 0, len(frags))
	usedPaths := make(map[string]bool, len(frags))
	// Process newest-first for path assignment so head frag claims its primary relPath cleanly.
	for _, cur := range slices.Backward(frags) {

		relPath := cur.Path
		if relPath == "" || usedPaths[relPath] {
			relPath = fmt.Sprintf("fragments/%06d", cur.Seq)
		}
		usedPaths[relPath] = true
		bObj, bErr := s.buildFragmentBlob(fragmentBlobSpec{
			relPath:       relPath,
			mediaType:     cur.MediaType,
			data:          cur.Data,
			chirpURL:      cur.ChirpURL,
			contentSHAHex: cur.ContentSHA256,
			level:         cur.Level,
			class:         cur.Class,
		})
		if bErr != nil {
			return nil, fmt.Errorf("memory: build fragment capsule blob (%s#%d): %w", shard, cur.Seq, bErr)
		}
		blobs[bObj.BlobHash] = *bObj
		treeEntries = append(treeEntries, treeEntryFromBlob(bObj))
	}
	tr, err := memrepo.BuildTree(treeEntries)
	if err != nil {
		return nil, fmt.Errorf("memory: build fragment capsule tree: %w", err)
	}

	var parents []memrepo.ParentRef
	if frag.CommitHash != "" {
		if origRow, rErr := s.db.GetMemCommit(frag.CommitHash); rErr == nil {
			parents = append(parents, memrepo.ParentRef{CommitHash: origRow.CommitHash, AnchorTxID: origRow.AnchorTxID})
		}
	}
	c, err := memrepo.FinalizeCommit(memrepo.CommitObject{
		Version:        1,
		Repo:           shard,
		Branch:         memrepo.DefaultBranch,
		Seq:            frag.Seq,
		Parents:        parents,
		TreeHash:       tr.TreeHash,
		MPERoot:        frag.MPERoot,
		AuthorPub:      s.commitAuthorPubHex(ctx),
		ModelID:        s.modelID.Provider + "/" + s.modelID.Release,
		PolicyCommit:   s.PolicyCommit().Hash,
		OntologyCommit: s.OntologyHead(),
		Message:        fmt.Sprintf("Disclosed fragment %s#%d", shard, frag.Seq),
		Timestamp:      frag.CreatedAt,
		AnchorTxID:     frag.AnchorTxID,
		AnchorN:        frag.BatchN,
		FragmentLeaf:   frag.Leaf,
	}, func(digest []byte) ([]byte, error) {
		return s.port.SignDigest(ctx, digest)
	})
	if err != nil {
		return nil, fmt.Errorf("memory: sign fragment capsule commit: %w", err)
	}

	maxBatchN := frag.BatchN
	for _, f := range frags {
		if f.BatchN > maxBatchN {
			maxBatchN = f.BatchN
		}
	}
	var anchors []store.BatchAnchor
	allAnchors, _ := s.db.ListAnchors(shard)
	if maxBatchN >= 0 {
		for _, a := range allAnchors {
			if a.N <= maxBatchN {
				anchors = append(anchors, a)
			}
		}
	}
	genPub, genID, _ := s.resolveRepoGenesis(ctx, shard, allAnchors)
	transitions, baseStateQ := s.findSingleFragmentTransition(shard, frag.TransitionHash)
	commits := []memrepo.CommitObject{c}
	return &memrepo.MemoryPacket{
		Format:         memrepo.MemoryPacketFormat,
		Network:        s.port.Network(),
		Repo:           shard,
		Branch:         memrepo.DefaultBranch,
		GenesisPub:     genPub,
		GenesisShardID: genID,
		OwnerPub:       s.port.IdentityPubHex(),
		BaseCommit:     frag.CommitHash,
		HeadCommit:     c.CommitHash,
		BaseAnchorN:    -1,
		BaseStateQ:     baseStateQ,
		BasePhase:      basePhaseFromTransitions(baseStateQ, transitions),
		ExportedAt:     time.Now().Unix(),
		Commits:        commits,
		Trees:          map[string]memrepo.TreeObject{tr.TreeHash: *tr},
		Blobs:          blobs,
		Transitions:    transitions,
		Anchors:        anchors,
		Fragments:      frags,
		BatchProofs:    s.buildPacketBatchProofs(shard, anchors, frags, commits),
	}, nil
}

func (s *Service) collectSinglePacketLineage(ctx context.Context, shard string, head store.FragmentRecord, principal policy.Principal) []store.FragmentRecord { //nolint:gocognit // bounded BFS over Supersedes, Refines, and DerivedFromIDs
	s.mu.RLock()
	_ = s.policyText
	s.mu.RUnlock()

	bySeq := map[int64]store.FragmentRecord{head.Seq: head}
	queue := []store.FragmentRecord{head}
	for len(queue) > 0 && len(bySeq) < 64 {
		cur := queue[0]
		queue = queue[1:]
		var parentSeqs []int64
		if cur.Supersedes > 0 {
			parentSeqs = append(parentSeqs, cur.Supersedes)
		}
		if len(cur.Provenance) > 0 {
			if prov, pErr := core.ParseProvenance(cur.Provenance); pErr == nil {
				for _, e := range prov.Refines {
					if (e.TargetShard == "" || e.TargetShard == shard) && e.TargetSeq > 0 {
						parentSeqs = append(parentSeqs, e.TargetSeq)
					}
				}
			}
		}
		for _, idStr := range cur.DerivedFromIDs {
			sp, sqStr, hasHash := strings.Cut(strings.TrimSpace(idStr), "#")
			if !hasHash {
				sp, sqStr = shard, strings.TrimSpace(idStr)
			}
			if sp == "" || sp == shard {
				var pSeq int64
				if _, sErr := fmt.Sscanf(sqStr, "%d", &pSeq); sErr == nil && pSeq > 0 {
					parentSeqs = append(parentSeqs, pSeq)
				}
			}
		}
		for _, pSeq := range parentSeqs {
			if _, seen := bySeq[pSeq]; seen {
				continue
			}
			pf, err := s.db.GetFragment(shard, pSeq)
			if err != nil || pf.Forgotten || pf.BorgGroup != "" {
				continue
			}
			dec, aErr := s.AuthorizeAction(principal, "read", policy.Resource{
				Type:  "Fragment",
				ID:    fmt.Sprintf("%s#%d", pf.Shard, pf.Seq),
				Level: int64(pf.Level),
				Shard: pf.Shard,
				Class: pf.Class,
			})
			if aErr != nil || !dec.Allow {
				continue
			}
			if pf.LatticeEpoch > 0 && len(pf.Data) == 0 {
				pt, ok := s.openFragmentPlaintext(ctx, pf, openPlaintextOpts{
					principal:    principal,
					callerPub:    s.port.IdentityPubHex(),
					disallowBorg: true,
				})
				if !ok {
					continue
				}
				pf.Data = pt
				pf.KeyedMeta = nil
				pf.LatticeEpoch = 0
			}
			bySeq[pSeq] = pf
			queue = append(queue, pf)
		}
	}
	seqs := make([]int64, 0, len(bySeq))
	for sq := range bySeq {
		seqs = append(seqs, sq)
	}
	for i := 1; i < len(seqs); i++ {
		for j := i; j > 0 && seqs[j] < seqs[j-1]; j-- {
			seqs[j], seqs[j-1] = seqs[j-1], seqs[j]
		}
	}
	out := make([]store.FragmentRecord, len(seqs))
	for i, sq := range seqs {
		out[i] = bySeq[sq]
	}
	return out
}

// ExportFragmentPacketStream builds and streams a compact, canonical MemoryPacket for a single
// (shard, seq) — containing its CommitObject, TreeObject, BlobObject, TransitionRecord, and NektarAnchor
// lineage + SubsetDisclosureProof — for universal delivery across live BSV knowledge deals and P2P transfers.
func (s *Service) ExportFragmentPacketStream(ctx context.Context, w io.Writer, shard string, seq int64, opts *PacketExportOpts) (*PacketExportResult, error) {
	capObj, err := s.buildSingleFragmentPacket(ctx, shard, seq, opts)
	if err != nil {
		return nil, err
	}
	if err := s.populatePacketOriginsAndHops(ctx, capObj, ForwardMemoryPacketOpts{Repo: shard}); err != nil {
		return nil, err
	}
	encOpts := s.packetEncodeOpts(ctx, opts)
	cw := &countingWriter{w: w}
	if err := memrepo.WriteMemoryPacket(cw, capObj, encOpts); err != nil {
		return nil, err
	}
	return &PacketExportResult{
		Repo:           capObj.Repo,
		Branch:         capObj.Branch,
		BaseCommit:     capObj.BaseCommit,
		HeadCommit:     capObj.HeadCommit,
		GenesisShardID: capObj.GenesisShardID,
		CommitCount:    len(capObj.Commits),
		BlobCount:      len(capObj.Blobs),
		AnchorCount:    len(capObj.Anchors),
		SizeBytes:      cw.n,
	}, nil
}
