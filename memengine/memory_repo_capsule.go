package memengine

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/chain"
	"github.com/kryptokrates/nektar-core/core"
	policy "github.com/kryptokrates/nektar-core/guard"
	"github.com/kryptokrates/nektar-core/memrepo"
	"github.com/kryptokrates/nektar-core/store"
)

// CapsuleExportOpts controls streaming .nkt Memory Capsule generation.
type CapsuleExportOpts struct {
	SelfContained   bool                                                                 // default true: inline volumetric CHIRP blobs as <=1 MiB chunks
	WrapDEK         func(dek []byte) (wrappedDEK []byte, recipientPub string, err error) // optional mode 0x01 outer AEAD key wrapper
	RecipientPubHex string                                                               // optional recipient pubkey recorded in outer AEAD envelope header
	SignExport      bool                                                                 // default true: sign CapsuleTrailer digest with node signing key
	Principal       *policy.Principal                                                    // optional Cedar principal (defaults to owner)
	DisallowBorg    bool                                                                 // when true, redact Borg-encrypted blobs as stubs
	StoreInChirp    bool                                                                 // when true (default for ExportCapsule), also store bytes in CHIRP
}

// CapsuleExportResult summarizes an exported self-verifying .nkt Memory Capsule.
type CapsuleExportResult struct {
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

// CapsuleImportOpts controls capsule import authorization, decryption, and 3-way merge behavior.
type CapsuleImportOpts struct {
	Principal     *policy.Principal
	UnwrapDEK     func(memrepo.CapsuleEnvelopeHeader) ([]byte, error)
	MergeStrategy string            // "" | "auto" (3-way, quarantine on conflict) | "ours" | "theirs" | "quarantine"
	Resolutions   map[string]string // optional per-path conflict resolutions
}

// CapsuleImportResult summarizes a verified Open Memory Archive (.zip) import (or Market fork/merge).
type CapsuleImportResult struct {
	Repo             string                       `json:"repo"`
	Branch           string                       `json:"branch"`
	ImportedCommits  int                          `json:"importedCommits"`
	ImportedFrags    int                          `json:"importedFragments"`
	ImportedSeqs     []int64                      `json:"importedSeqs,omitempty"`
	MergeCommitHash  string                       `json:"mergeCommitHash,omitempty"`
	QuarantineBranch string                       `json:"quarantineBranch,omitempty"`
	MergeConflicts   []memrepo.MergeConflict      `json:"mergeConflicts,omitempty"`
	Verification     *memrepo.CapsuleVerifyReport `json:"verification"`
}

// CapsuleInspectResult is a read-only offline verification & preview summary of a .nkt Capsule.
type CapsuleInspectResult struct {
	Repo           string                        `json:"repo"`
	Branch         string                        `json:"branch"`
	GenesisPub     string                        `json:"genesisPub,omitempty"`
	GenesisShardID string                        `json:"genesisShardId,omitempty"`
	OwnerPub       string                        `json:"ownerPub,omitempty"`
	HeadCommit     string                        `json:"headCommit,omitempty"`
	ExportedAt     int64                         `json:"exportedAt"`
	Verification   *memrepo.CapsuleVerifyReport  `json:"verification"`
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
	anchorConsistency *core.MMRConsistencyProof
}

func (s *Service) sliceCapsuleDeltaAnchors(sinceCommit string, allAnchors []store.BatchAnchor) deltaAnchorSlice {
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
	if len(deltaAnchors) > 0 {
		if mmr, mErr := core.NewMMR(allRoots); mErr == nil {
			if cp, pErr := mmr.ProveConsistency(uint64(baseAnc.N+1), uint64(deltaAnchors[0].N+1)); pErr == nil && cp != nil {
				res.anchorConsistency = cp
			}
		}
	}
	return res
}

func (s *Service) filterCapsuleActiveFragments(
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

func (s *Service) collectCapsuleTransitions(repo, sinceCommit string, commitHashSet map[string]bool) ([]core.TransitionRecord, []byte) {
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

// buildMemoryCapsule assembles a self-verifying MemoryCapsule (full or incremental sinceCommit..head delta)
// preserving exact TreeHashes, emitting hash-preserving BlobStubs for redacted/forgotten blobs,
// embedding CBOR Merkle Automaton TransitionRecords, and constructing MMR consistency proofs for deltas.
func (s *Service) buildMemoryCapsule(
	ctx context.Context,
	repo, branch, sinceCommit string,
	principal policy.Principal,
	disallowBorg bool,
) (*memrepo.MemoryCapsule, error) {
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
	var skipBlobs map[string]bool
	if strings.TrimSpace(sinceCommit) != "" {
		if baseRow, bErr := s.db.GetMemCommit(strings.TrimSpace(sinceCommit)); bErr == nil && baseRow.TreeHash != "" {
			if baseTr, tErr := s.loadTreeObject(baseRow.TreeHash); tErr == nil && baseTr != nil {
				skipBlobs = make(map[string]bool, len(baseTr.Entries))
				for _, e := range baseTr.Entries {
					if e.BlobHash != "" {
						skipBlobs[e.BlobHash] = true
					}
				}
			}
		}
	}
	trees, blobs, _ := s.collectCapsuleDAGObjectsSkipping(repo, chrono, principal, disallowBorg, false, skipBlobs)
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

	delta := s.sliceCapsuleDeltaAnchors(sinceCommit, allAnchors)
	activeFrags := s.filterCapsuleActiveFragments(frags, sinceCommit, commitSeqSet, commitHashSet, principal, disallowBorg)
	transitions, baseStateQ := s.collectCapsuleTransitions(repo, sinceCommit, commitHashSet)

	genPub, genID, _ := s.resolveRepoGenesis(ctx, repo, allAnchors)
	headHash := ""
	if len(chrono) > 0 {
		headHash = chrono[len(chrono)-1].CommitHash
	}
	return &memrepo.MemoryCapsule{
		Format:            memrepo.CapsuleFormatVersion,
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
		BaseMmrRoot:       delta.baseMmrRoot,
		ExportedAt:        time.Now().Unix(),
		Commits:           chrono,
		Trees:             trees,
		Blobs:             blobs,
		Transitions:       transitions,
		Anchors:           delta.anchors,
		AnchorConsistency: delta.anchorConsistency,
		Fragments:         activeFrags,
		BatchProofs:       s.buildCapsuleBatchProofs(repo, delta.anchors, activeFrags, chrono),
	}, nil
}

func (s *Service) capsuleEncodeOpts(ctx context.Context, opts *CapsuleExportOpts) memrepo.CapsuleEncodeOpts {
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
	enc := memrepo.CapsuleEncodeOpts{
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

// ExportCapsuleStream streams a self-verifying Open Memory Archive (.zip) directly to w.
func (s *Service) ExportCapsuleStream(ctx context.Context, w io.Writer, repo, branch, sinceCommit string, opts *CapsuleExportOpts) (*CapsuleExportResult, error) {
	principal := ownerPrincipal()
	disallowBorg := false
	if opts != nil {
		if opts.Principal != nil && opts.Principal.ID != "" {
			principal = *opts.Principal
		}
		disallowBorg = opts.DisallowBorg
	}
	capObj, err := s.buildMemoryCapsule(ctx, repo, branch, sinceCommit, principal, disallowBorg)
	if err != nil {
		return nil, err
	}
	encOpts := s.capsuleEncodeOpts(ctx, opts)
	cw := &countingWriter{w: w}
	if err := memrepo.WriteCapsuleStream(cw, capObj, encOpts); err != nil {
		return nil, err
	}
	return &CapsuleExportResult{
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

func (s *Service) buildSingleFragmentCapsule(ctx context.Context, shard string, seq int64, opts *CapsuleExportOpts) (*memrepo.MemoryCapsule, error) {
	if err := ValidateShardName(shard, false); err != nil {
		return nil, err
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

	principal := ownerPrincipal()
	if opts != nil && opts.Principal != nil && opts.Principal.ID != "" {
		principal = *opts.Principal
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
		frag.Public = true
	}

	frags := s.collectSingleCapsuleLineage(ctx, shard, frag, principal)
	blobs := make(map[string]memrepo.BlobObject, len(frags))
	treeEntries := make([]memrepo.TreeEntry, 0, len(frags))
	usedPaths := make(map[string]bool, len(frags))
	// Process newest-first for path assignment so head frag claims its primary relPath cleanly.
	for _, cur := range slices.Backward(frags) {

		relPath := cur.Path
		if relPath == "" || usedPaths[relPath] {
			relPath = fmt.Sprintf("facts/%04d.md", cur.Seq)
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
	return &memrepo.MemoryCapsule{
		Format:         memrepo.CapsuleFormatVersion,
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
		ExportedAt:     time.Now().Unix(),
		Commits:        commits,
		Trees:          map[string]memrepo.TreeObject{tr.TreeHash: *tr},
		Blobs:          blobs,
		Transitions:    transitions,
		Anchors:        anchors,
		Fragments:      frags,
		BatchProofs:    s.buildCapsuleBatchProofs(shard, anchors, frags, commits),
	}, nil
}

func (s *Service) collectSingleCapsuleLineage(ctx context.Context, shard string, head store.FragmentRecord, principal policy.Principal) []store.FragmentRecord {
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
				pf.Public = true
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

// ExportFragmentCapsuleStream builds and streams a compact, self-verifying .nkt sub-capsule for a single
// (shard, seq) — containing its CommitObject, TreeObject, BlobObject, TransitionRecord, and NektarAnchor
// lineage + SubsetDisclosureProof — for universal delivery across live BSV knowledge deals and P2P transfers.
func (s *Service) ExportFragmentCapsuleStream(ctx context.Context, w io.Writer, shard string, seq int64, opts *CapsuleExportOpts) (*CapsuleExportResult, error) {
	capObj, err := s.buildSingleFragmentCapsule(ctx, shard, seq, opts)
	if err != nil {
		return nil, err
	}
	encOpts := s.capsuleEncodeOpts(ctx, opts)
	cw := &countingWriter{w: w}
	if err := memrepo.WriteCapsuleStream(cw, capObj, encOpts); err != nil {
		return nil, err
	}
	return &CapsuleExportResult{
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

// ExportCapsule packages repo (full history or incremental sinceCommit..head delta) into a
// self-verifying .nkt MemoryCapsule, stores it in BRC-167 CHIRP, and returns metadata + raw bytes.
// MaxShareableCapsuleLevel caps external shareable .nkt Capsule & 1-way subscription exports at Level 19
// ("Shareable" tier 0..19), automatically redacting Level 25 ("My AI Apps") and Level 80 ("Only Me")
// blobs into hash-preserving BlobStubs so they stay strictly on your own devices (Self sync / ExportVaultCapsule).
const MaxShareableCapsuleLevel = 19

var vaultCapsuleProtocol = sdkwallet.Protocol{
	SecurityLevel: sdkwallet.SecurityLevelEveryAppAndCounterparty,
	Protocol:      "nektar backup",
}

const vaultCapsuleKeyID = "capsule-vault-v1"

// ShareableCapsulePrincipal returns the default clearance principal for unencrypted shareable .nkt exports.
func ShareableCapsulePrincipal() policy.Principal {
	return policy.Principal{Type: "Agent", ID: "capsule-share", Level: MaxShareableCapsuleLevel}
}

// SelfWrapCapsuleDEK wraps a 32-byte outer CapsuleModeAEAD DEK using the node's BRC-42 self-key.
func (s *Service) SelfWrapCapsuleDEK(ctx context.Context) func(dek []byte) ([]byte, string, error) {
	return func(dek []byte) ([]byte, string, error) {
		if s == nil || s.port == nil || s.port.WalletInterface() == nil {
			return nil, "", errors.New("memory: BRC-100 wallet required for --vault AEAD capsule export")
		}
		encRes, err := s.port.WalletInterface().Encrypt(ctx, sdkwallet.EncryptArgs{
			ProtocolID:   vaultCapsuleProtocol,
			KeyID:        vaultCapsuleKeyID,
			Counterparty: sdkwallet.Counterparty{Type: sdkwallet.CounterpartyTypeSelf},
			Plaintext:    dek,
		}, chain.Originator)
		if err != nil || encRes == nil || len(encRes.Ciphertext) == 0 {
			return nil, "", fmt.Errorf("memory: BRC-42 wrap vault capsule DEK: %w", err)
		}
		return encRes.Ciphertext, s.port.IdentityPubHex(), nil
	}
}

// SelfUnwrapCapsuleDEK unwraps an outer CapsuleModeAEAD DEK sealed by SelfWrapCapsuleDEK.
func (s *Service) SelfUnwrapCapsuleDEK(ctx context.Context) func(hdr memrepo.CapsuleEnvelopeHeader) ([]byte, error) {
	return func(hdr memrepo.CapsuleEnvelopeHeader) ([]byte, error) {
		if s == nil || s.port == nil || s.port.WalletInterface() == nil {
			return nil, errors.New("memory: BRC-100 wallet required to decrypt AEAD vault capsule")
		}
		decRes, err := s.port.WalletInterface().Decrypt(ctx, sdkwallet.DecryptArgs{
			ProtocolID:   vaultCapsuleProtocol,
			KeyID:        vaultCapsuleKeyID,
			Counterparty: sdkwallet.Counterparty{Type: sdkwallet.CounterpartyTypeSelf},
			Ciphertext:   hdr.WrappedDEK,
		}, chain.Originator)
		if err != nil || decRes == nil {
			return nil, fmt.Errorf("memory: BRC-42 unwrap vault capsule DEK: %w", err)
		}
		return decRes.Plaintext, nil
	}
}

// ExportVaultCapsule packages repo (including Level 80 "Only Me" personal vault fragments) inside a
// mandatory outer BRC-42/AES-256-GCM CapsuleModeAEAD (0x01) envelope for safe cross-machine recovery.
func (s *Service) ExportVaultCapsule(ctx context.Context, repo, branch, sinceCommit string) (*CapsuleExportResult, *memrepo.MemoryCapsule, []byte, error) {
	op := ownerPrincipal()
	capObj, err := s.buildMemoryCapsule(ctx, repo, branch, sinceCommit, op, false)
	if err != nil {
		return nil, nil, nil, err
	}
	var buf bytes.Buffer
	encOpts := s.capsuleEncodeOpts(ctx, &CapsuleExportOpts{
		SelfContained:   true,
		SignExport:      true,
		Principal:       &op,
		WrapDEK:         s.SelfWrapCapsuleDEK(ctx),
		RecipientPubHex: s.port.IdentityPubHex(),
	})
	if err := memrepo.WriteCapsuleStream(&buf, capObj, encOpts); err != nil {
		return nil, nil, nil, err
	}
	encoded := buf.Bytes()
	res := &CapsuleExportResult{
		Repo:           capObj.Repo,
		Branch:         capObj.Branch,
		BaseCommit:     capObj.BaseCommit,
		HeadCommit:     capObj.HeadCommit,
		GenesisShardID: capObj.GenesisShardID,
		CommitCount:    len(capObj.Commits),
		BlobCount:      len(capObj.Blobs),
		AnchorCount:    len(capObj.Anchors),
		SizeBytes:      len(encoded),
	}
	return res, capObj, encoded, nil
}

func (s *Service) ExportCapsule(ctx context.Context, repo, branch, sinceCommit string) (*CapsuleExportResult, *memrepo.MemoryCapsule, []byte, error) {
	return s.ExportCapsuleAuthorized(ctx, repo, branch, sinceCommit, ShareableCapsulePrincipal(), false)
}

// ExportShareableSubscriptionCapsule exports a peer-readable capsule for 1-way (`Author -> Subscribers`)
// LightBSV `borg`-encrypted subscriptions:
//   - Strictly enforces ShareableCapsulePrincipal() (`Level <= 19` = "Shareable" tier): ZERO `My AI Apps` (`L25`)
//     or `Only Me` (`L80`) fragments/blobs ever leave to external subscribers (all `L >= 20` blobs become BlobStubs).
//   - Excludes foreign tainted peer-imported fragments (`f.Tainted && !f.Distilled`) so each org's 1-way stream
//     only publishes that org's own authored Shareable facts (zero re-broadcast loops in N-org meshes).
//   - Unseals owner-local CLKA (`LatticeEpoch > 0`) `Level <= 19` fragments into plaintext `Data`
//     (preserving exact HDP/Leaf/Provenance/Ciphertext hashes!) for authorized subscribers under outer BRC-369 encryption.
func (s *Service) ExportShareableSubscriptionCapsule(ctx context.Context, repo, branch, sinceCommit string) (*CapsuleExportResult, *memrepo.MemoryCapsule, []byte, error) {
	p := ShareableCapsulePrincipal()
	capObj, err := s.buildMemoryCapsule(ctx, repo, branch, sinceCommit, p, false)
	if err != nil {
		return nil, nil, nil, err
	}
	openOpts := openPlaintextOpts{principal: p}
	filtered := capObj.Fragments[:0]
	for i := range capObj.Fragments {
		f := capObj.Fragments[i]
		if !f.Forgotten && f.Tainted && !f.Distilled {
			continue
		}
		if !f.Forgotten && f.Level <= MaxShareableCapsuleLevel && f.LatticeEpoch > 0 && len(f.Data) == 0 {
			if plain, ok := s.openFragmentPlaintext(ctx, f, openOpts); ok && len(plain) > 0 {
				f.Data = plain
				// Preserve f.Ciphertext intact so ComputeLeaf(..., Ciphertext, ...) & BSV Merkle proofs verify 100%,
				// while clearing LatticeEpoch so authorized peers verify HDP(f.Data, Provenance) directly!
				f.KeyedMeta = nil
				f.LatticeEpoch = 0
			}
		}
		filtered = append(filtered, f)
	}
	capObj.Fragments = filtered
	s.redactTaintedPeerBlobsInShareableCapsule(repo, capObj)
	if err := checkOutboundCapsuleSecrets(repo, capObj); err != nil {
		return nil, nil, nil, err
	}
	var buf bytes.Buffer
	encOpts := s.capsuleEncodeOpts(ctx, &CapsuleExportOpts{
		SelfContained: true,
		SignExport:    true,
		Principal:     &p,
	})
	if err := memrepo.WriteCapsuleStream(&buf, capObj, encOpts); err != nil {
		return nil, nil, nil, err
	}
	encoded := buf.Bytes()
	res := &CapsuleExportResult{
		Repo:           capObj.Repo,
		Branch:         capObj.Branch,
		BaseCommit:     capObj.BaseCommit,
		HeadCommit:     capObj.HeadCommit,
		GenesisShardID: capObj.GenesisShardID,
		CommitCount:    len(capObj.Commits),
		BlobCount:      len(capObj.Blobs),
		AnchorCount:    len(capObj.Anchors),
		SizeBytes:      len(encoded),
	}
	return res, capObj, encoded, nil
}

// redactTaintedPeerBlobsInShareableCapsule converts tree blobs belonging strictly to foreign
// undistilled peer-imported paths (`f.Tainted && !f.Distilled`) into hash-preserving `Redacted: true`
// `BlobStub`s so an intermediate subscriber (`Org B`) NEVER re-shares another org's (`Org A`'s) Epoch-gated
// content to third parties (`Org C`) and never triggers spurious cross-org merge conflicts.
func (s *Service) redactTaintedPeerBlobsInShareableCapsule(repo string, capObj *memrepo.MemoryCapsule) {
	if s == nil || s.db == nil || capObj == nil || len(capObj.Blobs) == 0 {
		return
	}
	allFrags, err := s.db.ListFragments(repo)
	if err != nil || len(allFrags) == 0 {
		return
	}
	ownShareablePaths := make(map[string]bool)
	taintedPaths := make(map[string]bool)
	for i := range allFrags {
		f := &allFrags[i]
		if f.Forgotten {
			continue
		}
		rawP := strings.TrimSpace(f.Path)
		if rawP == "" {
			rawP = fmt.Sprintf("fragments/%06d.md", f.Seq)
		}
		p, nErr := memrepo.NormalizePath(rawP)
		if nErr != nil || p == "" {
			continue
		}
		if f.Tainted && !f.Distilled {
			taintedPaths[p] = true
		} else if f.Level <= MaxShareableCapsuleLevel {
			ownShareablePaths[p] = true
		}
	}
	ownBlobHashes := make(map[string]bool)
	redactBlobHashes := make(map[string]bool)
	for _, cm := range capObj.Commits {
		entries, fErr := memrepo.FlattenTreeFromMap(cm.TreeHash, capObj.Trees)
		if fErr != nil {
			continue
		}
		for _, e := range entries {
			if e.BlobHash == "" {
				continue
			}
			p, nErr := memrepo.NormalizePath(e.Path)
			if nErr != nil || p == "" {
				continue
			}
			if ownShareablePaths[p] {
				ownBlobHashes[e.BlobHash] = true
			} else if taintedPaths[p] {
				redactBlobHashes[e.BlobHash] = true
			}
		}
	}
	for bh := range redactBlobHashes {
		if ownBlobHashes[bh] {
			continue
		}
		if b, ok := capObj.Blobs[bh]; ok && !b.Redacted {
			capObj.Blobs[bh] = b.ToRedactedStub()
		}
	}
}

// ExportCapsuleAuthorized packages repo into a .nkt MemoryCapsule while enforcing Cedar read
// authorization and redacting forgotten/unauthorized blobs into hash-preserving BlobStubs.
func (s *Service) ExportCapsuleAuthorized(ctx context.Context, repo, branch, sinceCommit string, principal policy.Principal, disallowBorg bool) (*CapsuleExportResult, *memrepo.MemoryCapsule, []byte, error) {
	capObj, err := s.buildMemoryCapsule(ctx, repo, branch, sinceCommit, principal, disallowBorg)
	if err != nil {
		return nil, nil, nil, err
	}
	// Outbound (below-owner clearance) exports fail closed on readable hard secrets. Owner-level exports
	// (self-sync to your own devices) are exempt — they never leave your custody boundary.
	if principal.Level < ownerPrincipal().Level {
		if err := checkOutboundCapsuleSecrets(repo, capObj); err != nil {
			return nil, nil, nil, err
		}
	}
	var buf bytes.Buffer
	encOpts := s.capsuleEncodeOpts(ctx, &CapsuleExportOpts{
		SelfContained: true,
		SignExport:    true,
		Principal:     &principal,
		DisallowBorg:  disallowBorg,
	})
	if err := memrepo.WriteCapsuleStream(&buf, capObj, encOpts); err != nil {
		return nil, nil, nil, err
	}
	encoded := buf.Bytes()
	chirpURL, rootHash, _, err := bstack.StoreChirpWithHashes(s.objects, encoded)
	if err != nil {
		return nil, nil, nil, err
	}

	res := &CapsuleExportResult{
		Repo:           capObj.Repo,
		Branch:         capObj.Branch,
		BaseCommit:     capObj.BaseCommit,
		HeadCommit:     capObj.HeadCommit,
		GenesisShardID: capObj.GenesisShardID,
		ChirpURL:       chirpURL,
		RootHex:        hex.EncodeToString(rootHash[:]),
		CommitCount:    len(capObj.Commits),
		BlobCount:      len(capObj.Blobs),
		AnchorCount:    len(capObj.Anchors),
		SizeBytes:      len(encoded),
	}
	return res, capObj, encoded, nil
}

// ImportCapsule verifies and imports a .nkt MemoryCapsule (raw bytes or chirp:// URL) into targetRepo.
// When mergeIntoMain is true, it imports into a provenance branch ("fork/<genesis8>") and creates a
// 2-parent Merge Commit on targetBranch atomically inside ONE SQLite transaction!
func (s *Service) ImportCapsule(ctx context.Context, raw []byte, chirpURL, targetRepo, targetBranch string, mergeIntoMain bool) (*CapsuleImportResult, error) {
	return s.ImportCapsuleAuthorized(ctx, raw, chirpURL, targetRepo, targetBranch, mergeIntoMain, nil)
}

// ImportCapsuleStream verifies and imports a streaming .nkt Memory Capsule from r into targetRepo.
//
//nolint:revive // exported signature preserved for cross-package callers
func (s *Service) ImportCapsuleStream(ctx context.Context, r io.Reader, targetRepo, targetBranch string, mergeIntoMain bool, principal *policy.Principal, unwrapDEK func(memrepo.CapsuleEnvelopeHeader) ([]byte, error)) (*CapsuleImportResult, error) {
	if unwrapDEK == nil {
		unwrapDEK = s.SelfUnwrapCapsuleDEK(ctx)
	}
	capObj, err := memrepo.ReadCapsuleStream(r, memrepo.CapsuleVerifyOpts{
		Objects:   s.objects,
		UnwrapDEK: unwrapDEK,
	})
	if err != nil {
		return nil, err
	}
	return s.importDecodedCapsule(ctx, importCapsuleReq{
		capObj:        capObj,
		targetRepo:    targetRepo,
		targetBranch:  targetBranch,
		mergeIntoMain: mergeIntoMain,
		principal:     principal,
	})
}

// ImportVerifiedCapsule imports an ALREADY-decoded and ALREADY-verified *memrepo.MemoryCapsule into
// targetRepo, eliminating duplicate decompression, parsing, and Chronicle Bitcoin Script VM verification
// on the BuyerVerifyAndCommit market settlement hot path.
//
//nolint:revive // exported signature preserved for cross-package callers
func (s *Service) ImportVerifiedCapsule(
	ctx context.Context,
	capObj *memrepo.MemoryCapsule,
	preVer *memrepo.CapsuleVerifyReport,
	targetRepo, targetBranch string,
	mergeIntoMain bool,
	principal *policy.Principal,
) (*CapsuleImportResult, error) {
	if capObj == nil {
		return nil, errors.New("memory: nil decoded capsule")
	}
	return s.importDecodedCapsule(ctx, importCapsuleReq{
		capObj:        capObj,
		preVer:        preVer,
		targetRepo:    targetRepo,
		targetBranch:  targetBranch,
		mergeIntoMain: mergeIntoMain,
		principal:     principal,
	})
}

// ImportCapsuleAuthorized enforces Cedar write policy, verifies the capsule, and persists all
// blobs, trees, commits, transitions, branch ref, anchors, fragments, and optional 2-parent merge
// commit atomically in ONE single SQLite transaction while holding the shard lock.
//
//nolint:revive // exported signature preserved for cross-package callers
func (s *Service) ImportCapsuleAuthorized(ctx context.Context, raw []byte, chirpURL, targetRepo, targetBranch string, mergeIntoMain bool, principal *policy.Principal) (*CapsuleImportResult, error) {
	return s.ImportCapsuleWithOpts(ctx, raw, chirpURL, targetRepo, targetBranch, mergeIntoMain, &CapsuleImportOpts{Principal: principal})
}

// ImportCapsuleWithOpts verifies and imports an Open Memory Archive (.zip) with explicit 3-way merge strategy/resolutions.
//
//nolint:revive // exported API
func (s *Service) ImportCapsuleWithOpts(ctx context.Context, raw []byte, chirpURL, targetRepo, targetBranch string, mergeIntoMain bool, opts *CapsuleImportOpts) (*CapsuleImportResult, error) {
	if len(raw) == 0 && strings.TrimSpace(chirpURL) != "" {
		var err error
		raw, err = bstack.ResolveChirp(s.objects, strings.TrimSpace(chirpURL))
		if err != nil {
			return nil, fmt.Errorf("memory: resolve capsule chirp: %w", err)
		}
	}
	var (
		principal   *policy.Principal
		unwrapDEK   func(memrepo.CapsuleEnvelopeHeader) ([]byte, error)
		strategy    string
		resolutions map[string]string
	)
	if opts != nil {
		principal = opts.Principal
		unwrapDEK = opts.UnwrapDEK
		strategy = opts.MergeStrategy
		resolutions = opts.Resolutions
	}
	if unwrapDEK == nil {
		unwrapDEK = s.SelfUnwrapCapsuleDEK(ctx)
	}
	capObj, err := memrepo.ReadCapsuleStream(bytes.NewReader(raw), memrepo.CapsuleVerifyOpts{
		Objects:   s.objects,
		UnwrapDEK: unwrapDEK,
	})
	if err != nil {
		return nil, err
	}
	return s.importDecodedCapsule(ctx, importCapsuleReq{
		capObj:        capObj,
		targetRepo:    targetRepo,
		targetBranch:  targetBranch,
		mergeIntoMain: mergeIntoMain,
		principal:     principal,
		mergeStrategy: strategy,
		resolutions:   resolutions,
	})
}

func (s *Service) resolveLocalBaseAnchor(targetRepo string, capObj *memrepo.MemoryCapsule, mergeIntoMain bool) *store.BatchAnchor {
	if capObj == nil || capObj.BaseAnchorN < 0 {
		return nil
	}
	candidates := []string{targetRepo}
	isForeign := mergeIntoMain || !strings.EqualFold(capObj.OwnerPub, s.port.IdentityPubHex()) || !strings.EqualFold(targetRepo, capObj.Repo)
	if isForeign {
		tag := capObj.GenesisShardID
		if tag == "" {
			tag = capObj.Repo
		}
		if tag == "" {
			tag = "external"
		}
		candidates = append([]string{"import:" + tag}, candidates...)
	}
	for _, sh := range candidates {
		if a, err := s.db.GetAnchor(sh, capObj.BaseAnchorN); err == nil {
			return &a
		}
	}
	return nil
}

func (s *Service) checkCapsuleAnchorConflicts(targetRepo, anchorTargetShard string, capObj *memrepo.MemoryCapsule) error {
	if len(capObj.Anchors) == 0 {
		return nil
	}
	checkShards := []string{anchorTargetShard}
	sameOwner := s.port != nil && capObj.OwnerPub != "" && strings.EqualFold(capObj.OwnerPub, s.port.IdentityPubHex())
	if sameOwner && anchorTargetShard != targetRepo && strings.EqualFold(targetRepo, capObj.Repo) {
		checkShards = append([]string{targetRepo}, checkShards...)
	}
	for _, chkShard := range checkShards {
		existingAnchors, aErr := s.db.ListAnchors(chkShard)
		if aErr != nil {
			return fmt.Errorf("memory: list local anchors for conflict check: %w", aErr)
		}
		existingByN := make(map[int64]store.BatchAnchor, len(existingAnchors))
		for _, ea := range existingAnchors {
			existingByN[ea.N] = ea
		}
		for _, a := range capObj.Anchors {
			ea, exists := existingByN[a.N]
			if !exists {
				continue
			}
			if ea.TxID != a.TxID || ea.RootHex != a.RootHex || ea.ChainedHex != a.ChainedHex || ea.Size != a.Size {
				return fmt.Errorf("memory: capsule anchor conflict on %s batch n=%d (local tx %s vs imported tx %s)", chkShard, a.N, ea.TxID, a.TxID)
			}
		}
	}
	return nil
}

type preparedCapsuleMerge struct {
	prep      *preparedFileSnapshot
	parents   []memrepo.ParentRef
	genPub    string
	genID     string
	expHead   string
	conflicts []memrepo.MergeConflict
}

func (s *Service) buildCombinedCapsuleProjection(
	ctx context.Context,
	targetRepo string,
	capObj *memrepo.MemoryCapsule,
	principal policy.Principal,
) (*memrepo.GoGitProjection, map[string]memrepo.TreeObject, map[string]memrepo.BlobObject, error) {
	rows, err := s.db.ListAllMemCommits(targetRepo)
	if err != nil {
		return nil, nil, nil, err
	}
	commits := make([]memrepo.CommitObject, 0, len(rows)+len(capObj.Commits))
	seenCommit := make(map[string]bool, len(rows)+len(capObj.Commits))
	for _, r := range rows {
		c := commitFromRow(r)
		if !seenCommit[c.CommitHash] {
			seenCommit[c.CommitHash] = true
			commits = append(commits, c)
		}
	}
	trees, blobs, _ := s.collectCommitDAGObjects(targetRepo, commits, principal, false, false)
	projTrees, projBlobs, _ := s.prepareProjectionTreesAndBlobs(ctx, trees, blobs, principal, false)

	for _, c := range capObj.Commits {
		if !seenCommit[c.CommitHash] {
			seenCommit[c.CommitHash] = true
			commits = append(commits, c)
		}
	}
	for th, tr := range capObj.Trees {
		if _, exists := projTrees[th]; !exists {
			projTrees[th] = tr
		}
	}
	for bh, b := range capObj.Blobs {
		if _, exists := projBlobs[bh]; !exists {
			projBlobs[bh] = b
		}
	}
	proj, err := memrepo.BuildGoGitRepo(commits, projTrees, projBlobs, nil, nil, s.objects)
	if err != nil {
		return nil, nil, nil, err
	}
	return proj, projTrees, projBlobs, nil
}

func normalizeCapsuleMergeStrategy(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "ours":
		return "ours"
	case "theirs":
		return "theirs"
	case "quarantine":
		return "quarantine"
	default:
		return ""
	}
}

func (s *Service) prepareCapsuleMerge(
	ctx context.Context,
	targetRepo, dstBranch string,
	capObj *memrepo.MemoryCapsule,
	lastHead memrepo.CommitObject,
	principal *policy.Principal,
	strategy string,
	resolutions map[string]string,
	ownerSync bool,
) (*preparedCapsuleMerge, error) {
	out := &preparedCapsuleMerge{}
	var curCommit *memrepo.CommitObject
	if curBr, bErr := s.db.GetMemBranch(targetRepo, dstBranch); bErr == nil && curBr.HeadCommit != "" {
		out.expHead = curBr.HeadCommit
		out.genPub = curBr.GenesisPub
		out.genID = curBr.GenesisShardID
		if curRow, rErr := s.db.GetMemCommit(curBr.HeadCommit); rErr == nil {
			cc := commitFromRow(curRow)
			curCommit = &cc
			out.parents = append(out.parents, memrepo.ParentRef{
				CommitHash: cc.CommitHash,
				AnchorTxID: cc.AnchorTxID,
			})
		}
	}
	if out.genPub == "" || out.genID == "" {
		localAnchors, _ := s.db.ListAnchors(targetRepo)
		out.genPub, out.genID, _ = s.resolveRepoGenesis(ctx, targetRepo, localAnchors)
	}
	sellerAnchorTx := lastHead.AnchorTxID
	if sellerAnchorTx == "" && len(capObj.Anchors) > 0 {
		sellerAnchorTx = capObj.Anchors[len(capObj.Anchors)-1].TxID
	}
	repoGen := ""
	if !ownerSync {
		repoGen = strings.TrimSpace(capObj.GenesisShardID)
		if repoGen == "" {
			repoGen = strings.TrimSpace(capObj.OwnerPub)
		}
		if repoGen == "" {
			repoGen = "external:" + strings.TrimSpace(capObj.Repo)
		}
	}
	out.parents = append(out.parents, memrepo.ParentRef{
		CommitHash:  lastHead.CommitHash,
		AnchorTxID:  sellerAnchorTx,
		RepoGenesis: repoGen,
	})

	msg := fmt.Sprintf("Fork & merge verified capsule %s (%d commits)", capObj.Repo, len(capObj.Commits))

	// Fast-path: target branch has no commits yet -> preserve all capsule tree entries directly.
	if curCommit == nil {
		mergedEntries := make(map[string]memrepo.TreeEntry)
		if srcEntries, fErr := memrepo.FlattenTreeFromMap(lastHead.TreeHash, capObj.Trees); fErr == nil {
			for _, e := range srcEntries {
				mergedEntries[e.Path] = e
			}
		} else if tr, ok := capObj.Trees[lastHead.TreeHash]; ok {
			for _, e := range tr.Entries {
				mergedEntries[e.Path] = e
			}
		}
		prep, pErr := s.prepareFileSnapshot(
			ctx, targetRepo, nil, msg, "capsule-merge",
			&commitSnapshotOpts{PreservedEntries: mergedEntries},
		)
		if pErr != nil {
			return nil, fmt.Errorf("memory: prepare capsule merge: %w", pErr)
		}
		out.prep = prep
		return out, nil
	}

	// Target branch already has commits: perform a true LCA 3-way merge via go-git/v5 Commit.MergeBase()
	// so local edits are never silently overwritten by an incoming capsule.
	readPrincipal := ownerPrincipal()
	if principal != nil && principal.ID != "" {
		readPrincipal = *principal
	}
	proj, combinedTrees, combinedBlobs, err := s.buildCombinedCapsuleProjection(ctx, targetRepo, capObj, readPrincipal)
	if err != nil {
		return nil, fmt.Errorf("memory: build capsule 3-way projection: %w", err)
	}
	peerRedactedBlobs := make(map[string]bool)
	for bh, b := range capObj.Blobs {
		if b.Redacted {
			peerRedactedBlobs[bh] = true
		}
	}
	normStrategy := normalizeCapsuleMergeStrategy(strategy)
	mergeRes, err := memrepo.ThreeWayMergeCapsuleTrees(
		proj,
		curCommit.CommitHash,
		lastHead.CommitHash,
		combinedTrees,
		combinedBlobs,
		peerRedactedBlobs,
		s.objects,
		resolutions,
		normStrategy,
	)
	if err != nil {
		return nil, fmt.Errorf("memory: capsule 3-way merge: %w", err)
	}
	if len(mergeRes.Conflicts) > 0 {
		out.conflicts = mergeRes.Conflicts
		return out, nil
	}

	existingByPath, existingByContent := s.collectStoredTreeMeta(combinedTrees, curCommit.TreeHash, lastHead.TreeHash)
	prep, pErr := s.prepareFileSnapshot(
		ctx, targetRepo, mergeRes.MergedFiles, msg, "capsule-merge",
		&commitSnapshotOpts{
			PreservedEntries:  mergeRes.PreservedEncrypted,
			ExistingEntries:   existingByPath,
			ExistingByContent: existingByContent,
		},
	)
	if pErr != nil {
		return nil, fmt.Errorf("memory: prepare capsule 3-way merge snapshot: %w", pErr)
	}
	out.prep = prep
	return out, nil
}

func persistCapsuleObjectsTx(rtx *store.RepoTx, capObj *memrepo.MemoryCapsule, now int64) error {
	for _, b := range capObj.Blobs {
		bRaw, mErr := memrepo.EncodeBlobObjectCBOR(b)
		if mErr != nil {
			return fmt.Errorf("memory: encode imported blob %s: %w", b.BlobHash, mErr)
		}
		if err := rtx.PutMemObject(b.BlobHash, "blob", bRaw, now); err != nil {
			return fmt.Errorf("memory: save imported blob %s: %w", b.BlobHash, err)
		}
		if b.Redacted || b.Forgotten {
			if err := rtx.MarkBlobRedacted(b.BlobHash, "imported-stub", "", now); err != nil {
				return err
			}
		}
	}
	for _, tr := range capObj.Trees {
		tRaw, mErr := memrepo.EncodeTreeObjectCBOR(tr)
		if mErr != nil {
			return fmt.Errorf("memory: encode imported tree %s: %w", tr.TreeHash, mErr)
		}
		if err := rtx.PutMemObject(tr.TreeHash, "tree", tRaw, now); err != nil {
			return fmt.Errorf("memory: save imported tree %s: %w", tr.TreeHash, err)
		}
	}
	return nil
}

type persistedCapsuleFragStats struct {
	importedFrags   int
	importedCommits int
	importedSeqs    []int64
	seqByOriginSeq  map[int64]int64
	seqByOriginHDP  map[string]int64
}

func persistCapsuleFragmentsAndCommitsTx(
	rtx *store.RepoTx,
	capObj *memrepo.MemoryCapsule,
	targetRepo, importBranch, branchGenPub, branchGenID string,
	isForeignImport, ownerSync bool,
	now int64,
) (persistedCapsuleFragStats, error) {
	localSeqByCommit := make(map[string]int64, len(capObj.Fragments))
	localSeqByOriginSeq := make(map[int64]int64, len(capObj.Fragments))
	localSeqByOriginHDP := make(map[string]int64, len(capObj.Fragments))
	var out persistedCapsuleFragStats
	for _, f := range capObj.Fragments {
		if f.Forgotten && isForeignImport {
			continue
		}
		origSeq := f.Seq
		origHDP := strings.ToLower(strings.TrimSpace(f.HDP))
		f.Shard = targetRepo
		f.Tainted = !ownerSync
		if f.Supersedes > 0 {
			if mapped, ok := localSeqByOriginSeq[f.Supersedes]; ok {
				f.Supersedes = mapped
			} else if isForeignImport || !strings.EqualFold(targetRepo, capObj.Repo) {
				f.Supersedes = 0
			}
		}
		if isForeignImport {
			// Never trust a foreign capsule's self-declared Distilled flag (prevents autonomous resale laundering).
			f.Distilled = false
			f.BatchN = -1
			f.LeafIndex = -1
			f.AnchorTxID = ""
		}
		storedF, dedup, aErr := rtx.AppendFragment(f)
		if aErr != nil {
			return out, fmt.Errorf("memory: append imported fragment seq=%d: %w", origSeq, aErr)
		}
		if storedF.CommitHash != "" {
			localSeqByCommit[storedF.CommitHash] = storedF.Seq
		}
		if origSeq > 0 {
			localSeqByOriginSeq[origSeq] = storedF.Seq
		}
		if origHDP != "" {
			localSeqByOriginHDP[origHDP] = storedF.Seq
		}
		if !dedup && !f.Forgotten {
			out.importedFrags++
			out.importedSeqs = append(out.importedSeqs, storedF.Seq)
			if storedF.BorgGroup == "" && storedF.LatticeEpoch == 0 && len(f.Data) > 0 && !IsSystemShard(storedF.Shard) {
				if claims := attachShardSeqEvidenceRefs(storedF.Shard, storedF.Seq, populateCompiledAssertions(core.SegmentAtomicClaims(string(f.Data)))); len(claims) > 0 {
					if cErr := rtx.SaveFragmentClaims(storedF.Shard, storedF.Seq, claims, false, now); cErr != nil {
						return out, fmt.Errorf("memory: index imported fragment claims seq=%d: %w", storedF.Seq, cErr)
					}
				}
			}
		}
	}
	if out.importedFrags > 0 {
		if rbErr := rtx.RebindImportedAORGEdges(targetRepo, capObj.Repo, out.importedSeqs, localSeqByOriginSeq); rbErr != nil {
			return out, fmt.Errorf("memory: rebind imported aorg edges: %w", rbErr)
		}
	}
	for _, c := range capObj.Commits {
		row := rowFromCommit(c)
		// Preserve original signed (Repo, Branch, Seq) so VerifyCommitObject stays valid on re-export.
		row.OriginRepo = c.Repo
		row.OriginBranch = c.Branch
		row.OriginSeq = c.Seq
		row.Repo = targetRepo
		row.Branch = importBranch
		if ls, ok := localSeqByCommit[c.CommitHash]; ok {
			row.Seq = ls
		} else if ls, ok := localSeqByOriginSeq[c.Seq]; ok {
			row.Seq = ls
		} else {
			// Commit's blob was redacted to a stub (e.g. L25/L80 excluded from Shareable capsule);
			// OriginSeq preserves c.Seq for commit signature verification while local Seq=0 prevents aliasing.
			row.Seq = 0
		}
		if err := rtx.SaveMemCommit(row); err != nil {
			return out, fmt.Errorf("memory: save imported commit %s: %w", c.CommitHash, err)
		}
		out.importedCommits++
	}
	if len(capObj.Commits) > 0 {
		lastHead := capObj.Commits[len(capObj.Commits)-1]
		if lastHead.CommitHash != "" {
			genPub := capObj.GenesisPub
			genID := capObj.GenesisShardID
			if branchGenPub != "" && branchGenID != "" {
				genPub = branchGenPub
				genID = branchGenID
			}
			if err := rtx.UpsertMemBranch(store.MemBranchRow{
				Repo:           targetRepo,
				Branch:         importBranch,
				HeadCommit:     lastHead.CommitHash,
				GenesisPub:     genPub,
				GenesisShardID: genID,
				UpdatedAt:      now,
			}); err != nil {
				return out, fmt.Errorf("memory: save imported branch %s/%s: %w", targetRepo, importBranch, err)
			}
		}
	}
	out.seqByOriginSeq = localSeqByOriginSeq
	out.seqByOriginHDP = localSeqByOriginHDP
	return out, nil
}

func persistCapsuleTransitionsAndAnchorsTx(
	rtx *store.RepoTx,
	capObj *memrepo.MemoryCapsule,
	ver *memrepo.CapsuleVerifyReport,
	targetRepo, anchorTargetShard string,
	isForeignImport bool,
) error {
	trShard := anchorTargetShard
	if !isForeignImport {
		trShard = targetRepo
	}
	for _, trRec := range capObj.Transitions {
		trCBOR, eErr := core.EncodeTransitionCBOR(trRec)
		if eErr != nil {
			return fmt.Errorf("memory: encode imported transition seq=%d: %w", trRec.Seq, eErr)
		}
		if err := rtx.SaveTransitionIgnore(store.TransitionRow{
			Shard:        trShard,
			Seq:          trRec.Seq,
			Hash:         core.ToHex(trRec.Hash),
			PrevQ:        core.ToHex(trRec.PrevStateQ),
			NextQ:        core.ToHex(trRec.NextStateQ),
			CommitHash:   core.ToHex(trRec.CommitHash),
			TreeHash:     core.ToHex(trRec.TreeHash),
			PolicyHash:   core.ToHex(trRec.PolicyHash),
			OntologyHash: core.ToHex(trRec.OntologyHash),
			BodyCBOR:     trCBOR,
			CreatedAt:    trRec.Timestamp,
		}); err != nil {
			return fmt.Errorf("memory: save imported transition seq=%d: %w", trRec.Seq, err)
		}
	}
	for _, a := range capObj.Anchors {
		a.Shard = anchorTargetShard
		// Never trust untrusted Settled=true or BlockHeight; strictly trust verified BUMP values from VerifyCapsule.
		a.Settled = ver.SettledByN[a.N]
		a.BlockHeight = ver.BlockHeightByN[a.N]
		if err := rtx.SaveBatchAnchorStrict(a); err != nil {
			return fmt.Errorf("memory: save imported capsule anchor n=%d: %w", a.N, err)
		}
	}
	return nil
}

func (s *Service) verifyCapsuleForImport(
	ctx context.Context,
	capObj *memrepo.MemoryCapsule,
	preVer *memrepo.CapsuleVerifyReport,
	targetRepo, dstBranch string,
	mergeIntoMain bool,
) (*memrepo.CapsuleVerifyReport, *CapsuleImportResult, error) {
	if capObj != nil && capObj.Network != "" && s.port != nil {
		activeNet := core.NormalizeNetwork(s.port.Network())
		capNet := core.NormalizeNetwork(capObj.Network)
		if activeNet != "" && activeNet != "memory" && capNet != "" && capNet != "memory" && activeNet != capNet {
			return nil, nil, fmt.Errorf("%w: .nkt capsule network %q cannot be imported into %q node", core.ErrCrossNetworkArtifact, capNet, activeNet)
		}
	}
	if preVer != nil && preVer.OK {
		return preVer, nil, nil
	}
	localBase := s.resolveLocalBaseAnchor(targetRepo, capObj, mergeIntoMain)
	ver, err := memrepo.VerifyCapsuleWithOpts(ctx, capObj, memrepo.CapsuleVerifyOpts{
		Objects:         s.objects,
		Tracker:         s.port.Tracker(),
		MemoryMode:      s.port.Network() == "memory",
		LocalBaseAnchor: localBase,
	})
	if err != nil {
		return nil, nil, err
	}
	if !ver.OK {
		return ver, &CapsuleImportResult{Repo: targetRepo, Branch: dstBranch, Verification: ver}, fmt.Errorf("memory: capsule verification failed: %s", ver.Reason)
	}
	return ver, nil, nil
}

func (s *Service) resolveCapsuleImportShards(targetRepo, dstBranch string, mergeIntoMain bool, capObj *memrepo.MemoryCapsule) (isForeign bool, anchorTargetShard, importBranch string) {
	isForeign = mergeIntoMain || !strings.EqualFold(capObj.OwnerPub, s.port.IdentityPubHex()) || !strings.EqualFold(targetRepo, capObj.Repo)
	anchorTargetShard = targetRepo
	if isForeign {
		tag := capObj.GenesisShardID
		if tag == "" {
			tag = capObj.Repo
		}
		if tag == "" {
			tag = "external"
		}
		anchorTargetShard = "import:" + tag
	}
	importBranch = dstBranch
	if mergeIntoMain {
		tag := capObj.GenesisShardID
		if len(tag) > 8 {
			tag = tag[:8]
		}
		if tag == "" {
			tag = "import"
		}
		importBranch = "fork/" + tag
	}
	return isForeign, anchorTargetShard, importBranch
}

type importCapsuleReq struct {
	capObj        *memrepo.MemoryCapsule
	preVer        *memrepo.CapsuleVerifyReport
	targetRepo    string
	targetBranch  string
	mergeIntoMain bool
	ownerSync     bool
	principal     *policy.Principal
	mergeStrategy string
	resolutions   map[string]string
}

func (s *Service) importDecodedCapsule(ctx context.Context, req importCapsuleReq) (*CapsuleImportResult, error) {
	cap := req.capObj
	explicitTarget := strings.TrimSpace(req.targetRepo)
	targetRepo := explicitTarget
	if targetRepo == "" {
		targetRepo = cap.Repo
	}
	if err := ValidateShardName(targetRepo, false); err != nil {
		return nil, err
	}
	if IsPrivilegedSchemaShard(targetRepo) {
		var selfPub string
		if s.Chain() != nil {
			selfPub = strings.ToLower(strings.TrimSpace(s.Chain().IdentityPubHex()))
		}
		foreign := cap.GenesisPub != "" && selfPub != "" && !strings.EqualFold(cap.GenesisPub, selfPub)
		if !foreign && len(cap.Commits) > 0 && selfPub != "" {
			if ap := strings.TrimSpace(cap.Commits[len(cap.Commits)-1].AuthorPub); ap != "" && !strings.EqualFold(ap, selfPub) {
				foreign = true
			}
		}
		operatorExplicit := explicitTarget != "" && req.principal != nil && req.principal.Level >= 100
		if foreign && !operatorExplicit {
			return nil, ValidateExternalImportShardName(targetRepo)
		}
	}
	dstBranch, err := memrepo.NormalizeBranch(req.targetBranch)
	if err != nil {
		return nil, err
	}
	if err := s.authorizeRepoWrite(targetRepo, targetRepo+"#import", "capsule-import", req.principal); err != nil {
		return nil, err
	}

	ver, failRes, err := s.verifyCapsuleForImport(ctx, cap, req.preVer, targetRepo, dstBranch, req.mergeIntoMain)
	if err != nil {
		return failRes, err
	}

	unlock := s.lockShard(targetRepo)
	defer unlock()

	isForeignImport, anchorTargetShard, importBranch := s.resolveCapsuleImportShards(targetRepo, dstBranch, req.mergeIntoMain, cap)

	var lastHead memrepo.CommitObject
	if len(cap.Commits) > 0 {
		lastHead = cap.Commits[len(cap.Commits)-1]
	}
	normStrategy := normalizeCapsuleMergeStrategy(req.mergeStrategy)
	// Inbound Trojan firewall: scan foreign capsule fragments and inline blobs for prompt-injection
	// imperatives, Unicode bidi/tag spoofing, role escapes, or fake nektarr1.* footers; auto-quarantine on hit.
	if isForeignImport && !req.ownerSync && normStrategy != "quarantine" {
		if capsuleTriggersInboundQuarantine(cap) {
			normStrategy = "quarantine"
		}
	}
	mergedCacheKey := fmt.Sprintf("%s\x00%s\x00%s\x00%t\x00%s", targetRepo, dstBranch, importBranch, req.mergeIntoMain, lastHead.CommitHash)
	if lastHead.CommitHash != "" && normStrategy != "quarantine" {
		s.mergedCapMu.RLock()
		cachedMergeHash, hit := s.mergedCapsules[mergedCacheKey]
		s.mergedCapMu.RUnlock()
		if hit {
			return &CapsuleImportResult{
				Repo:            targetRepo,
				Branch:          dstBranch,
				MergeCommitHash: cachedMergeHash,
				Verification:    ver,
			}, nil
		}
		if impBr, bErr := s.db.GetMemBranch(targetRepo, importBranch); bErr == nil && impBr.HeadCommit == lastHead.CommitHash {
			if !req.mergeIntoMain {
				s.recordMergedCapsuleCache(mergedCacheKey, "")
				return &CapsuleImportResult{
					Repo:         targetRepo,
					Branch:       dstBranch,
					Verification: ver,
				}, nil
			}
			if dstBr, dErr := s.db.GetMemBranch(targetRepo, dstBranch); dErr == nil && s.isCommitAlreadyMerged(dstBr.HeadCommit, lastHead.CommitHash) {
				s.recordMergedCapsuleCache(mergedCacheKey, dstBr.HeadCommit)
				return &CapsuleImportResult{
					Repo:            targetRepo,
					Branch:          dstBranch,
					MergeCommitHash: dstBr.HeadCommit,
					Verification:    ver,
				}, nil
			}
		}
	}

	if err := s.checkCapsuleAnchorConflicts(targetRepo, anchorTargetShard, cap); err != nil {
		return nil, err
	}

	now := time.Now().Unix()

	// Personal multi-device ownerSync uses true Git DAG fast-forward and deterministic symmetric
	// tie-breaking so paired devices converge onto the EXACT same HeadCommit with zero synthetic
	// merge-of-merge ping-pong loops across devices with distinct wallet keys.
	var (
		mergePlan        *preparedCapsuleMerge
		quarantineBranch string
		mergeConflicts   []memrepo.MergeConflict
		fastForwardMain  bool
		keepLocalMain    bool
		ffGenPub         string
		ffGenID          string
		dstHeadBefore    string
	)
	if req.ownerSync && req.mergeIntoMain && lastHead.CommitHash != "" && normStrategy != "quarantine" {
		dstBr, dstErr := s.db.GetMemBranch(targetRepo, dstBranch)
		if dstErr == nil {
			dstHeadBefore = dstBr.HeadCommit
		}
		if dstHeadBefore != "" && s.isCommitInAncestry(dstHeadBefore, lastHead.CommitHash, nil) {
			s.recordMergedCapsuleCache(mergedCacheKey, dstHeadBefore)
			return &CapsuleImportResult{
				Repo:            targetRepo,
				Branch:          dstBranch,
				MergeCommitHash: dstHeadBefore,
				Verification:    ver,
			}, nil
		}
		capCommitMap := make(map[string]memrepo.CommitObject, len(cap.Commits))
		for _, c := range cap.Commits {
			capCommitMap[c.CommitHash] = c
		}
		if dstHeadBefore == "" || s.isCommitInAncestry(lastHead.CommitHash, dstHeadBefore, capCommitMap) {
			fastForwardMain = true
		} else if s.allCapsuleFragmentsPresent(targetRepo, cap.Fragments) && s.commitTreesContentEqual(dstHeadBefore, lastHead.TreeHash, cap.Trees) {
			// Simultaneous symmetric merges with identical file trees and zero new fragments:
			// canonically converge onto the lexicographically higher CommitHash with zero new merge commits.
			if strings.Compare(lastHead.CommitHash, dstHeadBefore) > 0 {
				fastForwardMain = true
			} else {
				keepLocalMain = true
			}
		}
		if fastForwardMain {
			importBranch = dstBranch
			if dstErr == nil && dstBr.GenesisPub != "" && dstBr.GenesisShardID != "" {
				ffGenPub = dstBr.GenesisPub
				ffGenID = dstBr.GenesisShardID
			} else {
				localAnchors, _ := s.db.ListAnchors(targetRepo)
				ffGenPub, ffGenID, _ = s.resolveRepoGenesis(ctx, targetRepo, localAnchors)
			}
		}
	}

	if req.mergeIntoMain && lastHead.CommitHash != "" && !fastForwardMain && !keepLocalMain {
		if normStrategy == "quarantine" {
			quarantineBranch = importBranch
		} else {
			mergePlan, err = s.prepareCapsuleMerge(ctx, targetRepo, dstBranch, cap, lastHead, req.principal, normStrategy, req.resolutions, req.ownerSync)
			if err != nil {
				return nil, err
			}
			if mergePlan != nil && len(mergePlan.conflicts) > 0 {
				mergeConflicts = mergePlan.conflicts
				quarantineBranch = importBranch
				mergePlan = nil
			}
		}
	}

	var (
		fragStats       persistedCapsuleFragStats
		mergeCommitHash string
		mainAdvanced    bool
	)

	if err := s.db.RunRepoTx(func(rtx *store.RepoTx) error {
		if err := persistCapsuleObjectsTx(rtx, cap, now); err != nil {
			return err
		}
		var fErr error
		fragStats, fErr = persistCapsuleFragmentsAndCommitsTx(rtx, cap, targetRepo, importBranch, ffGenPub, ffGenID, isForeignImport, req.ownerSync, now)
		if fErr != nil {
			return fErr
		}
		if err := persistCapsuleTransitionsAndAnchorsTx(rtx, cap, ver, targetRepo, anchorTargetShard, isForeignImport); err != nil {
			return err
		}
		if fastForwardMain {
			mergeCommitHash = lastHead.CommitHash
			mainAdvanced = true
			return nil
		}
		if keepLocalMain {
			mergeCommitHash = dstHeadBefore
			return nil
		}
		if mergePlan != nil && mergePlan.prep != nil {
			mc, mErr := s.commitFileSnapshotTx(
				ctx, rtx, targetRepo, dstBranch, mergePlan.parents,
				mergePlan.prep, mergePlan.genPub, mergePlan.genID,
				&commitSnapshotOpts{
					ExpectedHead:          mergePlan.expHead,
					HasExpectedHead:       true,
					SkipSyntheticFragment: fragStats.importedFrags > 0 || req.ownerSync,
					ForceTainted:          isForeignImport && !req.ownerSync,
				},
			)
			if mErr != nil {
				return fmt.Errorf("memory: commit capsule merge: %w", mErr)
			}
			mergeCommitHash = mc.CommitHash
			mainAdvanced = true
		}
		return nil
	}); err != nil {
		return nil, err
	}

	s.invalidateProjectionCache()
	if lastHead.CommitHash != "" && normStrategy != "quarantine" && quarantineBranch == "" {
		s.recordMergedCapsuleCache(mergedCacheKey, mergeCommitHash)
	}
	if fragStats.importedFrags > 0 || mainAdvanced {
		s.notifyRemember(targetRepo)
	}

	return &CapsuleImportResult{
		Repo:             targetRepo,
		Branch:           dstBranch,
		ImportedCommits:  fragStats.importedCommits,
		ImportedFrags:    fragStats.importedFrags,
		ImportedSeqs:     fragStats.importedSeqs,
		MergeCommitHash:  mergeCommitHash,
		QuarantineBranch: quarantineBranch,
		MergeConflicts:   mergeConflicts,
		Verification:     ver,
	}, nil
}

// checkOutboundCapsuleSecrets fails closed if any readable blob or fragment in an outbound Law Book
// archive contains hard credentials/secrets.
func checkOutboundCapsuleSecrets(repo string, capObj *memrepo.MemoryCapsule) error {
	if capObj == nil {
		return nil
	}
	for _, f := range capObj.Fragments {
		if len(f.Data) == 0 || f.Forgotten {
			continue
		}
		if res := policy.Scrub(string(f.Data)); res.Verdict == policy.ScrubBlocked {
			return fmt.Errorf("memory: outbound %s#%d blocked by secret scrubber (%s)", repo, f.Seq, strings.Join(res.BlockedRules, ", "))
		}
	}
	return nil
}

func (s *Service) recordMergedCapsuleCache(key, mergeHash string) {
	s.mergedCapMu.Lock()
	if s.mergedCapsules == nil {
		s.mergedCapsules = make(map[string]string, 64)
	} else if len(s.mergedCapsules) >= 1024 {
		clear(s.mergedCapsules)
	}
	s.mergedCapsules[key] = mergeHash
	s.mergedCapMu.Unlock()
}

func (s *Service) isCommitAlreadyMerged(branchHead, targetCommit string) bool {
	return s.isCommitInAncestry(branchHead, targetCommit, nil)
}

func (s *Service) isCommitInAncestry(startHash, targetHash string, extra map[string]memrepo.CommitObject) bool {
	startHash = strings.TrimSpace(startHash)
	targetHash = strings.TrimSpace(targetHash)
	if startHash == "" || targetHash == "" {
		return false
	}
	if startHash == targetHash {
		return true
	}
	visited := make(map[string]struct{}, 64)
	queue := []string{startHash}
	const maxAncestryWalk = 16384
	for len(queue) > 0 && len(visited) < maxAncestryWalk {
		cur := queue[0]
		queue = queue[1:]
		if _, seen := visited[cur]; seen {
			continue
		}
		visited[cur] = struct{}{}
		var parents []memrepo.ParentRef
		if extra != nil {
			if c, ok := extra[cur]; ok {
				parents = c.Parents
			}
		}
		if parents == nil {
			row, err := s.db.GetMemCommit(cur)
			if err != nil {
				continue
			}
			parents = commitFromRow(row).Parents
		}
		for _, p := range parents {
			ph := strings.TrimSpace(p.CommitHash)
			if ph == "" {
				continue
			}
			if ph == targetHash {
				return true
			}
			if _, seen := visited[ph]; !seen {
				queue = append(queue, ph)
			}
		}
	}
	return false
}

func (s *Service) allCapsuleFragmentsPresent(targetRepo string, frags []store.FragmentRecord) bool {
	for _, f := range frags {
		if f.Forgotten {
			continue
		}
		hdp := strings.TrimSpace(f.HDP)
		if hdp == "" {
			return false
		}
		if _, err := s.db.GetFragmentByHDP(targetRepo, hdp); err != nil {
			return false
		}
	}
	return true
}

func (s *Service) commitTreesContentEqual(localCommitHash, remoteTreeHash string, capTrees map[string]memrepo.TreeObject) bool {
	localRow, err := s.db.GetMemCommit(strings.TrimSpace(localCommitHash))
	if err != nil {
		return false
	}
	if localRow.TreeHash == "" && remoteTreeHash == "" {
		return true
	}
	if localRow.TreeHash != "" && localRow.TreeHash == remoteTreeHash {
		return true
	}
	localTr, err := s.loadTreeObject(localRow.TreeHash)
	if err != nil || localTr == nil {
		return false
	}
	remoteEntries, err := memrepo.FlattenTreeFromMap(remoteTreeHash, capTrees)
	if err != nil {
		return false
	}
	if len(localTr.Entries) != len(remoteEntries) {
		return false
	}
	byPath := make(map[string]string, len(localTr.Entries))
	for _, e := range localTr.Entries {
		byPath[e.Path] = strings.ToLower(e.ContentSHA256)
	}
	for _, e := range remoteEntries {
		want, ok := byPath[e.Path]
		if !ok || want != strings.ToLower(e.ContentSHA256) {
			return false
		}
	}
	return true
}

type countingWriter struct {
	w io.Writer
	n int
}

func (cw *countingWriter) Write(p []byte) (int, error) {
	n, err := cw.w.Write(p)
	cw.n += n
	return n, err
}
