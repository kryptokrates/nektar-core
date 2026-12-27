package memengine

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-core/core"
	policy "github.com/kryptokrates/nektar-core/guard"
	"github.com/kryptokrates/nektar-core/memrepo"
	"github.com/kryptokrates/nektar-core/protocol"
	"github.com/kryptokrates/nektar-core/store"
)

func (s *Service) buildCombinedPacketProjection(
	ctx context.Context,
	targetRepo string,
	capObj *memrepo.MemoryPacket,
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

func normalizePacketMergeStrategy(raw string) string {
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

func (s *Service) preparePacketMerge( //nolint:gocognit,revive // 3-way Git-DAG merge preparation with conflict detection
	ctx context.Context,
	targetRepo, dstBranch string,
	capObj *memrepo.MemoryPacket,
	lastHead memrepo.CommitObject,
	principal *policy.Principal,
	strategy string,
	resolutions map[string]string,
	ownerSync bool,
) (*preparedPacketMerge, error) {
	out := &preparedPacketMerge{}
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
	proj, combinedTrees, combinedBlobs, err := s.buildCombinedPacketProjection(ctx, targetRepo, capObj, readPrincipal)
	if err != nil {
		return nil, fmt.Errorf("memory: build capsule 3-way projection: %w", err)
	}
	peerRedactedBlobs := make(map[string]bool)
	for bh, b := range capObj.Blobs {
		if b.Redacted {
			peerRedactedBlobs[bh] = true
		}
	}
	normStrategy := normalizePacketMergeStrategy(strategy)
	mergeRes, err := memrepo.ThreeWayMergePacketTrees(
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

func persistPacketObjectsTx(rtx *store.RepoTx, capObj *memrepo.MemoryPacket, now int64) error {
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

type persistedPacketFragStats struct {
	importedFrags   int
	importedCommits int
	importedSeqs    []int64
	seqByOriginSeq  map[int64]int64
	seqByOriginHDP  map[string]int64
}

func persistPacketFragmentsAndCommitsTx( //nolint:gocognit,revive,funlen // atomic SQLite RepoTx persisting fragments, AORG rebinds, commits, and branch head
	rtx *store.RepoTx,
	capObj *memrepo.MemoryPacket,
	targetRepo, importBranch, branchGenPub, branchGenID string,
	isForeignImport, ownerSync bool,
	existingNodeSeqs map[string]int64,
	now int64,
) (persistedPacketFragStats, error) {
	localSeqByCommit := make(map[string]int64, len(capObj.Fragments))
	localSeqByOriginSeq := make(map[int64]int64, len(capObj.Fragments))
	localSeqByOriginHDP := make(map[string]int64, len(capObj.Fragments))
	localSeqByNodePub := make(map[string]int64, len(existingNodeSeqs)+len(capObj.Fragments))
	for k, v := range existingNodeSeqs {
		localSeqByNodePub[k] = v
	}
	originByHDP, originHDPBySeq := memrepo.IndexPacketOriginsAndHDPs(capObj)
	var out persistedPacketFragStats
	for _, f := range capObj.Fragments {
		if f.Forgotten && isForeignImport {
			continue
		}
		origSeq, origHDP := f.Seq, strings.ToLower(strings.TrimSpace(f.HDP))
		if err := memrepo.ApplyImportedFragmentOrigin(&f, memrepo.ImportOriginCtx{
			Packet: capObj, TargetRepo: targetRepo, IsForeignImport: isForeignImport,
			OriginByHDP: originByHDP, LocalSeqByOriginSeq: localSeqByOriginSeq,
			LocalSeqByNodePub: localSeqByNodePub, OriginHDPBySeq: originHDPBySeq,
		}); err != nil {
			return out, err
		}
		f.Shard, f.Tainted = targetRepo, !ownerSync
		if isForeignImport {
			f.Distilled, f.BatchN, f.LeafIndex, f.AnchorTxID = false, -1, -1, ""
			if core.NormalizeRecordClass(f.RecordClass) != core.RecordClassTrace {
				f.Leaf = core.ToHex(core.ComputeLeaf(core.Fragment{
					HDP: decodeHex32(f.HDP), Ciphertext: f.Ciphertext, MPERoot: decodeHex32(f.MPERoot),
					ContentSHA256: decodeHex32(f.ContentSHA256), CommitHash: decodeHex32(f.CommitHash),
					TransitionHash: decodeHex32(f.TransitionHash), RecordClass: f.RecordClass,
					Level: f.Level, Public: f.Public, Tainted: f.Tainted, Distilled: f.Distilled,
					DeltaPatchHash: decodeHex32(f.DeltaPatchHash), OriginHash: memrepo.OriginHashBytes(f.OriginJSON),
				}))
			}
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
			if oe, ok := originByHDP[origHDP]; ok && oe.NodePub != "" {
				localSeqByNodePub[strings.ToLower(strings.TrimSpace(oe.NodePub))] = storedF.Seq
			}
		}
		if !dedup && !f.Forgotten { //nolint:nestif // index atomic claims only on newly persisted unlocked user fragments
			out.importedFrags++
			out.importedSeqs = append(out.importedSeqs, storedF.Seq)
			if storedF.BorgGroup == "" && storedF.LatticeEpoch == 0 && len(f.Data) > 0 && !IsSystemShard(storedF.Shard) {
				if claims := attachShardSeqEvidenceRefs(storedF.Shard, storedF.Seq, populateCompiledAssertions(protocol.SegmentAtomicClaims(string(f.Data)))); len(claims) > 0 {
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
			// Commit's blob was redacted to a stub (e.g. Context / Vault excluded from Public capsule);
			// OriginSeq preserves c.Seq for commit signature verification while local Seq=0 prevents aliasing.
			row.Seq = 0
		}
		if err := rtx.SaveMemCommit(row); err != nil {
			return out, fmt.Errorf("memory: save imported commit %s: %w", c.CommitHash, err)
		}
		out.importedCommits++
	}
	if len(capObj.Commits) > 0 { //nolint:nestif // update imported branch head when non-empty commit list present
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

func persistPacketTransitionsAndAnchorsTx(
	rtx *store.RepoTx,
	capObj *memrepo.MemoryPacket,
	ver *memrepo.PacketVerifyReport,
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
		// Never trust untrusted Settled=true or BlockHeight; strictly trust verified BUMP values from VerifyMemoryPacket.
		a.Settled = ver.SettledByN[a.N]
		a.BlockHeight = ver.BlockHeightByN[a.N]
		if err := rtx.SaveBatchAnchorStrict(a); err != nil {
			return fmt.Errorf("memory: save imported capsule anchor n=%d: %w", a.N, err)
		}
	}
	return nil
}

func (s *Service) verifyPacketForImport(
	ctx context.Context,
	capObj *memrepo.MemoryPacket,
	preVer *memrepo.PacketVerifyReport,
	targetRepo, dstBranch string,
	mergeIntoMain bool,
) (*memrepo.PacketVerifyReport, *PacketImportResult, error) {
	if capObj != nil && capObj.Network != "" && s.port != nil {
		activeNet := protocol.NormalizeNetwork(s.port.Network())
		capNet := protocol.NormalizeNetwork(capObj.Network)
		if activeNet != "" && activeNet != "memory" && capNet != "" && capNet != "memory" && activeNet != capNet {
			return nil, nil, fmt.Errorf("%w: MemoryPacket network %q cannot be imported into %q node", protocol.ErrCrossNetworkArtifact, capNet, activeNet)
		}
	}
	if preVer != nil && preVer.OK {
		return preVer, nil, nil
	}
	localBase := s.resolveLocalBaseAnchor(targetRepo, capObj, mergeIntoMain)
	ver, err := memrepo.VerifyMemoryPacketWithOpts(ctx, capObj, memrepo.PacketVerifyOpts{
		Objects:         s.objects,
		Tracker:         s.port.Tracker(),
		MemoryMode:      s.port.Network() == "memory",
		LocalBaseAnchor: localBase,
	})
	if err != nil {
		return nil, nil, err
	}
	if !ver.OK {
		return ver, &PacketImportResult{Repo: targetRepo, Branch: dstBranch, Verification: ver}, fmt.Errorf("memory: capsule verification failed: %s", ver.Reason)
	}
	return ver, nil, nil
}

func (s *Service) resolvePacketImportShards(targetRepo, dstBranch string, mergeIntoMain bool, capObj *memrepo.MemoryPacket) (isForeign bool, anchorTargetShard, importBranch string) {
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

type importPacketReq struct {
	capObj        *memrepo.MemoryPacket
	preVer        *memrepo.PacketVerifyReport
	targetRepo    string
	targetBranch  string
	mergeIntoMain bool
	ownerSync     bool
	principal     *policy.Principal
	mergeStrategy string
	resolutions   map[string]string
}

func (s *Service) importDecodedPacket(ctx context.Context, req importPacketReq) (*PacketImportResult, error) { //nolint:gocognit,funlen,maintidx // end-to-end MemoryPacket verification, quarantine screening, ownerSync fast-forward, and RepoTx commit
	cap := req.capObj
	explicitTarget := strings.TrimSpace(req.targetRepo)
	targetRepo := explicitTarget
	if targetRepo == "" {
		targetRepo = cap.Repo
	}
	if err := ValidateShardName(targetRepo, false); err != nil {
		return nil, err
	}
	if IsPrivilegedSchemaShard(targetRepo) { //nolint:nestif // block foreign imports into privileged system shards unless explicit operator override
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

	ver, failRes, err := s.verifyPacketForImport(ctx, cap, req.preVer, targetRepo, dstBranch, req.mergeIntoMain)
	if err != nil {
		return failRes, err
	}

	unlock := s.lockShard(targetRepo)
	defer unlock()

	isForeignImport, anchorTargetShard, importBranch := s.resolvePacketImportShards(targetRepo, dstBranch, req.mergeIntoMain, cap)

	if isForeignImport && !req.ownerSync {
		if sErr := s.validateForeignPacketSafety(ctx, cap, false); sErr != nil {
			return nil, sErr
		}
	}

	var lastHead memrepo.CommitObject
	if len(cap.Commits) > 0 {
		lastHead = cap.Commits[len(cap.Commits)-1]
	}
	normStrategy := normalizePacketMergeStrategy(req.mergeStrategy)
	// Inbound Trojan firewall: scan foreign capsule fragments and inline blobs for prompt-injection
	// imperatives, Unicode bidi/tag spoofing, role escapes, or fake nektarr1.* footers; auto-quarantine on hit.
	if isForeignImport && !req.ownerSync && normStrategy != "quarantine" {
		if packetTriggersInboundQuarantine(cap) {
			normStrategy = "quarantine"
		}
	}
	mergedCacheKey := fmt.Sprintf("%s\x00%s\x00%s\x00%t\x00%s", targetRepo, dstBranch, importBranch, req.mergeIntoMain, lastHead.CommitHash)
	if lastHead.CommitHash != "" && normStrategy != "quarantine" { //nolint:nestif // idempotent short-circuit for already-merged packet heads
		s.mergedCapMu.RLock()
		cachedMergeHash, hit := s.mergedPackets[mergedCacheKey]
		s.mergedCapMu.RUnlock()
		if hit {
			return &PacketImportResult{
				Repo:            targetRepo,
				Branch:          dstBranch,
				MergeCommitHash: cachedMergeHash,
				Verification:    ver,
			}, nil
		}
		if impBr, bErr := s.db.GetMemBranch(targetRepo, importBranch); bErr == nil && impBr.HeadCommit == lastHead.CommitHash {
			if !req.mergeIntoMain {
				s.recordMergedPacketCache(mergedCacheKey, "")
				return &PacketImportResult{
					Repo:         targetRepo,
					Branch:       dstBranch,
					Verification: ver,
				}, nil
			}
			if dstBr, dErr := s.db.GetMemBranch(targetRepo, dstBranch); dErr == nil && s.isCommitAlreadyMerged(dstBr.HeadCommit, lastHead.CommitHash) {
				s.recordMergedPacketCache(mergedCacheKey, dstBr.HeadCommit)
				return &PacketImportResult{
					Repo:            targetRepo,
					Branch:          dstBranch,
					MergeCommitHash: dstBr.HeadCommit,
					Verification:    ver,
				}, nil
			}
		}
	}

	if err := s.checkPacketAnchorConflicts(targetRepo, anchorTargetShard, cap); err != nil {
		return nil, err
	}

	now := time.Now().Unix()

	// Personal multi-device ownerSync uses true Git DAG fast-forward and deterministic symmetric
	// tie-breaking so paired devices converge onto the EXACT same HeadCommit with zero synthetic
	// merge-of-merge ping-pong loops across devices with distinct wallet keys.
	var (
		mergePlan        *preparedPacketMerge
		quarantineBranch string
		mergeConflicts   []memrepo.MergeConflict
		fastForwardMain  bool
		keepLocalMain    bool
		ffGenPub         string
		ffGenID          string
		dstHeadBefore    string
	)
	if req.ownerSync && req.mergeIntoMain && lastHead.CommitHash != "" && normStrategy != "quarantine" { //nolint:nestif // symmetric ownerSync fast-forward & tie-break convergence
		dstBr, dstErr := s.db.GetMemBranch(targetRepo, dstBranch)
		if dstErr == nil {
			dstHeadBefore = dstBr.HeadCommit
		}
		if dstHeadBefore != "" && s.isCommitInAncestry(dstHeadBefore, lastHead.CommitHash, nil) {
			s.recordMergedPacketCache(mergedCacheKey, dstHeadBefore)
			return &PacketImportResult{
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
		} else if s.allPacketFragmentsPresent(targetRepo, cap.Fragments) && s.commitTreesContentEqual(dstHeadBefore, lastHead.TreeHash, cap.Trees) {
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

	if req.mergeIntoMain && lastHead.CommitHash != "" && !fastForwardMain && !keepLocalMain { //nolint:nestif // 3-way merge preparation or conflict quarantine branch assignment
		if normStrategy == "quarantine" {
			quarantineBranch = importBranch
		} else {
			mergePlan, err = s.preparePacketMerge(ctx, targetRepo, dstBranch, cap, lastHead, req.principal, normStrategy, req.resolutions, req.ownerSync)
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
		fragStats       persistedPacketFragStats
		mergeCommitHash string
		mainAdvanced    bool
	)

	existingNodeSeqs := s.collectExistingRepoNodeSeqs(targetRepo)
	if err := s.db.RunRepoTx(func(rtx *store.RepoTx) error {
		if err := persistPacketObjectsTx(rtx, cap, now); err != nil {
			return err
		}
		var fErr error
		fragStats, fErr = persistPacketFragmentsAndCommitsTx(rtx, cap, targetRepo, importBranch, ffGenPub, ffGenID, isForeignImport, req.ownerSync, existingNodeSeqs, now)
		if fErr != nil {
			return fErr
		}
		if err := persistPacketTransitionsAndAnchorsTx(rtx, cap, ver, targetRepo, anchorTargetShard, isForeignImport); err != nil {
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
		s.recordMergedPacketCache(mergedCacheKey, mergeCommitHash)
	}
	if fragStats.importedFrags > 0 || mainAdvanced {
		s.notifyRemember(targetRepo)
	}

	return &PacketImportResult{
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

// checkOutboundPacketSecrets fails closed if any readable blob or fragment in an outbound Rules archive
// archive contains hard credentials/secrets.
func checkOutboundPacketSecrets(repo string, capObj *memrepo.MemoryPacket) error {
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
	for _, b := range capObj.Blobs {
		if b.Redacted || b.Encrypted || len(b.Inline) == 0 {
			continue
		}
		if res := policy.Scrub(string(b.Inline)); res.Verdict == policy.ScrubBlocked {
			return fmt.Errorf("memory: outbound blob %s (%s) blocked by secret scrubber (%s)", repo, b.Path, strings.Join(res.BlockedRules, ", "))
		}
	}
	return nil
}

func (s *Service) recordMergedPacketCache(key, mergeHash string) {
	s.mergedCapMu.Lock()
	if s.mergedPackets == nil {
		s.mergedPackets = make(map[string]string, 64)
	} else if len(s.mergedPackets) >= 1024 {
		clear(s.mergedPackets)
	}
	s.mergedPackets[key] = mergeHash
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

func (s *Service) allPacketFragmentsPresent(targetRepo string, frags []store.FragmentRecord) bool {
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
