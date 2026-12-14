package memengine

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-core/memrepo"
	policy "github.com/kryptokrates/nektar-core/guard"
	"github.com/kryptokrates/nektar-core/store"
)

func ownerPrincipal() policy.Principal {
	return policy.Principal{Type: "Agent", ID: "owner", Level: 100}
}

func (s *Service) authorizeRepoWrite(repo, resID, class string, principal *policy.Principal) error {
	writePrincipal := ownerPrincipal()
	if principal != nil && principal.ID != "" {
		writePrincipal = *principal
	}
	if class == "" {
		class = "repo"
	}
	dec, err := s.AuthorizeAction(writePrincipal, "write", policy.Resource{
		Type:  "Fragment",
		ID:    resID,
		Level: 0,
		Shard: repo,
		Class: class,
	})
	if err != nil {
		return fmt.Errorf("memory: cedar write policy error: %w", err)
	}
	if !dec.Allow {
		return fmt.Errorf("memory: cedar policy denied write on %s", resID)
	}
	return nil
}

// filterTreeForPrincipal removes forgotten blobs, Borg-encrypted entries (when disallowBorg),
// and any TreeEntry whose Cedar read policy denies principal.
func (s *Service) filterTreeForPrincipal(
	repo, commitHash string,
	tr *memrepo.TreeObject,
	blobs map[string]memrepo.BlobObject,
	principal policy.Principal,
	disallowBorg bool,
) (*memrepo.TreeObject, map[string]memrepo.BlobObject) {
	if tr == nil {
		return nil, map[string]memrepo.BlobObject{}
	}
	if principal.ID == "" {
		principal = ownerPrincipal()
	}
	s.mu.RLock()
	_ = s.policyText
	s.mu.RUnlock()

	short := commitHash
	if len(short) > 7 {
		short = short[:7]
	}
	keptEntries := make([]memrepo.TreeEntry, 0, len(tr.Entries))
	keptBlobs := make(map[string]memrepo.BlobObject, len(tr.Entries))
	for _, e := range tr.Entries {
		b, hasB := blobs[e.BlobHash]
		if hasB && b.Forgotten {
			continue
		}
		if disallowBorg {
			// DisallowBorg always blocks Borg-group secrets; if blob metadata is missing and entry is encrypted, fail closed.
			if hasB {
				if b.BorgGroup != "" {
					continue
				}
			} else if e.Encrypted {
				continue
			}
		}
		lvl := e.Level
		if hasB && b.Level > lvl {
			lvl = b.Level
		}
		cls := e.Class
		if cls == "" && hasB {
			cls = b.Class
		}
		if cls == "" {
			cls = "repo"
		}
		dec, err := s.AuthorizeAction(principal, "read", policy.Resource{
			Type:  "Fragment",
			ID:    fmt.Sprintf("%s@%s:%s", repo, short, e.Path),
			Level: int64(lvl),
			Shard: repo,
			Class: cls,
		})
		if err != nil || !dec.Allow {
			continue
		}
		keptEntries = append(keptEntries, e)
		if hasB {
			keptBlobs[e.BlobHash] = b
		}
	}
	filtered := &memrepo.TreeObject{
		TreeHash: tr.TreeHash,
		Entries:  keptEntries,
	}
	return filtered, keptBlobs
}

type fragmentCommitReq struct {
	shard          string
	seq            int64
	now            int64
	blob           *memrepo.BlobObject
	extraBlobs     []*memrepo.BlobObject
	branch         string
	message        string
	extraParents   []memrepo.ParentRef
	authorPubHex   string
	policyCommit   string
	ontologyCommit string
}

func updateIncrementalShardedTreeTx(rtx *store.RepoTx, prevTree *memrepo.TreeObject, allBlobs []*memrepo.BlobObject, now int64) (*memrepo.TreeObject, error) {
	subtrees := make(map[string]string, len(prevTree.Subtrees)+len(allBlobs))
	maps.Copy(subtrees, prevTree.Subtrees)
	dirtyByBucket := make(map[string][]memrepo.TreeEntry, len(allBlobs))
	for _, b := range allBlobs {
		bk := memrepo.TreeBucketKey(b.Path)
		dirtyByBucket[bk] = append(dirtyByBucket[bk], treeEntryFromBlob(b))
	}
	for bk, updates := range dirtyByBucket {
		bucketEntriesByPath := make(map[string]memrepo.TreeEntry)
		if oldHash := subtrees[bk]; oldHash != "" {
			if oldBucket, bErr := loadRawTreeObjectTx(rtx, oldHash); bErr == nil && oldBucket != nil {
				for _, e := range oldBucket.Entries {
					bucketEntriesByPath[e.Path] = e
				}
			}
		}
		for _, u := range updates {
			bucketEntriesByPath[u.Path] = u
		}
		bList := make([]memrepo.TreeEntry, 0, len(bucketEntriesByPath))
		for _, e := range bucketEntriesByPath {
			bList = append(bList, e)
		}
		bTree, bErr := memrepo.BuildTree(bList)
		if bErr != nil {
			return nil, bErr
		}
		bRaw, mErr := memrepo.EncodeTreeObjectCBOR(*bTree)
		if mErr != nil {
			return nil, mErr
		}
		if err := rtx.PutMemObject(bTree.TreeHash, "tree", bRaw, now); err != nil {
			return nil, err
		}
		subtrees[bk] = bTree.TreeHash
	}
	return memrepo.BuildShardedRootTree(subtrees)
}

func buildFullShardedTreeTx(rtx *store.RepoTx, prevTree *memrepo.TreeObject, allBlobs []*memrepo.BlobObject, now int64) (*memrepo.TreeObject, error) {
	entriesByPath := make(map[string]memrepo.TreeEntry)
	if prevTree != nil {
		for _, e := range prevTree.Entries {
			entriesByPath[e.Path] = e
		}
	}
	for _, b := range allBlobs {
		entriesByPath[b.Path] = treeEntryFromBlob(b)
	}
	entries := make([]memrepo.TreeEntry, 0, len(entriesByPath))
	for _, e := range entriesByPath {
		entries = append(entries, e)
	}
	tr, buckets, err := memrepo.BuildShardedTree(entries)
	if err != nil {
		return nil, err
	}
	for _, bt := range buckets {
		bRaw, mErr := memrepo.EncodeTreeObjectCBOR(bt)
		if mErr != nil {
			return nil, mErr
		}
		if err := rtx.PutMemObject(bt.TreeHash, "tree", bRaw, now); err != nil {
			return nil, err
		}
	}
	return tr, nil
}

// prepareFragmentCommitWithExtrasTx writes blob & tree objects inside rtx and finalizes a signed CommitObject
// WITHOUT saving the commit row or advancing the branch head yet, allowing Remember() to include
// CommitHash and TransitionHash directly inside core.ComputeLeaf before committing atomically!
func (s *Service) prepareFragmentCommitWithExtrasTx(ctx context.Context, rtx *store.RepoTx, req fragmentCommitReq) (memrepo.CommitObject, string, error) {
	brName, err := memrepo.NormalizeBranch(req.branch)
	if err != nil {
		brName = memrepo.DefaultBranch
	}
	now := req.now
	if now == 0 {
		now = time.Now().Unix()
	}
	allBlobs := make([]*memrepo.BlobObject, 0, 1+len(req.extraBlobs))
	if req.blob != nil {
		allBlobs = append(allBlobs, req.blob)
	}
	for _, eb := range req.extraBlobs {
		if eb != nil {
			allBlobs = append(allBlobs, eb)
		}
	}
	for _, b := range allBlobs {
		blobRaw, mErr := memrepo.EncodeBlobObjectCBOR(*b)
		if mErr != nil {
			return memrepo.CommitObject{}, "", mErr
		}
		if err := rtx.PutMemObject(b.BlobHash, "blob", blobRaw, now); err != nil {
			return memrepo.CommitObject{}, "", err
		}
	}

	var parents []memrepo.ParentRef
	var expectedHead string
	var prevTree *memrepo.TreeObject

	if br, bErr := rtx.GetMemBranch(req.shard, brName); bErr == nil && br.HeadCommit != "" {
		expectedHead = br.HeadCommit
		if prevRow, rErr := rtx.GetMemCommit(br.HeadCommit); rErr == nil {
			prevC := commitFromRow(prevRow)
			if pt, tErr := loadRawTreeObjectTx(rtx, prevC.TreeHash); tErr == nil && pt != nil {
				prevTree = pt
			}
			parents = append(parents, memrepo.ParentRef{
				CommitHash: prevC.CommitHash,
				AnchorTxID: prevC.AnchorTxID,
			})
		}
	}
	parents = append(parents, req.extraParents...)

	var tr *memrepo.TreeObject
	switch {
	case len(allBlobs) == 0 && prevTree != nil:
		tr = prevTree
	case prevTree != nil && len(prevTree.Subtrees) > 0:
		tr, err = updateIncrementalShardedTreeTx(rtx, prevTree, allBlobs, now)
	default:
		tr, err = buildFullShardedTreeTx(rtx, prevTree, allBlobs, now)
	}
	if err != nil {
		return memrepo.CommitObject{}, "", err
	}
	if len(allBlobs) != 0 || prevTree == nil {
		treeRaw, encErr := memrepo.EncodeTreeObjectCBOR(*tr)
		if encErr != nil {
			return memrepo.CommitObject{}, "", encErr
		}
		if err := rtx.PutMemObject(tr.TreeHash, "tree", treeRaw, now); err != nil {
			return memrepo.CommitObject{}, "", err
		}
	}

	msg := strings.TrimSpace(req.message)
	if msg == "" {
		if req.blob != nil {
			msg = fmt.Sprintf("Commit %s (#%d)", req.blob.Path, req.seq)
		} else {
			msg = fmt.Sprintf("Commit #%d", req.seq)
		}
	}
	c, err := memrepo.FinalizeCommit(memrepo.CommitObject{
		Version:        1,
		Repo:           req.shard,
		Branch:         brName,
		Seq:            req.seq,
		Parents:        parents,
		TreeHash:       tr.TreeHash,
		AuthorPub:      req.authorPubHex,
		ModelID:        s.modelID.Provider + "/" + s.modelID.Release,
		PolicyCommit:   req.policyCommit,
		OntologyCommit: req.ontologyCommit,
		Message:        msg,
		Timestamp:      now,
		AnchorN:        -1,
	}, func(digest []byte) ([]byte, error) {
		return s.port.SignDigest(ctx, digest)
	})
	if err != nil {
		return memrepo.CommitObject{}, "", err
	}
	return c, expectedHead, nil
}

func (s *Service) commitAuthorPubHex(ctx context.Context) string {
	if pub, err := s.port.SigningPubKey(ctx); err == nil && pub != nil {
		return hex.EncodeToString(pub.Compressed())
	}
	return s.port.IdentityPubHex()
}

func decodeStoredTreeObject(raw []byte) (*memrepo.TreeObject, error) {
	if len(raw) > 0 && raw[0] == '{' {
		var tr memrepo.TreeObject
		if err := json.Unmarshal(raw, &tr); err != nil {
			return nil, err
		}
		return &tr, nil
	}
	tr, err := memrepo.DecodeTreeObjectCBOR(raw)
	if err != nil {
		return nil, err
	}
	return &tr, nil
}

func decodeStoredBlobObject(raw []byte) (*memrepo.BlobObject, error) {
	if len(raw) > 0 && raw[0] == '{' {
		var b memrepo.BlobObject
		if err := json.Unmarshal(raw, &b); err != nil {
			return nil, err
		}
		return &b, nil
	}
	b, err := memrepo.DecodeBlobObjectCBOR(raw)
	if err != nil {
		return nil, err
	}
	return &b, nil
}

func loadRawTreeObjectTx(rtx *store.RepoTx, hash string) (*memrepo.TreeObject, error) {
	_, raw, err := rtx.GetMemObject(hash)
	if err != nil {
		return nil, err
	}
	return decodeStoredTreeObject(raw)
}

func loadTreeEntriesTx(rtx *store.RepoTx, hash string) ([]memrepo.TreeEntry, error) {
	tr, err := loadRawTreeObjectTx(rtx, hash)
	if err != nil || tr == nil {
		return nil, err
	}
	if len(tr.Subtrees) > 0 && len(tr.Entries) == 0 {
		return memrepo.ResolveTreeEntries(*tr, func(bh string) (memrepo.TreeObject, bool) {
			bt, bErr := loadRawTreeObjectTx(rtx, bh)
			if bErr != nil || bt == nil {
				return memrepo.TreeObject{}, false
			}
			return *bt, true
		})
	}
	return tr.Entries, nil
}

func loadBlobObjectTx(rtx *store.RepoTx, hash string) (*memrepo.BlobObject, error) {
	_, raw, err := rtx.GetMemObject(hash)
	if err != nil {
		return nil, err
	}
	return decodeStoredBlobObject(raw)
}

func (s *Service) loadRawTreeObject(hash string) (*memrepo.TreeObject, error) {
	_, raw, err := s.db.GetMemObject(hash)
	if err != nil {
		return nil, err
	}
	return decodeStoredTreeObject(raw)
}

func (s *Service) loadTreeObject(hash string) (*memrepo.TreeObject, error) {
	return s.loadTreeObjectForRepo("", 0, hash)
}

func (s *Service) loadTreeObjectForRepo(repo string, maxSeq int64, hash string) (*memrepo.TreeObject, error) {
	tr, err := s.loadRawTreeObject(hash)
	if err != nil || tr == nil {
		return nil, err
	}
	if len(tr.Subtrees) > 0 && len(tr.Entries) == 0 {
		entries, rErr := memrepo.ResolveTreeEntries(*tr, func(bh string) (memrepo.TreeObject, bool) {
			bt, bErr := s.loadRawTreeObject(bh)
			if bErr == nil && bt != nil {
				return *bt, true
			}
			if healed := s.healMissingSubtreeBucket(repo, maxSeq, *tr, bh); healed != nil {
				return *healed, true
			}
			return memrepo.TreeObject{}, false
		})
		if rErr != nil {
			return nil, rErr
		}
		tr.Entries = entries
	}
	return tr, nil
}

func (s *Service) healMissingSubtreeBucket(repo string, maxSeq int64, root memrepo.TreeObject, wantBucketHash string) *memrepo.TreeObject {
	if s == nil || s.db == nil || wantBucketHash == "" {
		return nil
	}
	bucketKey := findSubtreeBucketKey(root, wantBucketHash)
	if bucketKey == "" {
		return nil
	}
	if bt := s.tryHealBucketFromRepoFragments(repo, maxSeq, bucketKey, wantBucketHash); bt != nil {
		return bt
	}
	cands := s.collectBucketBlobCandidates(bucketKey)
	if len(cands) == 0 || len(cands) > 14 {
		return nil
	}
	bt := searchBucketPreimageMask(cands, wantBucketHash)
	return s.persistHealedSubtree(bt, wantBucketHash)
}

func findSubtreeBucketKey(root memrepo.TreeObject, wantBucketHash string) string {
	for k, h := range root.Subtrees {
		if strings.EqualFold(h, wantBucketHash) {
			return k
		}
	}
	return ""
}

func (s *Service) persistHealedSubtree(bt *memrepo.TreeObject, wantBucketHash string) *memrepo.TreeObject {
	if bt == nil || !strings.EqualFold(bt.TreeHash, wantBucketHash) {
		return nil
	}
	if raw, err := memrepo.EncodeTreeObjectCBOR(*bt); err == nil {
		_ = s.db.PutMemObject(bt.TreeHash, "tree", raw, time.Now().Unix())
	}
	return bt
}

func (s *Service) tryHealBucketFromRepoFragments(repo string, maxSeq int64, bucketKey, wantBucketHash string) *memrepo.TreeObject {
	if repo == "" {
		return nil
	}
	frags, err := s.db.ListFragments(repo)
	if err != nil || len(frags) == 0 {
		return nil
	}
	for _, capSeq := range []int64{maxSeq, 1 << 60} {
		if capSeq <= 0 {
			continue
		}
		bt := s.buildRepoPrefixBucketTree(frags, capSeq, bucketKey)
		if healed := s.persistHealedSubtree(bt, wantBucketHash); healed != nil {
			return healed
		}
	}
	return nil
}

func (s *Service) buildRepoPrefixBucketTree(frags []store.FragmentRecord, capSeq int64, bucketKey string) *memrepo.TreeObject {
	byPath := make(map[string]memrepo.TreeEntry)
	for _, f := range frags {
		if f.Seq > capSeq || f.BlobHash == "" {
			continue
		}
		b, err := s.loadBlobObject(f.BlobHash)
		if err != nil || b == nil || memrepo.TreeBucketKey(b.Path) != bucketKey {
			continue
		}
		byPath[b.Path] = treeEntryFromBlob(b)
	}
	bt, err := buildCandidateBucketTree(byPath)
	if err != nil {
		return nil
	}
	return bt
}

func (s *Service) collectBucketBlobCandidates(bucketKey string) []memrepo.TreeEntry {
	rawBlobs, err := s.db.ListMemObjectBodiesByKind("blob", 4096)
	if err != nil {
		return nil
	}
	var cands []memrepo.TreeEntry
	seenBlob := make(map[string]bool)
	for _, raw := range rawBlobs {
		b, dErr := decodeStoredBlobObject(raw)
		if dErr != nil || b == nil || seenBlob[b.BlobHash] || memrepo.TreeBucketKey(b.Path) != bucketKey {
			continue
		}
		seenBlob[b.BlobHash] = true
		cands = append(cands, treeEntryFromBlob(b))
	}
	return cands
}

func searchBucketPreimageMask(cands []memrepo.TreeEntry, wantBucketHash string) *memrepo.TreeObject {
	limit := 1 << len(cands)
	for mask := 1; mask < limit; mask++ {
		bt, ok := buildMaskedCandidateBucket(cands, mask)
		if ok && bt != nil && strings.EqualFold(bt.TreeHash, wantBucketHash) {
			return bt
		}
	}
	return nil
}

func buildMaskedCandidateBucket(cands []memrepo.TreeEntry, mask int) (*memrepo.TreeObject, bool) {
	byPath := make(map[string]memrepo.TreeEntry)
	for i := range cands {
		if (mask & (1 << i)) == 0 {
			continue
		}
		if _, dupPath := byPath[cands[i].Path]; dupPath {
			return nil, false
		}
		byPath[cands[i].Path] = cands[i]
	}
	bt, err := buildCandidateBucketTree(byPath)
	return bt, err == nil
}

func buildCandidateBucketTree(byPath map[string]memrepo.TreeEntry) (*memrepo.TreeObject, error) {
	list := make([]memrepo.TreeEntry, 0, len(byPath))
	for _, e := range byPath {
		list = append(list, e)
	}
	return memrepo.BuildTree(list)
}

func (s *Service) loadBlobObject(hash string) (*memrepo.BlobObject, error) {
	_, raw, err := s.db.GetMemObject(hash)
	if err != nil {
		return nil, err
	}
	return decodeStoredBlobObject(raw)
}

func rowFromCommit(c memrepo.CommitObject) store.MemCommitRow {
	pJSON, _ := json.Marshal(c.Parents)
	var gitMetaJSON []byte
	if c.GitMeta != nil {
		gitMetaJSON, _ = json.Marshal(c.GitMeta)
	}
	return store.MemCommitRow{
		CommitHash:     c.CommitHash,
		Repo:           c.Repo,
		Branch:         c.Branch,
		Seq:            c.Seq,
		CommitKind:     c.CommitKind,
		TreeHash:       c.TreeHash,
		MPERoot:        c.MPERoot,
		ParentsJSON:    pJSON,
		AuthorPub:      c.AuthorPub,
		ModelID:        c.ModelID,
		PolicyCommit:   c.PolicyCommit,
		OntologyCommit: c.OntologyCommit,
		Message:        c.Message,
		Timestamp:      c.Timestamp,
		Signature:      c.Signature,
		AnchorTxID:     c.AnchorTxID,
		AnchorN:        c.AnchorN,
		FragmentLeaf:   c.FragmentLeaf,
		GitMetaJSON:    gitMetaJSON,
	}
}

func commitFromRow(r store.MemCommitRow) memrepo.CommitObject {
	var parents []memrepo.ParentRef
	if len(r.ParentsJSON) > 0 {
		_ = json.Unmarshal(r.ParentsJSON, &parents)
	}
	var gitMeta *memrepo.GitCommitMeta
	if len(r.GitMetaJSON) > 0 {
		var gm memrepo.GitCommitMeta
		if json.Unmarshal(r.GitMetaJSON, &gm) == nil {
			gitMeta = &gm
		}
	}
	signedRepo := r.Repo
	if r.OriginRepo != "" {
		signedRepo = r.OriginRepo
	}
	signedBranch := r.Branch
	if r.OriginBranch != "" {
		signedBranch = r.OriginBranch
	}
	signedSeq := r.Seq
	if r.OriginSeq > 0 {
		signedSeq = r.OriginSeq
	}
	return memrepo.CommitObject{
		Version:        1,
		CommitHash:     r.CommitHash,
		Repo:           signedRepo,
		Branch:         signedBranch,
		Seq:            signedSeq,
		CommitKind:     r.CommitKind,
		Parents:        parents,
		TreeHash:       r.TreeHash,
		MPERoot:        r.MPERoot,
		AuthorPub:      r.AuthorPub,
		ModelID:        r.ModelID,
		PolicyCommit:   r.PolicyCommit,
		OntologyCommit: r.OntologyCommit,
		Message:        r.Message,
		Timestamp:      r.Timestamp,
		Signature:      r.Signature,
		AnchorTxID:     r.AnchorTxID,
		AnchorN:        r.AnchorN,
		FragmentLeaf:   r.FragmentLeaf,
		GitMeta:        gitMeta,
	}
}

func tagFromRow(r store.MemTagRow) memrepo.TagRef {
	return memrepo.TagRef{
		Repo:       r.Repo,
		Tag:        r.Tag,
		CommitHash: r.CommitHash,
		AnchorTxID: r.AnchorTxID,
		AnchorN:    r.AnchorN,
		Message:    r.Message,
		AuthorPub:  r.AuthorPub,
		Signature:  r.Signature,
		CreatedAt:  r.CreatedAt,
	}
}

// collectReachableCommitsTopo performs a post-order DFS from headHash back to genesis (or stopping
// at sinceCommit and external cross-repo parents), emitting commits in strict topological order
// (every local parent strictly precedes its children, including merged side-branch commits).
func (s *Service) collectReachableCommitsTopo(headHash, sinceCommit string) []memrepo.CommitObject {
	if headHash == "" || headHash == sinceCommit {
		return nil
	}
	visited := make(map[string]bool)
	var out []memrepo.CommitObject
	var dfs func(h string)
	dfs = func(h string) {
		if h == "" || h == sinceCommit || visited[h] {
			return
		}
		visited[h] = true
		row, err := s.db.GetMemCommit(h)
		if err != nil {
			return
		}
		c := commitFromRow(row)
		for _, p := range c.Parents {
			if p.RepoGenesis != "" {
				continue // cross-repo Market parent lives in seller's repo
			}
			dfs(p.CommitHash)
		}
		out = append(out, c)
	}
	dfs(headHash)
	return out
}

func summarizeCommitText(text, fallbackPath string) string {
	line := strings.TrimSpace(text)
	if idx := strings.IndexAny(line, "\r\n"); idx >= 0 {
		line = strings.TrimSpace(line[:idx])
	}
	if line == "" {
		return "Commit " + fallbackPath
	}
	if len(line) > 84 {
		return line[:81] + "..."
	}
	return line
}
