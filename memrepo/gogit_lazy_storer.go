package memrepo

import (
	"fmt"
	"strings"
	"sync/atomic"
)

// LazyObjectSource supplies Nektar DAG objects on demand for a single authorized request.
// Implementations enforce Cedar read authorization and lazy CLKA/Borg decryption per blob,
// ensuring zero plaintext is retained in shared heap caches across requests.
type LazyObjectSource interface {
	LoadCommit(commitHash string) (CommitObject, bool, error)
	LoadTreeEntries(treeHash string) ([]TreeEntry, error)
	ResolveAuthorizedBlob(commitHash string, entry TreeEntry) (data []byte, allowed bool, err error)
}

// LazyLoadStats records exact object loads performed by a lazy projection.
type LazyLoadStats struct {
	CommitsLoaded atomic.Int64
	TreesLoaded   atomic.Int64
	BlobsLoaded   atomic.Int64
}

// BuildLazyDiffProjection constructs a minimal projection containing ONLY fromHash and toHash
// (O(1) commits regardless of repository history length) for ComputeUnifiedDiff.
func BuildLazyDiffProjection(src LazyObjectSource, fromHash, toHash string, stats *LazyLoadStats) (*GoGitProjection, error) {
	proj := &GoGitProjection{
		Commits:     make(map[string]CommitObject, 2),
		CommitFiles: make(map[string]map[string][]byte, 2),
		GitByNektar: make(map[string]GitOID, 2),
		NektarByGit: make(map[GitOID]CommitObject, 2),
		Branches:    make(map[string]GitOID),
		Tags:        make(map[string]GitOID),
		Notes:       make(map[string]map[string]string),
	}
	blobDataCache := make(map[string][]byte)
	blobOIDCache := make(map[string]GitOID)
	treeOIDCache := make(map[string]GitOID)
	treeFilesCache := make(map[string]map[string][]byte)

	targets := make([]string, 0, 2)
	if strings.TrimSpace(fromHash) != "" {
		targets = append(targets, fromHash)
	}
	if strings.TrimSpace(toHash) != "" && toHash != fromHash {
		targets = append(targets, toHash)
	}

	for _, h := range targets {
		c, ok, err := src.LoadCommit(h)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, fmt.Errorf("memrepo: commit %s not found", h)
		}
		if stats != nil {
			stats.CommitsLoaded.Add(1)
		}
		rootTreeOID, files, err := materializeLazyTreeNative(src, c, "", blobDataCache, blobOIDCache, treeOIDCache, treeFilesCache, stats)
		if err != nil {
			return nil, err
		}
		gitOID := computeGitCommitOID(c, rootTreeOID, nil)
		proj.Commits[c.CommitHash] = c
		proj.CommitFiles[c.CommitHash] = files
		proj.GitByNektar[c.CommitHash] = gitOID
		proj.NektarByGit[gitOID] = c
		proj.HeadGitHash = gitOID
	}
	return proj, nil
}

// BuildLazyAncestryProjection walks ONLY the commits reachable from tipHashes and builds a
// request-scoped native DAG projection.
//   - pathFilter == "" : materialize all authorized blobs in reachable trees.
//   - pathFilter == "__mergebase__" : commit-graph only (zero tree/blob loads) for LCA merge-base.
//   - any other pathFilter : materialize ONLY the single matching path (ideal for ComputeCommitBlame).
func BuildLazyAncestryProjection(
	src LazyObjectSource,
	tipHashes []string,
	pathFilter string,
	stats *LazyLoadStats,
) (*GoGitProjection, error) {
	proj := &GoGitProjection{
		Commits:     make(map[string]CommitObject),
		CommitFiles: make(map[string]map[string][]byte),
		GitByNektar: make(map[string]GitOID),
		NektarByGit: make(map[GitOID]CommitObject),
		Branches:    make(map[string]GitOID),
		Tags:        make(map[string]GitOID),
		Notes:       make(map[string]map[string]string),
	}

	normFilter := ""
	mergeBaseOnly := pathFilter == "__mergebase__"
	if !mergeBaseOnly && strings.TrimSpace(pathFilter) != "" {
		var nErr error
		normFilter, nErr = NormalizePath(pathFilter)
		if nErr != nil {
			return nil, nErr
		}
	}

	loaded := make(map[string]CommitObject)
	stack := make([]string, 0, len(tipHashes))
	for _, tip := range tipHashes {
		if strings.TrimSpace(tip) != "" {
			stack = append(stack, tip)
		}
	}
	for len(stack) > 0 {
		h := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if _, seen := loaded[h]; seen {
			continue
		}
		c, ok, err := src.LoadCommit(h)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		if stats != nil {
			stats.CommitsLoaded.Add(1)
		}
		loaded[h] = c
		for _, p := range c.Parents {
			if p.CommitHash != "" {
				if _, seen := loaded[p.CommitHash]; !seen {
					stack = append(stack, p.CommitHash)
				}
			}
		}
	}

	commits := make([]CommitObject, 0, len(loaded))
	for _, c := range loaded {
		commits = append(commits, c)
	}
	ordered := topoSortCommits(commits)

	emptyTreeOID := computeGitTreeOID(nil)
	blobDataCache := make(map[string][]byte)
	blobOIDCache := make(map[string]GitOID)
	treeOIDCache := make(map[string]GitOID)
	treeFilesCache := make(map[string]map[string][]byte)

	for _, c := range ordered {
		var rootTreeOID GitOID
		var files map[string][]byte
		if mergeBaseOnly {
			rootTreeOID = emptyTreeOID
		} else {
			var tErr error
			rootTreeOID, files, tErr = materializeLazyTreeNative(src, c, normFilter, blobDataCache, blobOIDCache, treeOIDCache, treeFilesCache, stats)
			if tErr != nil {
				return nil, tErr
			}
		}
		var parentHashes []GitOID
		for _, p := range c.Parents {
			if pOID, ok := proj.GitByNektar[p.CommitHash]; ok {
				parentHashes = append(parentHashes, pOID)
			}
		}
		gitOID := computeGitCommitOID(c, rootTreeOID, parentHashes)
		proj.Commits[c.CommitHash] = c
		if files != nil {
			proj.CommitFiles[c.CommitHash] = files
		}
		proj.GitByNektar[c.CommitHash] = gitOID
		proj.NektarByGit[gitOID] = c
		proj.HeadGitHash = gitOID
	}

	return proj, nil
}

func materializeLazyTreeNative(
	src LazyObjectSource,
	c CommitObject,
	normFilter string,
	blobDataCache map[string][]byte,
	blobOIDCache map[string]GitOID,
	treeOIDCache map[string]GitOID,
	treeFilesCache map[string]map[string][]byte,
	stats *LazyLoadStats,
) (GitOID, map[string][]byte, error) {
	treeCacheKey := c.TreeHash + "\x00" + normFilter
	if c.TreeHash != "" {
		if oid, ok := treeOIDCache[treeCacheKey]; ok {
			return oid, treeFilesCache[treeCacheKey], nil
		}
	}
	entries, err := src.LoadTreeEntries(c.TreeHash)
	if err != nil {
		return GitOID{}, nil, err
	}
	if stats != nil {
		stats.TreesLoaded.Add(1)
	}
	fileOIDs := make(map[string]GitOID, len(entries))
	files := make(map[string][]byte, len(entries))
	for _, e := range entries {
		if normFilter != "" && e.Path != normFilter {
			continue
		}
		oid, ok := blobOIDCache[e.BlobHash]
		data := blobDataCache[e.BlobHash]
		if !ok {
			var allowed bool
			var bErr error
			data, allowed, bErr = src.ResolveAuthorizedBlob(c.CommitHash, e)
			if bErr != nil {
				return GitOID{}, nil, bErr
			}
			if !allowed {
				continue
			}
			if stats != nil {
				stats.BlobsLoaded.Add(1)
			}
			oid = computeGitBlobOID(data)
			blobDataCache[e.BlobHash] = data
			blobOIDCache[e.BlobHash] = oid
		}
		fileOIDs[e.Path] = oid
		files[e.Path] = data
	}
	rootTreeOID := computeGitTreeOID(fileOIDs)
	if c.TreeHash != "" {
		treeOIDCache[treeCacheKey] = rootTreeOID
		treeFilesCache[treeCacheKey] = files
	}
	return rootTreeOID, files, nil
}
