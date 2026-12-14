package memengine

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/kryptokrates/nektar-core/memrepo"
	policy "github.com/kryptokrates/nektar-core/guard"
)

// ErrMergeConflict is returned when a 3-way merge detects overlapping edits that require resolution.
var ErrMergeConflict = errors.New("memory: 3-way merge conflict")

// MergeBranchInput configures a true LCA 3-way Git merge between two branches.
type MergeBranchInput struct {
	Repo         string            `json:"repo"`
	SourceBranch string            `json:"sourceBranch"`
	TargetBranch string            `json:"targetBranch,omitempty"`
	Message      string            `json:"message,omitempty"`
	Strategy     string            `json:"strategy,omitempty"` // "" (3-way fail on conflict) | "ours" | "theirs"
	Resolutions  map[string]string `json:"resolutions,omitempty"`
	AutoAnchor   bool              `json:"autoAnchor,omitempty"`
	Principal    *policy.Principal `json:"principal,omitempty"`
}

// MergeBranchResult describes the outcome of a 3-way merge or cherry-pick.
type MergeBranchResult struct {
	Commit         *memrepo.CommitObject   `json:"commit,omitempty"`
	BaseCommitHash string                  `json:"baseCommitHash,omitempty"`
	AutoMerged     []string                `json:"autoMerged,omitempty"`
	Conflicts      []memrepo.MergeConflict `json:"conflicts,omitempty"`
	AnchorTxID     string                  `json:"anchorTxid,omitempty"`
}

// collectStoredTreeMeta loads the REAL persisted TreeObjects from SQLite (preserving true Encrypted/CLKA
// flags, BlobHash, ContentSHA256, and CHIRP URLs instead of ephemeral decrypted go-git projection entries).
// Returns both per-path highest-level metadata (for re-sealing modified files at the right level/class)
// and per-(path, contentSha256) exact entries so unchanged CLKA blobs are reused byte-for-byte on merge/revert/cherry-pick.
func (s *Service) collectStoredTreeMeta(fallback map[string]memrepo.TreeObject, hashes ...string) (map[string]memrepo.TreeEntry, map[string]memrepo.TreeEntry) {
	byPath := make(map[string]memrepo.TreeEntry)
	byContent := make(map[string]memrepo.TreeEntry)
	for _, h := range hashes {
		if h == "" {
			continue
		}
		var tr memrepo.TreeObject
		if loaded, err := s.loadTreeObject(h); err == nil && loaded != nil {
			tr = *loaded
		} else if fb, ok := fallback[h]; ok {
			tr = fb
		} else {
			continue
		}
		for _, e := range tr.Entries {
			if prev, exists := byPath[e.Path]; !exists || e.Level > prev.Level || (e.Encrypted && !prev.Encrypted) {
				byPath[e.Path] = e
			}
			if e.ContentSHA256 != "" && e.BlobHash != "" {
				key := e.Path + "\x00" + strings.ToLower(e.ContentSHA256)
				if prev, exists := byContent[key]; !exists || (e.Encrypted && !prev.Encrypted) {
					byContent[key] = e
				}
			}
		}
	}
	return byPath, byContent
}

// MergeBranchWithOptions performs a true LCA 3-way merge using go-git/v5 Commit.MergeBase().
// Non-overlapping edits auto-merge cleanly; overlapping edits return MergeBranchResult{Conflicts} + ErrMergeConflict
// unless resolved via in.Resolutions or in.Strategy ("ours" | "theirs").
func (s *Service) MergeBranchWithOptions(ctx context.Context, in MergeBranchInput) (*MergeBranchResult, error) {
	if err := ValidateShardName(in.Repo, false); err != nil {
		return nil, err
	}
	srcName, err := memrepo.NormalizeBranch(in.SourceBranch)
	if err != nil {
		return nil, err
	}
	dstName, err := memrepo.NormalizeBranch(in.TargetBranch)
	if err != nil {
		return nil, err
	}
	if srcName == dstName {
		return nil, errors.New("memory: cannot merge a branch into itself")
	}

	unlock := s.lockShard(in.Repo)
	locked := true
	release := func() {
		if locked {
			locked = false
			unlock()
		}
	}
	defer release()

	srcBr, err := s.db.GetMemBranch(in.Repo, srcName)
	if err != nil || srcBr.HeadCommit == "" {
		return nil, fmt.Errorf("memory: source branch %s/%s has no commits", in.Repo, srcName)
	}
	srcRow, err := s.db.GetMemCommit(srcBr.HeadCommit)
	if err != nil {
		return nil, err
	}
	srcCommit := commitFromRow(srcRow)

	var dstCommit *memrepo.CommitObject
	if dstBr, dErr := s.db.GetMemBranch(in.Repo, dstName); dErr == nil && dstBr.HeadCommit != "" {
		if dstRow, rErr := s.db.GetMemCommit(dstBr.HeadCommit); rErr == nil {
			dc := commitFromRow(dstRow)
			dstCommit = &dc
		}
	}

	proj, _, trees, blobs, err := s.BuildRepoGoGitProjection(ctx, in.Repo)
	if err != nil {
		return nil, err
	}

	dstHash := ""
	dstTreeHash := ""
	if dstCommit != nil {
		dstHash = dstCommit.CommitHash
		dstTreeHash = dstCommit.TreeHash
	}
	mergeRes, err := memrepo.ThreeWayMergeTrees(proj, dstHash, srcCommit.CommitHash, trees, blobs, s.objects, in.Resolutions, in.Strategy)
	if err != nil {
		return nil, err
	}
	if len(mergeRes.Conflicts) > 0 {
		return &MergeBranchResult{
			BaseCommitHash: mergeRes.BaseCommitHash,
			AutoMerged:     mergeRes.AutoMerged,
			Conflicts:      mergeRes.Conflicts,
		}, fmt.Errorf("%w: %d file(s) have overlapping edits", ErrMergeConflict, len(mergeRes.Conflicts))
	}

	msg := strings.TrimSpace(in.Message)
	if msg == "" {
		msg = fmt.Sprintf("Merge branch %q into %q", srcName, dstName)
	}
	var parents []memrepo.ParentRef
	if dstCommit != nil {
		parents = append(parents, memrepo.ParentRef{CommitHash: dstCommit.CommitHash, AnchorTxID: dstCommit.AnchorTxID})
	}
	parents = append(parents, memrepo.ParentRef{CommitHash: srcCommit.CommitHash, AnchorTxID: srcCommit.AnchorTxID})

	existingByPath, existingByContent := s.collectStoredTreeMeta(trees, dstTreeHash, srcCommit.TreeHash)
	srcTainted := strings.HasPrefix(srcName, "fork/")
	if !srcTainted && srcCommit.Seq > 0 {
		if sf, sErr := s.db.GetFragment(in.Repo, srcCommit.Seq); sErr == nil && sf.Tainted {
			srcTainted = true
		}
	}
	commit, err := s.commitFileSnapshotWithOpts(ctx, commitSnapshotReq{
		repo:      in.Repo,
		branch:    dstName,
		files:     mergeRes.MergedFiles,
		parents:   parents,
		message:   msg,
		class:     "merge",
		principal: in.Principal,
		opts: &commitSnapshotOpts{
			PreservedEntries:  mergeRes.PreservedEncrypted,
			ExistingEntries:   existingByPath,
			ExistingByContent: existingByContent,
			CallerHoldsLock:   true,
			ExpectedHead:      dstHash,
			HasExpectedHead:   true,
			ForceTainted:      srcTainted,
		},
	})
	release()
	if err != nil {
		return nil, err
	}
	var anchorTxID string
	if in.AutoAnchor {
		if batch, aErr := s.AnchorShard(ctx, in.Repo); aErr != nil {
			return &MergeBranchResult{Commit: commit, BaseCommitHash: mergeRes.BaseCommitHash, AutoMerged: mergeRes.AutoMerged}, aErr
		} else if batch != nil {
			anchorTxID = batch.TxID
			commit.AnchorTxID = batch.TxID
			commit.AnchorN = batch.N
		}
	}
	return &MergeBranchResult{
		Commit:         commit,
		BaseCommitHash: mergeRes.BaseCommitHash,
		AutoMerged:     mergeRes.AutoMerged,
		AnchorTxID:     anchorTxID,
	}, nil
}

// DeleteFile performs a non-destructive `git rm` removing relPath from the branch's new TreeObject
// while preserving every historical commit, BSV UTXO, and untouched encrypted blob untouched.
//
//nolint:revive // exported signature preserved for cross-package callers
func (s *Service) DeleteFile(ctx context.Context, repo, branch, relPath, message string, autoAnchor bool, principal *policy.Principal) (*memrepo.CommitObject, error) {
	if err := ValidateShardName(repo, false); err != nil {
		return nil, err
	}
	normPath, err := memrepo.NormalizePath(relPath)
	if err != nil {
		return nil, err
	}
	brName, err := memrepo.NormalizeBranch(branch)
	if err != nil {
		return nil, err
	}
	unlock := s.lockShard(repo)
	locked := true
	release := func() {
		if locked {
			locked = false
			unlock()
		}
	}
	defer release()
	headC, tr, blobs, err := s.RepoTree(ctx, repo, brName, "")
	if err != nil {
		return nil, err
	}
	if headC == nil || tr == nil {
		return nil, fmt.Errorf("memory: branch %s/%s has no commits", repo, brName)
	}

	files := make(map[string][]byte, len(tr.Entries))
	preservedEncrypted := make(map[string]memrepo.TreeEntry)
	existingMeta := make(map[string]memrepo.TreeEntry, len(tr.Entries))
	found := false
	for _, e := range tr.Entries {
		if e.Path == normPath {
			found = true
			continue
		}
		b, ok := blobs[e.BlobHash]
		if ok && b.Forgotten {
			continue
		}
		if e.Encrypted || (ok && b.Encrypted) {
			e.Encrypted = true
			preservedEncrypted[e.Path] = e
			continue
		}
		if ok {
			files[e.Path] = memrepo.ResolveBlobBytes(b, s.objects)
			existingMeta[e.Path] = e
		}
	}
	if !found {
		return nil, fmt.Errorf("memory: file %q not found on %s/%s", normPath, repo, brName)
	}
	msg := strings.TrimSpace(message)
	if msg == "" {
		msg = fmt.Sprintf("Remove %s", normPath)
	}
	parents := []memrepo.ParentRef{{CommitHash: headC.CommitHash, AnchorTxID: headC.AnchorTxID}}
	c, err := s.commitFileSnapshotWithOpts(ctx, commitSnapshotReq{
		repo:      repo,
		branch:    brName,
		files:     files,
		parents:   parents,
		message:   msg,
		class:     "rm",
		principal: principal,
		opts: &commitSnapshotOpts{
			PreservedEntries: preservedEncrypted,
			ExistingEntries:  existingMeta,
			CallerHoldsLock:  true,
			ExpectedHead:     headC.CommitHash,
			HasExpectedHead:  true,
		},
	})
	release()
	if err != nil {
		return nil, err
	}
	if autoAnchor {
		if batch, aErr := s.AnchorShard(ctx, repo); aErr != nil {
			return c, aErr
		} else if batch != nil {
			c.AnchorTxID = batch.TxID
			c.AnchorN = batch.N
		}
	}
	return c, nil
}
