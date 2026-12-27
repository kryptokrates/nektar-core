package memrepo

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/store"
	"github.com/kryptokrates/nektar-core/sysutil"
)

// TreeDiffEntry represents a file/fact change between two Memory Repo commits.
type TreeDiffEntry struct {
	Status       string `json:"status"` // added | modified | deleted
	Path         string `json:"path"`
	OldBlobHash  string `json:"oldBlobHash,omitempty"`
	NewBlobHash  string `json:"newBlobHash,omitempty"`
	OldSize      int64  `json:"oldSize,omitempty"`
	NewSize      int64  `json:"newSize,omitempty"`
	OldMediaType string `json:"oldMediaType,omitempty"`
	NewMediaType string `json:"newMediaType,omitempty"`
}

// FlattenTreeEntries expands both v1 flat TreeObjects and v2 256-bucket sharded radix
// TreeObjects (Subtrees) into a deterministic path-sorted slice of TreeEntry.
func FlattenTreeEntries(t *TreeObject, loadSubtree func(hash string) (*TreeObject, error)) ([]TreeEntry, error) {
	if t == nil {
		return nil, nil
	}
	if len(t.Subtrees) == 0 {
		out := make([]TreeEntry, len(t.Entries))
		copy(out, t.Entries)
		sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
		return out, nil
	}
	if loadSubtree == nil {
		return nil, errors.New("memrepo: sharded TagTreeV2 requires subtree loader")
	}
	keys := make([]string, 0, len(t.Subtrees))
	for k := range t.Subtrees {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	byPath := make(map[string]TreeEntry)
	for _, k := range keys {
		sub, err := loadSubtree(t.Subtrees[k])
		if err != nil {
			return nil, fmt.Errorf("memrepo: load subtree bucket %s (%s): %w", k, t.Subtrees[k], err)
		}
		if sub == nil {
			return nil, fmt.Errorf("memrepo: missing subtree bucket %s (%s)", k, t.Subtrees[k])
		}
		for _, e := range sub.Entries {
			byPath[e.Path] = e
		}
	}
	out := make([]TreeEntry, 0, len(byPath))
	for _, e := range byPath {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}

// DiffTreesWithLoader computes a deterministic Git-style diff supporting both v1 flat trees
// and v2 sharded radix trees (>= ShardedTreeThreshold files).
func DiffTreesWithLoader(oldTree, newTree *TreeObject, loadSubtree func(hash string) (*TreeObject, error)) ([]TreeDiffEntry, error) {
	var oldFlat, newFlat *TreeObject
	if oldTree != nil {
		entries, err := FlattenTreeEntries(oldTree, loadSubtree)
		if err != nil {
			return nil, err
		}
		oldFlat = &TreeObject{TreeHash: oldTree.TreeHash, Entries: entries}
	}
	if newTree != nil {
		entries, err := FlattenTreeEntries(newTree, loadSubtree)
		if err != nil {
			return nil, err
		}
		newFlat = &TreeObject{TreeHash: newTree.TreeHash, Entries: entries}
	}
	return DiffTrees(oldFlat, newFlat), nil
}

// DiffTrees computes a deterministic Git-style diff between two TreeObjects.
func DiffTrees(oldTree, newTree *TreeObject) []TreeDiffEntry {
	oldMap := make(map[string]TreeEntry)
	if oldTree != nil {
		for _, e := range oldTree.Entries {
			oldMap[e.Path] = e
		}
	}
	newMap := make(map[string]TreeEntry)
	if newTree != nil {
		for _, e := range newTree.Entries {
			newMap[e.Path] = e
		}
	}
	paths := make(map[string]bool, len(oldMap)+len(newMap))
	for p := range oldMap {
		paths[p] = true
	}
	for p := range newMap {
		paths[p] = true
	}
	sorted := make([]string, 0, len(paths))
	for p := range paths {
		sorted = append(sorted, p)
	}
	sort.Strings(sorted)

	out := make([]TreeDiffEntry, 0)
	for _, p := range sorted {
		o, hasO := oldMap[p]
		n, hasN := newMap[p]
		switch {
		case !hasO && hasN:
			out = append(out, TreeDiffEntry{
				Status:       "added",
				Path:         p,
				NewBlobHash:  n.BlobHash,
				NewSize:      n.Size,
				NewMediaType: n.MediaType,
			})
		case hasO && !hasN:
			out = append(out, TreeDiffEntry{
				Status:       "deleted",
				Path:         p,
				OldBlobHash:  o.BlobHash,
				OldSize:      o.Size,
				OldMediaType: o.MediaType,
			})
		case o.BlobHash != n.BlobHash:
			out = append(out, TreeDiffEntry{
				Status:       "modified",
				Path:         p,
				OldBlobHash:  o.BlobHash,
				NewBlobHash:  n.BlobHash,
				OldSize:      o.Size,
				NewSize:      n.Size,
				OldMediaType: o.MediaType,
				NewMediaType: n.MediaType,
			})
		}
	}
	return out
}

// GitExportResult describes a checked-out real Git working directory (Letta MemFS projection).
type GitExportResult struct {
	Dir         string `json:"dir"`
	Repo        string `json:"repo"`
	Branch      string `json:"branch"`
	GitHeadOID  string `json:"gitHeadOid"`
	CommitCount int    `json:"commitCount"`
	FileCount   int    `json:"fileCount"`
}

func buildGitCommitFiles(cap *MemoryPacket, branch string, c CommitObject, objects bstack.ObjectStore) map[string][]byte {
	entries, _ := FlattenTreeFromMap(c.TreeHash, cap.Trees)
	files := make(map[string][]byte, len(entries)+2)
	var indexLines []string
	indexLines = append(indexLines, fmt.Sprintf("# %s (%s)\n", cap.Repo, branch))
	indexLines = append(indexLines, fmt.Sprintf("- **Nektar Commit:** `%s`\n", c.CommitHash))
	if cap.GenesisShardID != "" {
		indexLines = append(indexLines, fmt.Sprintf("- **On-Chain Repo Genesis ID:** `%s`\n", cap.GenesisShardID))
	}
	if c.AnchorTxID != "" {
		indexLines = append(indexLines, fmt.Sprintf("- **BSV NektarAnchor UTXO:** `%s:0` (batch `n=%d`)\n", c.AnchorTxID, c.AnchorN))
	}
	indexLines = append(indexLines, "\n## Files & Memory Facts\n")

	for _, e := range entries {
		b, ok := cap.Blobs[e.BlobHash]
		if ok && b.Forgotten {
			continue
		}
		var data []byte
		if ok {
			data = ResolveBlobBytes(b, objects)
		}
		files[e.Path] = data
		indexLines = append(indexLines, fmt.Sprintf("- `%s` (%s, %d bytes)\n", e.Path, e.MediaType, e.Size))
	}
	// Auto-generate Letta-style progressive-disclosure MEMORY.md index unless user committed one.
	if _, hasMem := files["MEMORY.md"]; !hasMem {
		files["MEMORY.md"] = []byte(strings.Join(indexLines, ""))
	}
	// Write cryptographic BSV lineage metadata inside .nektar/lineage.json.
	lineageRaw, _ := json.MarshalIndent(buildLineageSummary(cap, c), "", "  ")
	files[".nektar/lineage.json"] = lineageRaw
	return files
}

func formatGitCommitBody(rootTreeOID string, c CommitObject, gitCommitByNektar map[string]string) []byte {
	var commitBody bytes.Buffer
	fmt.Fprintf(&commitBody, "tree %s\n", rootTreeOID)
	for _, p := range c.Parents {
		if pOID, ok := gitCommitByNektar[p.CommitHash]; ok {
			fmt.Fprintf(&commitBody, "parent %s\n", pOID)
		}
	}
	if c.GitMeta != nil && (c.GitMeta.AuthorName != "" || c.GitMeta.RawMessage != "") {
		fmt.Fprintf(&commitBody, "author %s <%s> %d %s\n", c.GitMeta.AuthorName, c.GitMeta.AuthorEmail, c.GitMeta.AuthorWhen, sysutil.FormatGitTZ(c.GitMeta.AuthorOffsetSec))
		fmt.Fprintf(&commitBody, "committer %s <%s> %d %s\n\n", c.GitMeta.CommitterName, c.GitMeta.CommitterEmail, c.GitMeta.CommitterWhen, sysutil.FormatGitTZ(c.GitMeta.CommitterOffsetSec))
		commitBody.WriteString(c.GitMeta.RawMessage)
		return commitBody.Bytes()
	}
	authorName := "nektar-agent"
	if len(c.AuthorPub) >= 12 {
		authorName = "nektar-" + c.AuthorPub[:12]
	}
	ts := c.Timestamp
	if ts <= 0 {
		ts = 1
	}
	fmt.Fprintf(&commitBody, "author %s <%s@nektar.local> %d +0000\n", authorName, authorName, ts)
	fmt.Fprintf(&commitBody, "committer %s <%s@nektar.local> %d +0000\n\n", authorName, authorName, ts)
	msg := strings.TrimSpace(c.Message)
	if msg == "" {
		msg = fmt.Sprintf("Commit %s", c.CommitHash[:min(12, len(c.CommitHash))])
	}
	commitBody.WriteString(msg)
	commitBody.WriteString("\n\n")
	fmt.Fprintf(&commitBody, "Nektar-Commit: %s\n", c.CommitHash)
	if c.MPERoot != "" {
		fmt.Fprintf(&commitBody, "Nektar-MPE-Root: %s\n", c.MPERoot)
	}
	if c.ModelID != "" {
		fmt.Fprintf(&commitBody, "Model-Identity: %s\n", c.ModelID)
	}
	return commitBody.Bytes()
}

// ExportGitWorkspace materializes a MemoryPacket into a real, standard `.git` repository +
// working tree on disk (pure Go, zero external `git` CLI required!).
// Humans and AI coding agents (Claude Code, Codex, Cursor) can run `git log`, `git show`,
// `git diff`, `grep`, or open the directory in VS Code immediately.
func ExportGitWorkspace(dir string, cap *MemoryPacket, objects bstack.ObjectStore) (*GitExportResult, error) {
	if cap == nil {
		return nil, errors.New("memrepo: nil capsule for git export")
	}
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("memrepo: target directory is required")
	}
	branch, err := NormalizeBranch(cap.Branch)
	if err != nil {
		return nil, fmt.Errorf("memrepo: invalid capsule branch: %w", err)
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("memrepo: resolve export dir: %w", err)
	}
	gitDir, refsHeadsDir, err := sysutil.InitGitRepoLayout(absDir, branch)
	if err != nil {
		return nil, err
	}
	gitCommitByNektar := make(map[string]string, len(cap.Commits))
	var headGitOID string
	var headFiles map[string][]byte
	for _, c := range cap.Commits {
		files := buildGitCommitFiles(cap, branch, c, objects)
		rootTreeOID, err := sysutil.WriteGitTreeRecursive(gitDir, files)
		if err != nil {
			return nil, err
		}
		gitOID, err := sysutil.WriteGitLooseObject(gitDir, "commit", formatGitCommitBody(rootTreeOID, c, gitCommitByNektar))
		if err != nil {
			return nil, err
		}
		gitCommitByNektar[c.CommitHash], headGitOID, headFiles = gitOID, gitOID, files
	}
	if err := sysutil.WriteGitBranchRef(refsHeadsDir, branch, headGitOID); err != nil {
		return nil, err
	}
	written, err := sysutil.MaterializeGitWorkingTree(absDir, gitDir, headFiles, NormalizePath)
	if err != nil {
		return nil, err
	}
	return &GitExportResult{
		Dir: dir, Repo: cap.Repo, Branch: branch, GitHeadOID: headGitOID,
		CommitCount: len(cap.Commits), FileCount: written,
	}, nil
}

type lineageSummary struct {
	Repo           string                `json:"repo"`
	Branch         string                `json:"branch"`
	GenesisPub     string                `json:"genesisPub,omitempty"`
	GenesisShardID string                `json:"genesisShardId,omitempty"`
	CommitHash     string                `json:"commitHash"`
	MPERoot        string                `json:"mpeRoot"`
	Parents        []ParentRef           `json:"parents,omitempty"`
	Anchors        []lineageAnchorRecord `json:"anchors,omitempty"`
}

type lineageAnchorRecord struct {
	N           int64  `json:"n"`
	Size        int    `json:"size"`
	TxID        string `json:"txid"`
	RootHex     string `json:"R"`
	ChainedHex  string `json:"Rp"`
	Settled     bool   `json:"settled"`
	BlockHeight int64  `json:"blockHeight"`
	BEEFHex     string `json:"beefHex,omitempty"`
}

func buildLineageSummary(cap *MemoryPacket, c CommitObject) lineageSummary {
	anchors := make([]lineageAnchorRecord, 0, len(cap.Anchors))
	for _, a := range cap.Anchors {
		anchors = append(anchors, toLineageAnchor(a))
	}
	return lineageSummary{
		Repo:           cap.Repo,
		Branch:         cap.Branch,
		GenesisPub:     cap.GenesisPub,
		GenesisShardID: cap.GenesisShardID,
		CommitHash:     c.CommitHash,
		MPERoot:        c.MPERoot,
		Parents:        c.Parents,
		Anchors:        anchors,
	}
}

func toLineageAnchor(a store.BatchAnchor) lineageAnchorRecord {
	return lineageAnchorRecord{
		N: a.N, Size: a.Size, TxID: a.TxID, RootHex: a.RootHex,
		ChainedHex: a.ChainedHex, Settled: a.Settled, BlockHeight: a.BlockHeight,
	}
}
