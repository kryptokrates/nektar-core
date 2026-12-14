package memrepo

import (
	"bytes"
	"encoding/json"
	"fmt"

	"github.com/kryptokrates/nektar-core/store"
)

// FsckReport summarizes local SQLite Memory Repo DAG integrity checks across
// mem_branches, mem_commits, mem_objects (TreeObject v1/v2 + BlobObject), and parent acyclicity.
type FsckReport struct {
	OK              bool     `json:"ok"`
	Repo            string   `json:"repo"`
	BranchesChecked int      `json:"branchesChecked"`
	CommitsChecked  int      `json:"commitsChecked"`
	TreesChecked    int      `json:"treesChecked"`
	BlobsChecked    int      `json:"blobsChecked"`
	Errors          []string `json:"errors,omitempty"`
}

func decodeStoredTreeObject(raw []byte) (*TreeObject, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		var t TreeObject
		if err := json.Unmarshal(trimmed, &t); err != nil {
			return nil, err
		}
		return &t, nil
	}
	t, err := DecodeTreeObjectCBOR(raw)
	if err != nil {
		return nil, err
	}
	return &t, nil
}

func decodeStoredBlobObject(raw []byte) (*BlobObject, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		var b BlobObject
		if err := json.Unmarshal(trimmed, &b); err != nil {
			return nil, err
		}
		return &b, nil
	}
	b, err := DecodeBlobObjectCBOR(raw)
	if err != nil {
		return nil, err
	}
	return &b, nil
}

// FsckRepo runs git-fsck-style content-addressing and DAG integrity verification over
// all branches, reachable commits, v1/v2 trees, and blobs stored in SQLite for repo.
func FsckRepo(db *store.DB, repo string) (*FsckReport, error) {
	if db == nil {
		return nil, fmt.Errorf("memrepo: fsck requires non-nil store.DB")
	}
	rep := &FsckReport{OK: true, Repo: repo}
	addErr := func(format string, args ...any) {
		rep.OK = false
		rep.Errors = append(rep.Errors, fmt.Sprintf(format, args...))
	}

	branches, err := db.ListMemBranches(repo)
	if err != nil {
		return nil, err
	}
	visitedCommits := make(map[string]bool)
	visitedTrees := make(map[string]bool)
	visitedBlobs := make(map[string]bool)

	loadTree := func(treeHash string) (*TreeObject, error) {
		_, body, rErr := db.GetMemObject(treeHash)
		if rErr != nil {
			return nil, rErr
		}
		t, dErr := decodeStoredTreeObject(body)
		if dErr != nil {
			return nil, dErr
		}
		var recomputed *TreeObject
		if len(t.Subtrees) > 0 {
			recomputed, dErr = BuildShardedRootTree(t.Subtrees)
		} else {
			recomputed, dErr = BuildTree(t.Entries)
		}
		if dErr != nil {
			return nil, dErr
		}
		if recomputed.TreeHash != treeHash {
			return nil, fmt.Errorf("tree hash mismatch: stored=%s computed=%s", treeHash, recomputed.TreeHash)
		}
		return t, nil
	}

	checkBlob := func(blobHash string) {
		if visitedBlobs[blobHash] {
			return
		}
		visitedBlobs[blobHash] = true
		rep.BlobsChecked++
		_, body, bErr := db.GetMemObject(blobHash)
		if bErr != nil {
			addErr("missing blob object %s: %v", blobHash, bErr)
			return
		}
		b, dErr := decodeStoredBlobObject(body)
		if dErr != nil {
			addErr("corrupt blob object %s: %v", blobHash, dErr)
			return
		}
		computed, hErr := ComputeBlobHash(*b)
		if hErr != nil || computed != blobHash {
			addErr("blob hash mismatch %s (computed=%s err=%v)", blobHash, computed, hErr)
		}
	}

	var walkCommit func(hash string, stack map[string]bool)
	walkCommit = func(hash string, stack map[string]bool) {
		if hash == "" {
			return
		}
		if stack[hash] {
			addErr("commit cycle detected at %s", hash)
			return
		}
		if visitedCommits[hash] {
			return
		}
		stack[hash] = true
		defer delete(stack, hash)
		visitedCommits[hash] = true
		rep.CommitsChecked++

		row, cErr := db.GetMemCommit(hash)
		if cErr != nil || row.CommitHash == "" || (repo != "" && row.Repo != repo) {
			addErr("dangling commit %s in repo %s", hash, repo)
			return
		}
		var parents []string
		if len(row.ParentsJSON) > 0 {
			var refs []ParentRef
			if json.Unmarshal(row.ParentsJSON, &refs) == nil {
				for _, pr := range refs {
					if pr.CommitHash != "" {
						parents = append(parents, pr.CommitHash)
					}
				}
			} else if jErr := json.Unmarshal(row.ParentsJSON, &parents); jErr != nil {
				addErr("commit %s corrupt parents_json: %v", hash, jErr)
			}
		}
		if row.TreeHash != "" && !visitedTrees[row.TreeHash] {
			visitedTrees[row.TreeHash] = true
			rep.TreesChecked++
			t, tErr := loadTree(row.TreeHash)
			if tErr != nil {
				addErr("commit %s tree %s invalid: %v", hash, row.TreeHash, tErr)
			} else {
				entries, fErr := FlattenTreeEntries(t, loadTree)
				if fErr != nil {
					addErr("commit %s tree %s flatten failed: %v", hash, row.TreeHash, fErr)
				} else {
					for _, e := range entries {
						if e.BlobHash != "" {
							checkBlob(e.BlobHash)
						}
					}
				}
			}
		}
		for _, p := range parents {
			walkCommit(p, stack)
		}
	}

	for _, br := range branches {
		rep.BranchesChecked++
		if br.HeadCommit == "" {
			continue
		}
		walkCommit(br.HeadCommit, make(map[string]bool))
	}
	return rep, nil
}
