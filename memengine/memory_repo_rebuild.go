package memengine

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/kryptokrates/nektar-core/memrepo"
	"github.com/kryptokrates/nektar-core/store"
)

// RebuildMemRepoProjection deterministically reconstructs the mem_commits and mem_branches
// SQLite projections for shard strictly from immutable fragments and their content-addressed
// mem_objects commit payloads (reinforcing AGENTS.md fragment-canonical single truth).
func (s *Service) RebuildMemRepoProjection(shard string) (int, error) {
	if s == nil || s.db == nil {
		return 0, fmt.Errorf("memory: nil service or db")
	}
	sh := strings.TrimSpace(shard)
	if sh == "" {
		return 0, fmt.Errorf("memory: empty shard")
	}
	frags, err := s.db.ListFragments(sh)
	if err != nil {
		return 0, err
	}
	rebuilt := 0
	latestByBranch := make(map[string]memrepo.CommitObject)
	for _, f := range frags {
		if f.CommitHash == "" {
			continue
		}
		kind, body, oErr := s.db.GetMemObject(f.CommitHash)
		if oErr != nil || kind != "commit" {
			continue
		}
		var cObj memrepo.CommitObject
		if dErr := json.Unmarshal(body, &cObj); dErr != nil {
			return rebuilt, fmt.Errorf("memory: corrupt commit object %s for %s#%d: %w", f.CommitHash, sh, f.Seq, dErr)
		}
		if vErr := memrepo.VerifyCommitObject(cObj); vErr != nil {
			return rebuilt, fmt.Errorf("memory: commit object %s failed verification: %w", f.CommitHash, vErr)
		}
		row := rowFromCommit(cObj)
		if row.Repo == "" {
			row.Repo = sh
		}
		if row.Branch == "" {
			row.Branch = "main"
		}
		row.AnchorTxID = f.AnchorTxID
		row.AnchorN = f.BatchN
		if err := s.db.SaveMemCommit(row); err != nil {
			return rebuilt, err
		}
		latestByBranch[row.Branch] = cObj
		rebuilt++
	}
	for br, head := range latestByBranch {
		if err := s.db.UpsertMemBranch(store.MemBranchRow{
			Repo:       sh,
			Branch:     br,
			HeadCommit: head.CommitHash,
			UpdatedAt:  head.Timestamp,
		}); err != nil {
			return rebuilt, err
		}
	}
	return rebuilt, nil
}
