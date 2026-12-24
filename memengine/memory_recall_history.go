package memengine

import (
	"context"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"github.com/kryptokrates/nektar-core/core"
	policy "github.com/kryptokrates/nektar-core/guard"
	"github.com/kryptokrates/nektar-core/memrepo"
	"github.com/kryptokrates/nektar-core/store"
)

func (s *Service) resolveCommitAnchorState(shard, anchorTxID string) string {
	if anchorTxID == "" {
		return "unanchored"
	}
	if anchors, aErr := s.db.ListAnchorSummaries(shard); aErr == nil {
		for _, a := range anchors {
			if a.TxID == anchorTxID && a.Settled {
				return "mined"
			}
		}
	}
	return "broadcast"
}

func resolveEntryLevelAndClass(e memrepo.TreeEntry, b memrepo.BlobObject) (int, string) {
	lvl := max(b.Level, e.Level)
	cls := e.Class
	if cls == "" {
		cls = b.Class
	}
	if cls == "" {
		cls = "repo"
	}
	return lvl, cls
}

// recallAtCommit performs epistemic time-travel recall against the immutable TreeObject & Blobs
// at in.AtCommit (commit SHA/prefix or tag) or in.Branch, enforcing Cedar authorization and CLKA/Borg decryption.
func (s *Service) recallAtCommit(ctx context.Context, in RecallInput) ([]RecalledFragment, error) {
	ref := strings.TrimSpace(in.AtCommit)
	if ref == "" {
		ref = strings.TrimSpace(in.Branch)
	}
	c, tr, blobs, err := s.RepoTree(ctx, in.Shard, in.Branch, ref)
	if err != nil || c == nil || tr == nil {
		return nil, err
	}
	// Paper §6 & §13 Verify-Before-Decrypt on historical commit recall:
	// unanchored commits are skipped unless AllowUnanchoredDraft is explicitly set;
	// anchored commits MUST verify against their persisted NektarAnchor batch before decrypting blobs.
	if c.AnchorN < 0 && strings.TrimSpace(c.AnchorTxID) == "" {
		if !in.AllowUnanchoredDraft {
			return nil, nil
		}
	} else if !s.verifyAnchoredCommitSPV(ctx, in.Shard, *c, in.AllowUnanchoredDraft) {
		return nil, nil
	}
	principal := in.Principal
	if principal.ID == "" {
		principal = policy.Principal{Type: "Agent", ID: "owner", Level: 100}
	}
	action := strings.TrimSpace(in.Action)
	if action == "" {
		action = "read"
	}
	callerPub := in.CallerPub
	if callerPub == "" && !in.DisallowBorg {
		callerPub = s.port.IdentityPubHex()
	}
	s.mu.RLock()
	_ = s.policyText
	s.mu.RUnlock()

	qLower := strings.ToLower(strings.TrimSpace(in.Query))
	anchorState := s.resolveCommitAnchorState(in.Shard, c.AnchorTxID)
	openOpts := openPlaintextOpts{
		principal:       principal,
		callerPub:       callerPub,
		clearance:       in.Clearance,
		disallowBorg:    in.DisallowBorg,
		disallowPrivate: in.DisallowPrivate,
	}

	fragByBlob := make(map[string]store.FragmentRecord)
	if frags, fErr := s.db.ListFragments(in.Shard); fErr == nil {
		for _, f := range frags {
			if !f.Forgotten && f.BlobHash != "" {
				if _, exists := fragByBlob[f.BlobHash]; !exists {
					fragByBlob[f.BlobHash] = f
				}
			}
		}
	}
	commitMaxSeq := c.Seq
	for _, e := range tr.Entries {
		if matched, okF := fragByBlob[e.BlobHash]; okF && matched.Seq > commitMaxSeq {
			commitMaxSeq = matched.Seq
		}
	}

	ancestrySeqs := s.commitAncestrySeqs(in.Shard, c.CommitHash)
	out := make([]RecalledFragment, 0, len(tr.Entries))
	for idx, e := range tr.Entries {
		b, ok := blobs[e.BlobHash]
		if !ok || b.Forgotten {
			continue
		}
		matched, hasFrag := fragByBlob[e.BlobHash]
		var val FragmentValidity
		if hasFrag {
			val = s.EvaluateFragmentValidityUpTo(in.Shard, matched.Seq, commitMaxSeq, c.Timestamp)
			if val.FragmentSupersededBy != "" && isSameShardRefOutsideAncestry(val.FragmentSupersededBy, in.Shard, ancestrySeqs) {
				val.FragmentSupersededBy = ""
			}
			if !in.IncludeSuperseded && val.FragmentInvalid() {
				continue
			}
		}
		lvl, cls := resolveEntryLevelAndClass(e, b)
		dec, aErr := s.AuthorizeAction(principal, action, policy.Resource{
			Type:  "Fragment",
			ID:    fmt.Sprintf("%s@%s:%s", in.Shard, c.CommitHash[:min(7, len(c.CommitHash))], e.Path),
			Level: int64(lvl),
			Shard: in.Shard,
			Class: cls,
		})
		if aErr != nil || !dec.Allow {
			s.logAccessEvent(ctx, action, in.Shard, int64(idx+1), principal, false)
			continue
		}
		plaintext, opened := s.openBlobPlaintext(ctx, b, openOpts)
		if !opened {
			if b.Encrypted || b.ChirpURL == "" {
				continue
			}
			plaintext = []byte(fmt.Sprintf("[chirp:%s %d bytes]", b.ChirpURL, b.Size))
		}
		txt := string(plaintext)
		seq := int64(idx + 1)
		hdp := b.ContentSHA256
		leaf := c.FragmentLeaf
		var histClaims []RecalledClaim
		if hasFrag {
			if matched.LatticeEpoch == 0 && matched.BorgGroup == "" && len(plaintext) > 0 {
				hdpBytes, hErr := hex.DecodeString(strings.TrimSpace(matched.HDP))
				if hErr != nil || len(hdpBytes) != 32 || len(matched.Provenance) == 0 || !core.VerifyHDP(plaintext, matched.Provenance, hdpBytes) {
					continue
				}
			}
			if matched.ContentSHA256 != "" && b.ContentSHA256 != "" && !strings.EqualFold(matched.ContentSHA256, b.ContentSHA256) {
				continue
			}
			seq = matched.Seq
			hdp = matched.HDP
			leaf = matched.Leaf
			histClaims = s.buildRecalledClaims(matched, plaintext, val)
			txt = projectActiveRecalledText(txt, histClaims, val, in.IncludeSuperseded)
		}
		if len(histClaims) == 0 {
			histClaims = buildHistoricalRecalledClaims(txt)
			for ci := range histClaims {
				if histClaims[ci].Assertion != nil {
					cp := *histClaims[ci].Assertion
					cp.EvidenceRef = fmt.Sprintf("%s#%d#%d", in.Shard, seq, histClaims[ci].Index)
					histClaims[ci].Assertion = &cp
				}
			}
		}
		entryAnchorTxID := c.AnchorTxID
		entryAnchorState := anchorState
		if hasFrag && matched.AnchorTxID != "" && entryAnchorTxID == "" {
			entryAnchorTxID = matched.AnchorTxID
			entryAnchorState = s.resolveCommitAnchorState(in.Shard, entryAnchorTxID)
		}
		out = append(out, RecalledFragment{
			Shard:        in.Shard,
			Seq:          seq,
			AORGKind:     "episode",
			Claims:       histClaims,
			Path:         e.Path,
			CommitHash:   c.CommitHash,
			Text:         txt,
			HDP:          hdp,
			Leaf:         leaf,
			Level:        lvl,
			Class:        cls,
			Public:       !b.Encrypted,
			LatticeEpoch: b.LatticeEpoch,
			BorgGroup:    b.BorgGroup,
			BorgEpoch:    b.BorgEpoch,
			AnchorTxID:   entryAnchorTxID,
			AnchorState:  entryAnchorState,
			CreatedAt:    c.Timestamp,
		})
		s.logAccessEvent(ctx, action, in.Shard, int64(idx+1), principal, true)
		if qLower == "" && in.Limit > 0 && len(out) >= in.Limit {
			break
		}
	}
	if qLower != "" {
		return s.rankHistoricalRecallCandidates(ctx, in, out), nil
	}
	return out, nil
}

func (s *Service) rankHistoricalRecallCandidates(
	_ context.Context,
	in RecallInput,
	candidates []RecalledFragment,
) []RecalledFragment {
	if len(candidates) == 0 {
		return nil
	}
	qLower := strings.ToLower(strings.TrimSpace(in.Query))
	type fragCoord struct {
		shard string
		seq   int64
	}
	seen := make(map[fragCoord]bool, len(candidates))
	unique := make([]RecalledFragment, 0, len(candidates))
	texts := make([]string, 0, len(candidates))
	for _, it := range candidates {
		c := fragCoord{shard: it.Shard, seq: it.Seq}
		if seen[c] {
			continue
		}
		seen[c] = true
		unique = append(unique, it)
		texts = append(texts, strings.TrimSpace(it.Path+" "+it.Class+" "+it.Text))
	}
	bm25Scores := scoreBM25Batch(in.Query, texts)
	type scoredHist struct {
		item  RecalledFragment
		exact bool
		score float64
	}
	scored := make([]scoredHist, 0, len(unique))
	for i, it := range unique {
		exact := qLower != "" && (strings.Contains(strings.ToLower(it.Text), qLower) || strings.Contains(strings.ToLower(it.Path), qLower))
		sc := bm25Scores[i]
		if !exact && sc <= 0 {
			continue
		}
		if exact {
			sc += 1.0
		}
		it.Score = sc
		it.MatchMode = "keyword"
		scored = append(scored, scoredHist{item: it, exact: exact, score: sc})
	}
	sort.SliceStable(scored, func(i, j int) bool {
		if scored[i].exact != scored[j].exact {
			return scored[i].exact
		}
		if scored[i].score != scored[j].score {
			return scored[i].score > scored[j].score
		}
		return scored[i].item.Seq > scored[j].item.Seq
	})
	if in.Limit > 0 && len(scored) > in.Limit {
		scored = scored[:in.Limit]
	}
	ranked := make([]RecalledFragment, 0, len(scored))
	for _, sh := range scored {
		ranked = append(ranked, sh.item)
	}
	return ranked
}

func (s *Service) verifyAnchoredCommitSPV(ctx context.Context, shard string, c memrepo.CommitObject, allowUnanchoredDraft bool) bool {
	if strings.TrimSpace(c.FragmentLeaf) == "" || c.AnchorN < 0 {
		return false
	}
	frags, err := s.db.ListFragments(shard)
	if err != nil {
		return false
	}
	for _, f := range frags {
		if f.BatchN == c.AnchorN && strings.EqualFold(f.Leaf, c.FragmentLeaf) {
			_, vr, _, pErr := s.proveWithMemo(ctx, shard, f.Seq, ownerPrincipal(), nil)
			if pErr != nil || vr == nil {
				return false
			}
			if vr.OK {
				return true
			}
			if vr.Reason == "Unsettled" || vr.Reason == "InsufficientDepth" || vr.Reason == "TrackerUnavailable" {
				return vr.AncestryVerified || allowUnanchoredDraft
			}
			return false
		}
	}
	return false
}

// ActiveBranchFilter returns the active TreeObject blob hashes, path->blobHash map,
// and ancestor commit seqs/hashes reachable from `branch`'s current head commit in `shard`.
// When `hasTree` is false (e.g. a legacy/unbranched shard without a mem_branches row, or a
// single-branch `main` shard with no side branches), callers fall back cleanly with O(1) cost.
func (s *Service) ActiveBranchFilter(
	ctx context.Context,
	shard, branch string,
) (blobs map[string]bool, pathSHA map[string]bool, ancestrySeqs map[int64]bool, hasTree bool, err error) {
	if s == nil || s.db == nil {
		return nil, nil, nil, false, nil
	}
	brName := strings.TrimSpace(branch)
	if brName == "" {
		brName = memrepo.DefaultBranch
	}
	if brName == memrepo.DefaultBranch {
		branches, lErr := s.db.ListMemBranches(shard)
		if lErr != nil || len(branches) <= 1 {
			// Fast path: single-branch (or unbranched) shard has zero side branches to isolate from.
			return nil, nil, nil, false, nil //nolint:nilerr // fallback to unfiltered fast path when branch table has no side branches
		}
	}
	br, bErr := s.db.GetMemBranch(shard, brName)
	if bErr != nil || strings.TrimSpace(br.HeadCommit) == "" {
		return nil, nil, nil, false, nil //nolint:nilerr // missing/empty branch simply returns inactive filter
	}
	row, cErr := s.db.GetMemCommit(br.HeadCommit)
	if cErr != nil {
		return nil, nil, nil, false, cErr
	}
	c := commitFromRow(row)
	tr, tErr := s.loadTreeObjectForRepo(shard, c.Seq, c.TreeHash)
	if tErr != nil || tr == nil {
		return nil, nil, nil, false, tErr
	}
	blobs = make(map[string]bool, len(tr.Entries))
	pathSHA = make(map[string]bool, len(tr.Entries))
	for _, e := range tr.Entries {
		if e.BlobHash != "" {
			blobs[e.BlobHash] = true
		}
		if e.Path != "" && e.ContentSHA256 != "" {
			pathSHA[e.Path+"\x00"+strings.ToLower(e.ContentSHA256)] = true
		}
	}
	ancestrySeqs = s.commitAncestrySeqs(shard, c.CommitHash)
	return blobs, pathSHA, ancestrySeqs, true, nil
}

// commitAncestrySeqs walks the Git parent DAG starting from headCommitHash and returns
// every non-zero fragment Seq reachable along all ancestor commits (including merge parents).
func (s *Service) commitAncestrySeqs(shard, headCommitHash string) map[int64]bool {
	out := make(map[int64]bool)
	if s == nil || s.db == nil || strings.TrimSpace(headCommitHash) == "" {
		return out
	}
	visited := make(map[string]bool, 32)
	queue := []string{strings.TrimSpace(headCommitHash)}
	for len(queue) > 0 && len(visited) < 4096 {
		cur := queue[0]
		queue = queue[1:]
		if cur == "" || visited[cur] {
			continue
		}
		visited[cur] = true
		row, err := s.db.GetMemCommit(cur)
		if err != nil {
			continue
		}
		if row.Repo != "" && shard != "" && row.Repo != shard {
			continue
		}
		if row.Seq > 0 {
			out[row.Seq] = true
		}
		c := commitFromRow(row)
		for _, p := range c.Parents {
			if p.CommitHash != "" && !visited[p.CommitHash] {
				queue = append(queue, p.CommitHash)
			}
		}
	}
	return out
}

func isSameShardRefOutsideAncestry(ref, shard string, ancestry map[int64]bool) bool {
	if len(ancestry) == 0 {
		return false
	}
	sh, rest, ok := strings.Cut(strings.TrimSpace(ref), "#")
	if !ok || sh != shard {
		return false
	}
	if seqStr, _, hasClaim := strings.Cut(rest, "#"); hasClaim {
		rest = seqStr
	}
	var seq int64
	if _, err := fmt.Sscanf(rest, "%d", &seq); err != nil || seq <= 0 {
		return false
	}
	return !ancestry[seq]
}
