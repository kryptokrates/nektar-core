package memengine

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	verifycore "github.com/kryptokrates/nektar-core/archive"
	"github.com/kryptokrates/nektar-core/core"
	policy "github.com/kryptokrates/nektar-core/guard"
	"github.com/kryptokrates/nektar-core/store"

	"github.com/kryptokrates/nektar-core/protocol"
)

// LineageNode describes one fragment node in a cryptographic Knowledge DAG.
type LineageNode struct {
	Shard          string                `json:"shard"`
	Seq            int64                 `json:"seq"`
	AORGKind       protocol.AORGKind     `json:"aorgKind,omitempty"`
	HDP            string                `json:"hdp"`
	Leaf           string                `json:"leaf"`
	CommitHash     string                `json:"commitHash,omitempty"`
	TransitionHash string                `json:"transitionHash,omitempty"`
	Path           string                `json:"path,omitempty"`
	Snippet        string                `json:"snippet,omitempty"`
	AnchorTxID     string                `json:"anchorTxid,omitempty"`
	Settled        bool                  `json:"settled,omitempty"`
	Class          string                `json:"class"`
	Level          int                   `json:"level"`
	Modality       *core.Modality        `json:"modality,omitempty"`
	CreatedAt      int64                 `json:"createdAt"`
	Forgotten      bool                  `json:"forgotten,omitempty"`
	SupersededBy   int64                 `json:"supersededBy,omitempty"`
	Refines        []core.RefinementEdge `json:"refines,omitempty"`
}

// LineageGraphEdge aliases verifycore.InstanceLineageEdge so LineageReport and InstanceDAGBundle share one schema.
type LineageGraphEdge = verifycore.InstanceLineageEdge

// LineageReport returns the verified ancestor & descendant refinement DAG for a fragment.
type LineageReport struct {
	Root        LineageNode        `json:"root"`
	Ancestors   []LineageNode      `json:"ancestors,omitempty"`
	Descendants []LineageNode      `json:"descendants,omitempty"`
	Edges       []LineageGraphEdge `json:"edges,omitempty"`
}

// ResolveAndValidateRefinements normalizes caller-supplied RefinementEdges against persisted fragments,
// fills canonical TargetShard/TargetSeq/TargetHDP/TargetLeaf, rejects missing/forgotten/mismatched targets,
// and verifies the referenced ancestor subgraph is acyclic.
func (s *Service) ResolveAndValidateRefinements(defaultShard string, edges []core.RefinementEdge) ([]core.RefinementEdge, error) {
	if len(edges) == 0 {
		return nil, nil
	}
	if len(edges) > 32 {
		return nil, errors.New("memory: refinement edge count exceeds maximum of 32")
	}
	resolved := make([]core.RefinementEdge, 0, len(edges))
	seen := make(map[string]bool, len(edges))
	for i, e := range edges {
		if strings.TrimSpace(e.TargetShard) == "" {
			e.TargetShard = defaultShard
		}
		if err := ValidateShardName(e.TargetShard, true); err != nil {
			return nil, fmt.Errorf("memory: refinement edge %d invalid targetShard: %w", i, err)
		}
		if e.Kind == "" {
			e.Kind = core.RefinementRefines
		}
		var target store.FragmentRecord
		var err error
		switch {
		case e.TargetSeq > 0:
			target, err = s.db.GetFragment(e.TargetShard, e.TargetSeq)
		case strings.TrimSpace(e.TargetHDP) != "":
			target, err = s.db.GetFragmentByHDP(e.TargetShard, strings.ToLower(strings.TrimSpace(e.TargetHDP)))
		case strings.TrimSpace(e.TargetLeaf) != "":
			target, err = s.db.GetFragmentByLeaf(e.TargetShard, strings.ToLower(strings.TrimSpace(e.TargetLeaf)))
		default:
			return nil, fmt.Errorf("memory: refinement edge %d requires targetSeq, targetHdp, or targetLeaf", i)
		}
		if err != nil {
			return nil, fmt.Errorf("memory: refinement edge %d target not found (%s#%d): %w", i, e.TargetShard, e.TargetSeq, err)
		}
		if target.Forgotten {
			return nil, fmt.Errorf("memory: refinement edge %d cannot reference forgotten fragment %s#%d", i, target.Shard, target.Seq)
		}
		if strings.TrimSpace(e.TargetHDP) != "" && !strings.EqualFold(strings.TrimSpace(e.TargetHDP), target.HDP) {
			return nil, fmt.Errorf("memory: refinement edge %d targetHdp mismatch for %s#%d", i, target.Shard, target.Seq)
		}
		if strings.TrimSpace(e.TargetLeaf) != "" && !strings.EqualFold(strings.TrimSpace(e.TargetLeaf), target.Leaf) {
			return nil, fmt.Errorf("memory: refinement edge %d targetLeaf mismatch for %s#%d", i, target.Shard, target.Seq)
		}
		if target.BorgGroup == "" && target.LatticeEpoch == 0 && len(target.Data) > 0 {
			if tHDP, hErr := hex.DecodeString(strings.TrimSpace(target.HDP)); hErr != nil || len(tHDP) != 32 || len(target.Provenance) == 0 || !core.VerifyHDP(target.Data, target.Provenance, tHDP) {
				return nil, fmt.Errorf("memory: refinement edge %d target %s#%d failed HDP integrity verification", i, target.Shard, target.Seq)
			}
		}
		e.TargetShard, e.TargetSeq, e.TargetHDP, e.TargetLeaf = target.Shard, target.Seq, target.HDP, target.Leaf
		if e.TargetClaim != nil {
			if err := s.resolveAndVerifyEdgeTargetClaim(target, &e, i); err != nil {
				return nil, err
			}
		}
		if err := e.Validate(); err != nil {
			return nil, fmt.Errorf("memory: refinement edge %d invalid: %w", i, err)
		}
		srcClaimKey, tgtClaimKey := -1, -1
		if e.SourceClaim != nil {
			srcClaimKey = *e.SourceClaim
		}
		if e.TargetClaim != nil {
			tgtClaimKey = *e.TargetClaim
		}
		dedupKey := fmt.Sprintf("%s#%d#%d<-%d|%s", e.TargetShard, e.TargetSeq, tgtClaimKey, srcClaimKey, e.Kind)
		if seen[dedupKey] {
			continue
		}
		seen[dedupKey] = true

		// Verify existing ancestor graph from target has zero cycles.
		if err := s.checkAncestorAcyclic(target.Shard, target.Seq); err != nil {
			return nil, err
		}
		resolved = append(resolved, e)
	}
	return resolved, nil
}

func (s *Service) resolveAndVerifyEdgeTargetClaim(target store.FragmentRecord, e *core.RefinementEdge, edgeIdx int) error {
	if e == nil || e.TargetClaim == nil {
		return nil
	}
	cIdx := *e.TargetClaim
	if cIdx < 0 || cIdx >= core.MaxClaimsPerFragment {
		return fmt.Errorf("memory: refinement edge %d targetClaim %d out of bounds", edgeIdx, cIdx)
	}
	if row, err := s.db.GetFragmentClaim(target.Shard, target.Seq, cIdx); err == nil {
		if e.TargetClaimHash != "" && !strings.EqualFold(e.TargetClaimHash, row.ClaimHash) {
			return fmt.Errorf("memory: refinement edge %d targetClaimHash mismatch for %s#%d#%d", edgeIdx, target.Shard, target.Seq, cIdx)
		}
		e.TargetClaimHash = row.ClaimHash
		return nil
	}
	if rows, err := s.db.ListFragmentClaims(target.Shard, target.Seq); err == nil && len(rows) > 0 {
		return fmt.Errorf("memory: refinement edge %d targetClaim %d out of range [0, %d) for %s#%d", edgeIdx, cIdx, len(rows), target.Shard, target.Seq)
	}
	if len(target.Data) > 0 {
		claims := protocol.SegmentAtomicClaims(string(target.Data))
		if cIdx >= len(claims) {
			return fmt.Errorf("memory: refinement edge %d targetClaim %d out of range [0, %d) for %s#%d", edgeIdx, cIdx, len(claims), target.Shard, target.Seq)
		}
		if e.TargetClaimHash != "" && !strings.EqualFold(e.TargetClaimHash, claims[cIdx].ClaimHash) {
			return fmt.Errorf("memory: refinement edge %d targetClaimHash mismatch for %s#%d#%d", edgeIdx, target.Shard, target.Seq, cIdx)
		}
		e.TargetClaimHash = claims[cIdx].ClaimHash
	}
	return nil
}

// ResolveSupersedesEdge turns a legacy Supersedes seq pointer into a cryptographically signed RefinementEdge.
func (s *Service) ResolveSupersedesEdge(shard string, supersedesSeq int64) (*core.RefinementEdge, error) {
	if supersedesSeq <= 0 {
		return nil, nil
	}
	target, err := s.db.GetFragment(shard, supersedesSeq)
	if err != nil {
		return nil, fmt.Errorf("memory: supersedes target %s#%d not found: %w", shard, supersedesSeq, err)
	}
	return &core.RefinementEdge{
		TargetShard: target.Shard,
		TargetSeq:   target.Seq,
		TargetHDP:   target.HDP,
		TargetLeaf:  target.Leaf,
		Kind:        core.RefinementSupersedes,
	}, nil
}

func (s *Service) checkAncestorAcyclic(startShard string, startSeq int64) error {
	const (
		unvisited = 0
		visiting  = 1
		visited   = 2
	)
	color := make(map[string]int)
	var dfs func(sh string, sq int64) error
	dfs = func(sh string, sq int64) error {
		key := fmt.Sprintf("%s#%d", sh, sq)
		if color[key] == visiting {
			return fmt.Errorf("memory: refinement DAG cycle detected at %s", key)
		}
		if color[key] == visited {
			return nil
		}
		color[key] = visiting
		if err := s.visitRefinementParents(sh, sq, dfs); err != nil {
			return err
		}
		color[key] = visited
		return nil
	}
	return dfs(startShard, startSeq)
}

func (s *Service) loadFragmentRefines(sh string, sq int64) ([]core.RefinementEdge, error) {
	rec, err := s.db.GetFragment(sh, sq)
	if err != nil {
		return nil, fmt.Errorf("memory: load refinement target %s#%d: %w", sh, sq, err)
	}
	if len(rec.Provenance) == 0 {
		return nil, nil
	}
	prov, pErr := core.ParseProvenance(rec.Provenance)
	if pErr != nil {
		return nil, fmt.Errorf("memory: parse provenance for %s#%d: %w", sh, sq, pErr)
	}
	return prov.Refines, nil
}
func (s *Service) visitRefinementParents(sh string, sq int64, dfs func(string, int64) error) error {
	refines, err := s.loadFragmentRefines(sh, sq)
	if err != nil {
		return err
	}
	for _, e := range refines {
		if e.TargetSeq <= 0 {
			continue
		}
		if err := dfs(firstNonEmptyStr(e.TargetShard, sh), e.TargetSeq); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) anchorHeightMap(shard string) map[int64]int64 {
	m := make(map[int64]int64)
	if anchors, err := s.db.ListAnchors(shard); err == nil {
		for _, a := range anchors {
			if a.BlockHeight > 0 {
				m[a.N] = a.BlockHeight
			}
		}
	}
	return m
}

func visibleAtBlockHeight(r store.FragmentRecord, heights map[int64]int64, maxBlockHeight int64) bool {
	if maxBlockHeight <= 0 {
		return true
	}
	if r.BatchN < 0 {
		return false
	}
	h := heights[r.BatchN]
	return h > 0 && h <= maxBlockHeight
}

func aorgEdgeVisibleAtBlockHeight(e store.AORGEdgeRow, maxBlockHeight int64, heightsByShard map[string]map[int64]int64, svc *Service) bool {
	if maxBlockHeight <= 0 {
		return true
	}
	if e.FromBatchN < 0 {
		return false
	}
	hm, ok := heightsByShard[e.FromShard]
	if !ok {
		hm = svc.anchorHeightMap(e.FromShard)
		heightsByShard[e.FromShard] = hm
	}
	h := hm[e.FromBatchN]
	return h > 0 && h <= maxBlockHeight
}

// CollectSupersededSeqs returns a map targetSeq -> newest superseding seq across intra-shard,
// cross-shard (__revocations__), claim-rollup, and derived AORG ViewSound invalidations.
func (s *Service) CollectSupersededSeqs(shard string) map[int64]int64 {
	return s.CollectSupersededSeqsAtHeight(shard, 0)
}

// CollectSupersededSeqsAtHeight returns targetSeq -> superseding seq restricted to revisions
// anchored at block height <= maxBlockHeight (or all active revisions when maxBlockHeight <= 0),
// indexed directly via SQLite aorg_edges without scanning or CBOR-parsing the entire shard.
const crossShardEdgeSentinel int64 = -1

func (s *Service) CollectSupersededSeqsAtHeight(shard string, maxBlockHeight int64) map[int64]int64 {
	out := make(map[int64]int64)
	if s == nil || s.db == nil {
		return out
	}
	incoming, err := s.db.ListShardAORGIncomingEdgesOpts(shard, maxBlockHeight > 0)
	if err != nil {
		return out
	}
	heightsByShard := make(map[string]map[int64]int64)
	candidateSeqs := make(map[int64]bool)
	for _, e := range incoming {
		if e.ToSeq <= 0 || !aorgEdgeVisibleAtBlockHeight(e, maxBlockHeight, heightsByShard, s) {
			continue
		}
		if core.RefinementKind(e.Kind) == core.RefinementSupersedes && e.ToClaimIdx < 0 {
			supSeq := e.FromSeq
			if e.FromShard != shard || supSeq <= 0 {
				out[e.ToSeq] = crossShardEdgeSentinel
				continue
			}
			if out[e.ToSeq] != crossShardEdgeSentinel && supSeq > out[e.ToSeq] {
				out[e.ToSeq] = supSeq
			}
			continue
		}
		candidateSeqs[e.ToSeq] = true
	}
	if shard != RevocationsShard && !IsSystemShard(shard) {
		if outgoingSeqs, oErr := s.db.ListShardAORGOutgoingSeqs(shard); oErr == nil {
			for _, sq := range outgoingSeqs {
				if out[sq] == 0 {
					candidateSeqs[sq] = true
				}
			}
		}
		s.collectAORGViewSoundForCandidates(shard, candidateSeqs, maxBlockHeight, heightsByShard, out)
	}
	return out
}

func parseSameShardSupersederSeq(shard, supersededBy string) int64 {
	pfx := shard + "#"
	if !strings.HasPrefix(supersededBy, pfx) {
		return crossShardEdgeSentinel
	}
	var parsed int64
	if _, err := fmt.Sscanf(strings.TrimPrefix(supersededBy, pfx), "%d", &parsed); err == nil && parsed > 0 {
		return parsed
	}
	return crossShardEdgeSentinel
}

func (s *Service) collectAORGViewSoundForCandidates(
	shard string,
	candidates map[int64]bool,
	maxBlockHeight int64,
	heightsByShard map[string]map[int64]int64,
	out map[int64]int64,
) {
	if len(candidates) == 0 {
		return
	}
	vc := &validityEvalCtx{
		svc:            s,
		maxBlockHeight: maxBlockHeight,
		heightsByShard: heightsByShard,
		memo:           make(map[string]FragmentValidity),
		visiting:       make(map[string]bool),
	}
	for sq := range candidates {
		if out[sq] != 0 {
			continue
		}
		val := vc.eval(shard, sq)
		if val.FragmentSupersededBy != "" {
			out[sq] = parseSameShardSupersederSeq(shard, val.FragmentSupersededBy)
			continue
		}
		if val.FragmentContradicted == "" {
			continue
		}
		// Derived AORG vertices whose premises are contradicted leave CurrentView (AORG.tla ViewSound).
		if parents, pErr := s.db.ListAORGParents(shard, sq); pErr == nil {
			for _, p := range parents {
				if core.RefinementKind(p.Kind) == core.RefinementDerivedFrom {
					out[sq] = 1
					break
				}
			}
		}
	}
}

// CollectContradictedSeqsAtHeight returns targetSeq -> newest active non-superseded contradicting seq
// restricted to fragments anchored at <= maxBlockHeight (or all active fragments when maxBlockHeight <= 0),
// indexed directly via SQLite aorg_edges.
func (s *Service) CollectContradictedSeqsAtHeight(shard string, maxBlockHeight int64) map[int64]int64 {
	out := make(map[int64]int64)
	if s == nil || s.db == nil {
		return out
	}
	incoming, err := s.db.ListShardAORGIncomingEdgesOpts(shard, false)
	if err != nil || len(incoming) == 0 {
		return out
	}
	supByShard := map[string]map[int64]int64{
		shard: s.CollectSupersededSeqsAtHeight(shard, maxBlockHeight),
	}
	heightsByShard := make(map[string]map[int64]int64)
	for _, e := range incoming {
		if core.RefinementKind(e.Kind) != core.RefinementContradicts || e.ToClaimIdx >= 0 || e.ToSeq <= 0 {
			continue
		}
		if !aorgEdgeVisibleAtBlockHeight(e, maxBlockHeight, heightsByShard, s) {
			continue
		}
		fromSup, ok := supByShard[e.FromShard]
		if !ok {
			fromSup = s.CollectSupersededSeqsAtHeight(e.FromShard, maxBlockHeight)
			supByShard[e.FromShard] = fromSup
		}
		if fromSup[e.FromSeq] != 0 {
			continue
		}
		cSeq := e.FromSeq
		if e.FromShard != shard || cSeq <= 0 {
			out[e.ToSeq] = crossShardEdgeSentinel
			continue
		}
		if out[e.ToSeq] != crossShardEdgeSentinel && cSeq > out[e.ToSeq] {
			out[e.ToSeq] = cSeq
		}
	}
	return out
}

// HasUnresolvedContradiction walks (shard, seq) and its transitive ancestor Refines lineage (§15)
// reporting whether (shard, seq) or an inherited premise has an active unresolved RefinementContradicts edge.
func (s *Service) HasUnresolvedContradiction(shard string, seq int64) (bool, string) {
	return s.HasUnresolvedContradictionAtHeight(shard, seq, 0)
}

// HasUnresolvedContradictionAtHeight evaluates §15 ancestor consistency at consensus height maxBlockHeight (0 = tip),
// honoring both fragment-wide and claim-specific AORG premise dependencies across Memories.
func (s *Service) HasUnresolvedContradictionAtHeight(shard string, seq int64, maxBlockHeight int64) (bool, string) {
	val := s.EvaluateFragmentValidityAtHeight(shard, seq, maxBlockHeight)
	if val.FragmentContradicted != "" {
		return true, val.FragmentContradicted
	}
	return false, ""
}

// IsSupersededCryptographically reports whether (shard, seq) has been superseded via either
// a signed Provenance.Refines supersedes edge or the legacy Supersedes column.
func (s *Service) IsSupersededCryptographically(shard string, seq int64) (int64, bool) {
	sup := s.CollectSupersededSeqs(shard)
	if newer, ok := sup[seq]; ok && newer != 0 {
		return newer, true
	}
	return 0, false
}

// Lineage returns the verified ancestor & descendant refinement DAG for (shard, seq).
func (s *Service) Lineage(ctx context.Context, shard string, seq int64) (*LineageReport, error) {
	return s.LineageAuthorized(ctx, shard, seq, ownerPrincipal())
}

type lineageWalker struct {
	svc        *Service
	principal  policy.Principal
	isOp       bool
	maxDepth   int
	supByShard map[string]map[int64]int64
	visitedAnc map[string]bool
	rep        *LineageReport
}

func (w *lineageWalker) getSup(sh string, sq int64) int64 {
	m, ok := w.supByShard[sh]
	if !ok {
		m = w.svc.CollectSupersededSeqs(sh)
		w.supByShard[sh] = m
	}
	return m[sq]
}

func (w *lineageWalker) canRead(r store.FragmentRecord) bool {
	if w.isOp {
		return true
	}
	dec, aErr := w.svc.AuthorizeAction(w.principal, "read", policy.Resource{
		Type:  "Fragment",
		ID:    fmt.Sprintf("%s#%d", r.Shard, r.Seq),
		Level: int64(r.Level),
		Shard: r.Shard,
		Class: r.Class,
	})
	return aErr == nil && dec.Allow
}

func (w *lineageWalker) toNode(r store.FragmentRecord) LineageNode {
	node := LineageNode{
		Shard:          r.Shard,
		Seq:            r.Seq,
		HDP:            r.HDP,
		Leaf:           r.Leaf,
		CommitHash:     r.CommitHash,
		TransitionHash: r.TransitionHash,
		Path:           r.Path,
		AnchorTxID:     r.AnchorTxID,
		Class:          r.Class,
		Level:          r.Level,
		CreatedAt:      r.CreatedAt,
		Forgotten:      r.Forgotten,
		SupersededBy:   w.getSup(r.Shard, r.Seq),
	}
	if len(r.Provenance) > 0 {
		if prov, pErr := core.ParseProvenance(r.Provenance); pErr == nil {
			node.Modality = prov.Modality
			node.Refines = prov.Refines
		}
	}
	// Ensure legacy Supersedes seq links also appear as refinement edges if absent.
	if r.Supersedes > 0 {
		hasSup := false
		for _, e := range node.Refines {
			if e.TargetSeq == r.Supersedes && (e.TargetShard == "" || e.TargetShard == r.Shard) {
				hasSup = true
				break
			}
		}
		if !hasSup {
			node.Refines = append(node.Refines, core.RefinementEdge{
				TargetShard: r.Shard,
				TargetSeq:   r.Supersedes,
				Kind:        core.RefinementSupersedes,
			})
		}
	}
	node.AORGKind = protocol.ClassifyAORGKind(node.Refines)
	return node
}

func (w *lineageWalker) walkAncestors(cur LineageNode, depth int) {
	if w.maxDepth > 0 && depth >= w.maxDepth {
		return
	}
	for _, e := range cur.Refines {
		tShard := e.TargetShard
		if tShard == "" {
			tShard = cur.Shard
		}
		var target store.FragmentRecord
		var gErr error
		switch {
		case e.TargetSeq > 0:
			target, gErr = w.svc.db.GetFragment(tShard, e.TargetSeq)
		case e.TargetHDP != "":
			target, gErr = w.svc.db.GetFragmentByHDP(tShard, strings.ToLower(e.TargetHDP))
		default:
			continue
		}
		if gErr != nil || !w.canRead(target) {
			continue
		}
		verified := (e.TargetHDP == "" || strings.EqualFold(e.TargetHDP, target.HDP)) &&
			(e.TargetLeaf == "" || strings.EqualFold(e.TargetLeaf, target.Leaf))
		w.rep.Edges = append(w.rep.Edges, LineageGraphEdge{
			FromShard:       cur.Shard,
			FromSeq:         cur.Seq,
			SourceClaim:     e.SourceClaim,
			ToShard:         tShard,
			ToSeq:           target.Seq,
			TargetClaim:     e.TargetClaim,
			TargetClaimHash: e.TargetClaimHash,
			Kind:            e.Kind,
			Reason:          e.Reason,
			TargetHDP:       e.TargetHDP,
			TargetLeaf:      e.TargetLeaf,
			Verified:        verified,
		})
		key := fmt.Sprintf("%s#%d", target.Shard, target.Seq)
		if w.visitedAnc[key] {
			continue
		}
		w.visitedAnc[key] = true
		tNode := w.toNode(target)
		w.rep.Ancestors = append(w.rep.Ancestors, tNode)
		w.walkAncestors(tNode, depth+1)
	}
}

func (w *lineageWalker) collectDescendants(_ string, rootRec store.FragmentRecord) {
	type coord struct {
		shard string
		seq   int64
		hdp   string
		leaf  string
		depth int
	}
	rootKey := fmt.Sprintf("%s#%d", rootRec.Shard, rootRec.Seq)
	descSet := map[string]bool{rootKey: true}
	edgeSeen := make(map[string]bool)
	queue := []coord{{shard: rootRec.Shard, seq: rootRec.Seq, hdp: rootRec.HDP, leaf: rootRec.Leaf, depth: 0}}

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if w.maxDepth > 0 && cur.depth >= w.maxDepth {
			continue
		}
		children, err := w.svc.db.ListAORGChildren(cur.shard, cur.seq, cur.hdp)
		if err != nil {
			continue
		}
		for _, ch := range children {
			if IsSystemShard(ch.FromShard) {
				continue
			}
			f, fErr := w.svc.db.GetFragment(ch.FromShard, ch.FromSeq)
			if fErr != nil || !w.canRead(f) {
				continue
			}
			var srcClaim, tgtClaim *int
			if ch.FromClaimIdx >= 0 {
				srcClaim = new(ch.FromClaimIdx)
			}
			if ch.ToClaimIdx >= 0 {
				tgtClaim = new(ch.ToClaimIdx)
			}
			eKey := fmt.Sprintf("%s#%d#%d->%s#%d#%d|%s", ch.FromShard, ch.FromSeq, ch.FromClaimIdx, cur.shard, cur.seq, ch.ToClaimIdx, ch.Kind)
			if !edgeSeen[eKey] {
				edgeSeen[eKey] = true
				verified := (ch.TargetHDP == "" || strings.EqualFold(ch.TargetHDP, cur.hdp)) &&
					(ch.TargetLeaf == "" || strings.EqualFold(ch.TargetLeaf, cur.leaf) || strings.HasPrefix(ch.TargetLeaf, "seq:"))
				w.rep.Edges = append(w.rep.Edges, LineageGraphEdge{
					FromShard:       ch.FromShard,
					FromSeq:         ch.FromSeq,
					SourceClaim:     srcClaim,
					ToShard:         cur.shard,
					ToSeq:           cur.seq,
					TargetClaim:     tgtClaim,
					TargetClaimHash: ch.TargetClaimHash,
					Kind:            core.RefinementKind(ch.Kind),
					Reason:          ch.Reason,
					TargetHDP:       ch.TargetHDP,
					TargetLeaf:      ch.TargetLeaf,
					Verified:        verified,
				})
			}
			fKey := fmt.Sprintf("%s#%d", f.Shard, f.Seq)
			if !descSet[fKey] {
				descSet[fKey] = true
				w.rep.Descendants = append(w.rep.Descendants, w.toNode(f))
				queue = append(queue, coord{shard: f.Shard, seq: f.Seq, hdp: f.HDP, leaf: f.Leaf, depth: cur.depth + 1})
			}
		}
	}
}

// LineageAuthorized enforces Cedar read authorization and returns the verified cryptographic
// Knowledge DAG rooted at (shard, seq).
func (s *Service) LineageAuthorized(ctx context.Context, shard string, seq int64, principal policy.Principal) (*LineageReport, error) {
	return s.LineageAuthorizedWithDepth(ctx, shard, seq, 0, principal)
}

// LineageAuthorizedWithDepth returns the depth-bounded AORG subgraph G_i^k (Paper §11) up to maxDepth hops
// (unbounded when maxDepth <= 0), filtered strictly by principal read clearance.
func (s *Service) LineageAuthorizedWithDepth(_ context.Context, shard string, seq int64, maxDepth int, principal policy.Principal) (*LineageReport, error) {
	isOp := isOperatorPrincipal(principal)
	if err := ValidateShardName(shard, isOp); err != nil {
		return nil, err
	}
	if principal.ID == "" {
		principal = ownerPrincipal()
	}
	rootRec, err := s.db.GetFragment(shard, seq)
	if err != nil {
		return nil, err
	}
	w := &lineageWalker{
		svc:        s,
		principal:  principal,
		isOp:       isOp,
		maxDepth:   maxDepth,
		supByShard: map[string]map[int64]int64{shard: s.CollectSupersededSeqs(shard)},
		visitedAnc: map[string]bool{fmt.Sprintf("%s#%d", rootRec.Shard, rootRec.Seq): true},
		rep:        &LineageReport{},
	}
	if !w.canRead(rootRec) {
		return nil, fmt.Errorf("memory: cedar policy denied lineage read on %s#%d", rootRec.Shard, rootRec.Seq)
	}
	rootNode := w.toNode(rootRec)
	w.rep.Root = rootNode
	w.walkAncestors(rootNode, 0)
	w.collectDescendants(shard, rootRec)
	return w.rep, nil
}

// LineageWithTextAuthorized returns LineageAuthorized enriched with decrypted plaintext snippets
// and BSV anchor settlement status for each readable node when includeText is true.
func (s *Service) LineageWithTextAuthorized(
	ctx context.Context,
	shard string,
	seq int64,
	principal policy.Principal,
	includeText bool,
) (*LineageReport, error) {
	rep, err := s.LineageAuthorized(ctx, shard, seq, principal)
	if err != nil || rep == nil {
		return rep, err
	}
	if rep == nil {
		return nil, nil
	}
	if principal.ID == "" {
		principal = ownerPrincipal()
	}
	settledByBatch := make(map[string]map[int64]bool)
	openOpts := openPlaintextOpts{
		principal: principal,
		callerPub: s.port.IdentityPubHex(),
	}
	enrich := func(n *LineageNode) {
		if n == nil {
			return
		}
		f, fErr := s.db.GetFragment(n.Shard, n.Seq)
		if fErr != nil {
			return
		}
		if f.AnchorTxID != "" && n.AnchorTxID == "" {
			n.AnchorTxID = f.AnchorTxID
		}
		if f.BatchN >= 0 {
			bm, ok := settledByBatch[n.Shard]
			if !ok {
				bm = make(map[int64]bool)
				if anchors, aErr := s.db.ListAnchorSummaries(n.Shard); aErr == nil {
					for _, a := range anchors {
						bm[a.N] = a.Settled
					}
				}
				settledByBatch[n.Shard] = bm
			}
			n.Settled = bm[f.BatchN]
		}
		if includeText && !f.Forgotten {
			if pt, ok := s.openFragmentPlaintext(ctx, f, openOpts); ok {
				n.Snippet = strings.TrimSpace(string(pt))
			}
		}
	}
	enrich(&rep.Root)
	for i := range rep.Ancestors {
		enrich(&rep.Ancestors[i])
	}
	for i := range rep.Descendants {
		enrich(&rep.Descendants[i])
	}
	return rep, nil
}
