package memengine

import (
	"context"
	"runtime"

	"github.com/sourcegraph/conc/pool"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/store"

	"github.com/kryptokrates/nektar-core/protocol"
)

type preparedRememberItem struct {
	in              RememberInput
	branch          string
	normPath        string
	deltaHash       string
	resolvedRefines []core.RefinementEdge
	txParams        rememberTxParams
}

func (s *Service) prepareRememberItem(ctx context.Context, in RememberInput) (*preparedRememberItem, error) {
	if err := s.expandRememberAORGInputs(ctx, &in); err != nil {
		return nil, err
	}
	branch, normPath, err := s.validateAndAuthorizeRemember(&in)
	if err != nil {
		return nil, err
	}
	deltaHash := s.maybeAttachPathDelta(ctx, &in, normPath)
	resolvedRefines, err := s.resolveRememberRefinements(in)
	if err != nil {
		return nil, err
	}
	if err := s.enforcePremiseLevelFloor(&in, resolvedRefines); err != nil {
		return nil, err
	}
	txParams, err := s.buildRememberTxParams(ctx, in, branch, normPath, resolvedRefines)
	if err != nil {
		return nil, err
	}
	return &preparedRememberItem{
		in:              in,
		branch:          branch,
		normPath:        normPath,
		deltaHash:       deltaHash,
		resolvedRefines: resolvedRefines,
		txParams:        txParams,
	}, nil
}

func (s *Service) finalizeRememberOutcome(ctx context.Context, prep *preparedRememberItem, out rememberTxOutcome, skipAnchor, _ bool) (*RememberResult, error) {
	in := prep.in
	var impacted []string
	if !out.dedup {
		if h := s.currentHooks(); h.AfterRemember != nil {
			h.AfterRemember(ctx, out.stored, prep.txParams.data)
		}
		impacted = s.notifyRememberCommitAndSupersessions(ctx, in, out.stored, prep.resolvedRefines, prep.txParams.now)
	}

	anchorTxID, aErr := s.maybeAnchorOrNotifyRemember(ctx, in, out.dedup, skipAnchor)
	if aErr != nil {
		return nil, aErr
	}

	return &RememberResult{
		Shard:            out.stored.Shard,
		Branch:           prep.branch,
		Path:             out.finalPath,
		Seq:              out.stored.Seq,
		AORGKind:         protocol.ClassifyAORGKind(prep.resolvedRefines),
		Claims:           attachShardSeqEvidenceRefs(out.stored.Shard, out.stored.Seq, prep.txParams.claims),
		HDP:              out.stored.HDP,
		Leaf:             out.stored.Leaf,
		MPERoot:          out.stored.MPERoot,
		CommitHash:       out.commitHash,
		TreeHash:         out.treeHash,
		TransitionHash:   out.transitionHash,
		DeltaPatchHash:   prep.deltaHash,
		StateQ:           out.stateQHex,
		ChirpURL:         out.stored.ChirpURL,
		Encrypted:        out.stored.BorgGroup != "" || out.stored.LatticeEpoch > 0,
		Public:           out.stored.Public,
		Distilled:        out.stored.Distilled,
		LatticeEpoch:     out.stored.LatticeEpoch,
		BorgGroup:        out.stored.BorgGroup,
		BorgEpoch:        out.stored.BorgEpoch,
		Refines:          prep.resolvedRefines,
		Dedup:            out.dedup,
		AnchorTxID:       anchorTxID,
		ImpactedReceipts: impacted,
	}, nil
}

// RememberBatch prepares multiple fragments in parallel across CPU cores via sourcegraph/conc
// (scrubbing, NLP claim extraction, MPE Merkle trees, CLKA AEAD encryption) and commits them in
// one atomic SQLite RunRepoTx per target Memory.
func (s *Service) RememberBatch(ctx context.Context, inputs []RememberInput) ([]*RememberResult, error) {
	if len(inputs) == 0 {
		return nil, nil
	}
	if len(inputs) == 1 {
		res, err := s.Remember(ctx, inputs[0])
		if err != nil {
			return nil, err
		}
		return []*RememberResult{res}, nil
	}

	workers := max(2, runtime.GOMAXPROCS(0))
	prepPool := pool.NewWithResults[*preparedRememberItem]().WithContext(ctx).WithCancelOnError().WithMaxGoroutines(workers)
	for i := range inputs {
		inCopy := inputs[i]
		prepPool.Go(func(pCtx context.Context) (*preparedRememberItem, error) {
			return s.prepareRememberItem(pCtx, inCopy)
		})
	}
	prepared, err := prepPool.Wait()
	if err != nil {
		return nil, err
	}

	return s.commitPreparedBatchByShard(ctx, prepared)
}

func (s *Service) maybeAnchorOrNotifyRemember(ctx context.Context, in RememberInput, dedup, skipAnchor bool) (string, error) {
	if skipAnchor {
		return "", nil
	}
	if !in.AutoAnchor {
		if !dedup {
			s.notifyRemember(in.Shard)
		}
		return "", nil
	}
	a, err := s.AnchorShard(ctx, in.Shard)
	if err != nil || a == nil {
		return "", err
	}
	return a.TxID, nil
}

type indexedPreparedRemember struct {
	idx  int
	prep *preparedRememberItem
}

func (s *Service) commitPreparedBatchByShard(ctx context.Context, prepared []*preparedRememberItem) ([]*RememberResult, error) {
	var shardOrder []string
	byShard := make(map[string][]indexedPreparedRemember)
	for i, p := range prepared {
		sh := p.in.Shard
		if _, seen := byShard[sh]; !seen {
			shardOrder = append(shardOrder, sh)
		}
		byShard[sh] = append(byShard[sh], indexedPreparedRemember{idx: i, prep: p})
	}

	results := make([]*RememberResult, len(prepared))
	for _, sh := range shardOrder {
		if err := s.commitOnePreparedShardGroup(ctx, sh, byShard[sh], results); err != nil {
			return nil, err
		}
	}
	return results, nil
}

func (s *Service) commitOnePreparedShardGroup(ctx context.Context, sh string, group []indexedPreparedRemember, results []*RememberResult) error {
	outcomes := make([]rememberTxOutcome, len(group))
	unlock := s.lockShard(sh)
	txErr := s.db.RunRepoTx(func(rtx *store.RepoTx) error {
		for i, g := range group {
			out, pErr := s.persistRememberTx(ctx, rtx, g.prep.txParams)
			if pErr != nil {
				return pErr
			}
			outcomes[i] = out
		}
		return nil
	})
	unlock()
	if txErr != nil {
		return txErr
	}

	wantAnchor := false
	wroteAny := false
	for i, g := range group {
		wantAnchor = wantAnchor || g.prep.in.AutoAnchor
		if !outcomes[i].dedup {
			wroteAny = true
		}
		res, fErr := s.finalizeRememberOutcome(ctx, g.prep, outcomes[i], true, true)
		if fErr != nil {
			return fErr
		}
		results[g.idx] = res
	}
	if !wantAnchor {
		if wroteAny {
			s.notifyRemember(sh)
		}
		return nil
	}
	a, aErr := s.AnchorShard(ctx, sh)
	if aErr != nil || a == nil {
		return aErr
	}
	for _, g := range group {
		results[g.idx].AnchorTxID = a.TxID
	}
	return nil
}

// FlushAsyncWorkers waits for all in-flight asynchronous supersession/cascade hooks to complete,
// returning early only if ctx is cancelled.
func (s *Service) FlushAsyncWorkers(ctx context.Context) error {
	if s == nil {
		return nil
	}
	done := make(chan struct{})
	go func() {
		s.hookWG.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
