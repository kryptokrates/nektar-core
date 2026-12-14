package memengine

import (
	"context"
	"hash/fnv"
	"sync"

	"github.com/kryptokrates/nektar-core/store"
)

const maxCoalescedWritesPerTx = 64

type coalesceTicket struct {
	ctx    context.Context
	shard  string
	params rememberTxParams
	res    rememberTxOutcome
	err    error
	done   chan struct{}
}

type shardCoalesceSlot struct {
	mu       sync.Mutex
	flushing bool
	pending  []*coalesceTicket
}

func (s *Service) shardSlotIndex(shard string) uint32 {
	h := fnv.New32a()
	_, _ = h.Write([]byte(shard))
	return h.Sum32() % uint32(len(s.shardLocks))
}

// coalescePersistRemember executes a prepared fragment commit via leader-follower group commit.
// An idle shard commits with zero artificial sleep delay (0ms), while concurrent writers arriving
// while a transaction is in flight are automatically drained and committed together inside a single
// atomic SQLite RunRepoTx batch.
func (s *Service) coalescePersistRemember(ctx context.Context, shard string, params rememberTxParams) (rememberTxOutcome, error) {
	slot := &s.writeCoalescer[s.shardSlotIndex(shard)]
	ticket := &coalesceTicket{
		ctx:    ctx,
		shard:  shard,
		params: params,
		done:   make(chan struct{}),
	}

	slot.mu.Lock()
	slot.pending = append(slot.pending, ticket)
	becomeLeader := !slot.flushing
	if becomeLeader {
		slot.flushing = true
	}
	slot.mu.Unlock()

	if becomeLeader {
		s.drainCoalesceSlot(slot)
	}

	<-ticket.done
	return ticket.res, ticket.err
}

func (s *Service) drainCoalesceSlot(slot *shardCoalesceSlot) {
	for {
		batch, targetShard := popNextShardBatch(slot)
		if len(batch) == 0 {
			return
		}
		s.executeCoalescedShardBatch(targetShard, batch)
		for _, t := range batch {
			close(t.done)
		}
	}
}

func popNextShardBatch(slot *shardCoalesceSlot) ([]*coalesceTicket, string) {
	slot.mu.Lock()
	defer slot.mu.Unlock()

	if len(slot.pending) == 0 {
		slot.flushing = false
		return nil, ""
	}
	targetShard := slot.pending[0].shard
	batch := make([]*coalesceTicket, 0, min(len(slot.pending), maxCoalescedWritesPerTx))
	rem := slot.pending[:0]
	for _, t := range slot.pending {
		if t.shard == targetShard && len(batch) < maxCoalescedWritesPerTx {
			batch = append(batch, t)
		} else {
			rem = append(rem, t)
		}
	}
	slot.pending = rem
	return batch, targetShard
}

func (s *Service) executeCoalescedShardBatch(shard string, batch []*coalesceTicket) {
	unlockShard := s.lockShard(shard)
	defer unlockShard()

	outcomes := make([]rememberTxOutcome, len(batch))
	txErr := s.db.RunRepoTx(func(rtx *store.RepoTx) error {
		for i, t := range batch {
			if err := t.ctx.Err(); err != nil {
				return err
			}
			out, pErr := s.persistRememberTx(t.ctx, rtx, t.params)
			if pErr != nil {
				return pErr
			}
			outcomes[i] = out
		}
		return nil
	})
	if txErr == nil {
		for i, t := range batch {
			t.res = outcomes[i]
		}
		return
	}
	if len(batch) == 1 {
		batch[0].err = txErr
		return
	}
	// Isolate any single failing ticket so sibling concurrent writers still commit cleanly.
	for _, t := range batch {
		if err := t.ctx.Err(); err != nil {
			t.err = err
			continue
		}
		var singleOut rememberTxOutcome
		singleErr := s.db.RunRepoTx(func(rtx *store.RepoTx) error {
			var pErr error
			singleOut, pErr = s.persistRememberTx(t.ctx, rtx, t.params)
			return pErr
		})
		t.res = singleOut
		t.err = singleErr
	}
}
