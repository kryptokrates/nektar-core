package memengine

import (
	"context"
	"sync"
	"time"

	"github.com/kryptokrates/nektar-core/core"
)

func (s *Service) isOffline() bool {
	if s == nil || s.port == nil {
		return core.IsOfflineEnv()
	}
	if s.port.Network() == "memory" {
		return false
	}
	return core.IsOfflineMode(s.port.DataDir())
}

func (s *Service) hasUnanchoredUserFragments(shard string) bool {
	if s == nil || s.db == nil || shard == "" || IsSystemShard(shard) {
		return false
	}
	unanchored, err := s.db.ListUnanchored(shard)
	if err == nil && len(unanchored) > 0 {
		return true
	}
	if paList, pErr := s.db.ListPendingAnchors(); pErr == nil {
		for _, pa := range paList {
			if pa.Shard == shard {
				return true
			}
		}
	}
	return false
}

// StartBackgroundAnchoring launches a lightweight debounced background worker that periodically
// flushes dirty (unanchored) user shards via AnchorShard and skips any shard currently held by
// anchorHoldCheck (e.g. inside the 5-minute Undo grace window), keeping held shards queued until
// the grace window expires. Returns a stop function that cancels and awaits clean exit.
func (s *Service) StartBackgroundAnchoring(parentCtx context.Context, interval time.Duration) func() {
	if s == nil || s.db == nil || s.port == nil || s.isOffline() {
		return func() {}
	}
	if interval <= 0 {
		interval = 20 * time.Second
	}
	ctx, cancel := context.WithCancel(parentCtx)
	dirty := make(map[string]struct{})
	if shards, err := s.db.ListShards(); err == nil {
		for _, sh := range shards {
			if !IsSystemShard(sh) && s.hasUnanchoredUserFragments(sh) {
				dirty[sh] = struct{}{}
			}
		}
	}
	var mu sync.Mutex
	s.SetOnRemember(func(shard string) {
		if shard == "" || IsSystemShard(shard) {
			return
		}
		mu.Lock()
		dirty[shard] = struct{}{}
		mu.Unlock()
	})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if s.isOffline() {
					continue
				}
				mu.Lock()
				if len(dirty) == 0 {
					mu.Unlock()
					continue
				}
				batch := make([]string, 0, len(dirty))
				for sh := range dirty {
					batch = append(batch, sh)
				}
				clear(dirty)
				mu.Unlock()

				for _, sh := range batch {
					if ctx.Err() != nil {
						return
					}
					aCtx, aCancel := context.WithTimeout(ctx, 30*time.Second)
					_, err := s.AnchorShard(aCtx, sh)
					aCancel()
					if err != nil || s.hasUnanchoredUserFragments(sh) {
						// Re-queue transient anchor failures and notes still inside the 5-minute Undo grace window.
						mu.Lock()
						dirty[sh] = struct{}{}
						mu.Unlock()
					}
				}
			}
		}
	}()
	return func() {
		cancel()
		wg.Wait()
	}
}
