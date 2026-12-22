package memengine

import (
	"context"
	"sync"
	"time"
)

// StartBackgroundAnchoring launches a lightweight debounced background worker that periodically
// flushes dirty (unanchored) user shards via AnchorShard and skips any shard currently held by
// anchorHoldCheck (e.g. inside the 5-minute Undo grace window). Returns a stop function that
// cancels and awaits clean exit before closing DB/wallet.
func (s *Service) StartBackgroundAnchoring(parentCtx context.Context, interval time.Duration) func() {
	if s == nil || s.db == nil || s.port == nil {
		return func() {}
	}
	if interval <= 0 {
		interval = 20 * time.Second
	}
	ctx, cancel := context.WithCancel(parentCtx)
	dirty := make(map[string]struct{})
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
					if err != nil {
						// Re-queue transient anchor failures for the next tick.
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
