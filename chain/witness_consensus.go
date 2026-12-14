package chain

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/lightwebinc/bcommon/headers"
	"golang.org/x/sync/errgroup"
	"github.com/lightwebinc/shard-common/pow"
)

func (t *WitnessedTracker) isNativeOnly() bool {
	return len(t.witnesses) == 1 && t.witnesses[0].Kind == headers.Native
}

func (t *WitnessedTracker) isNearTip(height uint32) bool {
	t.mu.RLock()
	tip := t.cachedTip
	t.mu.RUnlock()
	return tip == 0 || height+t.reorgWindow >= tip
}

func (t *WitnessedTracker) getCachedHeader(height uint32) (cachedHeader, bool) {
	t.mu.RLock()
	hit, ok := t.cache[height]
	tip := t.cachedTip
	t.mu.RUnlock()
	if !ok {
		return cachedHeader{}, false
	}
	ttl := t.nearTipTTL
	if tip > 0 && height+t.reorgWindow < tip {
		ttl = defaultDeepHeaderTTL
	}
	if time.Since(hit.fetchedAt) >= ttl {
		return cachedHeader{}, false
	}
	return hit, true
}

func (t *WitnessedTracker) getCachedHeaderAnyAge(height uint32) (cachedHeader, bool) {
	t.mu.RLock()
	hit, ok := t.cache[height]
	t.mu.RUnlock()
	return hit, ok
}

func (t *WitnessedTracker) putCachedHeaders(entries []cachedHeader) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.cache)+len(entries) > maxHeaderCacheSize {
		// Evict oldest deep entries while preserving the recent window.
		cutoff := uint32(0)
		if t.cachedTip > t.reorgWindow*2 {
			cutoff = t.cachedTip - t.reorgWindow*2
		}
		for h := range t.cache {
			if h < cutoff {
				delete(t.cache, h)
				if len(t.cache)+len(entries) <= maxHeaderCacheSize/2 {
					break
				}
			}
		}
	}
	for _, e := range entries {
		t.cache[e.hdr.Height] = e
	}
}

// fetchAndLinkHeader fetches height from quorum witnesses AND verifies contiguous Prev-hash linkage
// plus cumulative PoW work across [max(0, height-linkWindow+1) .. height].
// Returns (header, reorgHandled, error). Any cache divergence against the freshly verified window
// triggers handleReorg BEFORE putCachedHeaders so multi-block reorgs find the earliest forkHeight.
func (t *WitnessedTracker) fetchAndLinkHeader(ctx context.Context, height uint32, useCache bool) (cachedHeader, bool, error) {
	start := uint32(0)
	if t.linkWindow > 1 && height >= t.linkWindow-1 {
		start = height - (t.linkWindow - 1)
	}
	winLen := int(height-start) + 1
	type slotRes struct {
		entry   cachedHeader
		fetched bool
	}
	slots := make([]slotRes, winLen)

	// Resolve all uncached heights in the linkWindow concurrently (6x RTT -> 1x RTT on cold heights)
	// while preserving strict sequential Prev-hash linkage and cumulative PoW validation below.
	g, wCtx := errgroup.WithContext(ctx)
	for i := range winLen {
		h := start + uint32(i)
		allowCache := useCache && h < height
		if allowCache {
			if entry, ok := t.getCachedHeader(h); ok {
				slots[i] = slotRes{entry: entry, fetched: false}
				continue
			}
		}
		idx, wantH := i, h
		g.Go(func() error {
			entry, err := t.fetchConsensusHeader(wCtx, wantH)
			if err != nil {
				return err
			}
			slots[idx] = slotRes{entry: entry, fetched: true}
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return cachedHeader{}, false, err
	}

	window := make([]cachedHeader, 0, winLen)
	var toStore []cachedHeader
	cumWork := new(big.Int)

	for i := range winLen {
		h := start + uint32(i)
		entry := slots[i].entry
		if slots[i].fetched {
			toStore = append(toStore, entry)
		}
		if len(window) > 0 && entry.hdr.Prev != window[len(window)-1].hdr.Hash {
			// If prev came from cache, re-fetch the entire window uncached so multi-block
			// reorgs are verified end-to-end and reported at the earliest forkHeight.
			if useCache {
				return t.fetchAndLinkHeader(ctx, height, false)
			}
			prev := window[len(window)-1]
			return cachedHeader{}, false, fmt.Errorf("%w: broken Prev hash link at height %d (prev=%s, header[%d]=%s)",
				headers.ErrProofOfWork, h, entry.hdr.Prev, h-1, prev.hdr.Hash)
		}
		cumWork.Add(cumWork, entry.work)
		window = append(window, entry)
	}

	if err := t.checkWindowWorkFloor(start, height, len(window), cumWork); err != nil {
		return cachedHeader{}, false, err
	}

	// Detect any divergence between freshly fetched headers and existing cache BEFORE overwriting
	// t.cache, so handleReorg walks backward cleanly from the lowest diverged height and collects
	// every orphaned block hash.
	targetEntry := window[len(window)-1]
	reorgHandled := t.detectWindowReorg(ctx, height, toStore, targetEntry)
	t.putCachedHeaders(toStore)
	t.persistDeepHeadersIfNeeded(toStore)
	return targetEntry, reorgHandled, nil
}

func (t *WitnessedTracker) checkWindowWorkFloor(start, height uint32, count int, cumWork *big.Int) error {
	if t.minDifficulty <= 0 || count == 0 {
		return nil
	}
	minOne := workForTarget(floorTargetForDiff(t.minDifficulty))
	minTotal := new(big.Int).Mul(minOne, big.NewInt(int64(count)))
	if cumWork.Cmp(minTotal) < 0 {
		return fmt.Errorf("%w: linked window [%d..%d] cumulative work below network floor",
			headers.ErrProofOfWork, start, height)
	}
	return nil
}

func (t *WitnessedTracker) detectWindowReorg(ctx context.Context, height uint32, toStore []cachedHeader, targetEntry cachedHeader) bool {
	for _, e := range toStore {
		if old, ok := t.getCachedHeaderAnyAge(e.hdr.Height); ok && old.hdr.Hash != e.hdr.Hash {
			t.handleReorg(ctx, e.hdr.Height, e)
			return true
		}
	}
	if nextEntry, ok := t.getCachedHeaderAnyAge(height + 1); ok && nextEntry.hdr.Prev != targetEntry.hdr.Hash {
		t.handleReorg(ctx, height, targetEntry)
		return true
	}
	return false
}

type witnessHeaderRes struct {
	entry cachedHeader
	err   error
}

type headerVoteBucket struct {
	entry cachedHeader
	count int
}

func (t *WitnessedTracker) queryWitnessHeader(ctx context.Context, witness NamedWitness, height uint32) witnessHeaderRes {
	var hdr *headers.Header
	var src string
	var err error
	if ps, ok := witness.Source.(HeaderProvenanceSource); ok {
		hdr, src, err = ps.HeaderAtWithSource(ctx, height)
	} else {
		hdr, err = witness.Source.HeaderAt(ctx, height)
	}
	if err != nil {
		return witnessHeaderRes{err: fmt.Errorf("%s: %w", witness.Name, err)}
	}
	if hdr == nil {
		return witnessHeaderRes{err: fmt.Errorf("%s: %w", witness.Name, headers.ErrUnknownHeight)}
	}
	raw, work, pErr := verifyHeaderLocalPoW(hdr, height, t.minDifficulty)
	if pErr != nil {
		return witnessHeaderRes{err: fmt.Errorf("%s: %w", witness.Name, pErr)}
	}
	if src != "lane" && src != "anchor" {
		if witness.SovereignLane {
			src = "lane"
		} else {
			src = "anchor"
		}
	}
	if src == "lane" {
		t.laneHits.Add(1)
	} else {
		t.anchorHits.Add(1)
	}
	return witnessHeaderRes{
		entry: cachedHeader{
			hdr:       *hdr,
			raw:       raw,
			work:      work,
			source:    src,
			fetchedAt: time.Now(),
		},
	}
}

func (t *WitnessedTracker) fetchConsensusHeader(ctx context.Context, height uint32) (cachedHeader, error) {
	qCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	resCh := make(chan witnessHeaderRes, len(t.witnesses))
	for _, w := range t.witnesses {
		go func(witness NamedWitness) {
			resCh <- t.queryWitnessHeader(qCtx, witness, height)
		}(w)
	}

	byRaw := make(map[[80]byte]*headerVoteBucket, len(t.witnesses))
	var best *headerVoteBucket
	unknownCount := 0
	var errs []error
	for received := 0; received < len(t.witnesses); received++ {
		r := <-resCh
		if r.err != nil {
			errs = append(errs, r.err)
			if errors.Is(r.err, headers.ErrUnknownHeight) {
				unknownCount++
			}
			if unknownCount >= t.quorum {
				cancel()
				return cachedHeader{}, fmt.Errorf("%w: height %d", headers.ErrUnknownHeight, height)
			}
		} else {
			best = recordHeaderVote(byRaw, best, r.entry)
			if best.count >= t.quorum {
				cancel()
				return best.entry, nil
			}
		}
		if consensusImpossible(best, unknownCount, len(t.witnesses)-received-1, t.quorum) {
			cancel()
			break
		}
	}

	if best != nil && best.count >= t.quorum {
		return best.entry, nil
	}
	if len(byRaw) > 1 {
		return cachedHeader{}, fmt.Errorf("%w: height %d had %d conflicting headers across witnesses", ErrHeaderDisagreement, height, len(byRaw))
	}
	if unknownCount >= t.quorum {
		return cachedHeader{}, fmt.Errorf("%w: height %d", headers.ErrUnknownHeight, height)
	}
	return cachedHeader{}, fmt.Errorf("%w: height %d (%w)", ErrHeaderQuorumUnavailable, height, errors.Join(errs...))
}

func recordHeaderVote(byRaw map[[80]byte]*headerVoteBucket, best *headerVoteBucket, entry cachedHeader) *headerVoteBucket {
	b := byRaw[entry.raw]
	if b == nil {
		b = &headerVoteBucket{entry: entry}
		byRaw[entry.raw] = b
	} else if entry.source == "lane" {
		b.entry.source = "lane"
	}
	b.count++
	if best == nil || b.count > best.count {
		return b
	}
	return best
}

func consensusImpossible(best *headerVoteBucket, unknownCount, remaining, quorum int) bool {
	bestCount := 0
	if best != nil {
		bestCount = best.count
	}
	return bestCount+remaining < quorum && unknownCount+remaining < quorum
}

func (t *WitnessedTracker) handleReorg(ctx context.Context, observedHeight uint32, fresh cachedHeader) {
	forkHeight := observedHeight
	// Walk backward across cached headers to find the earliest height where cached hash diverges.
	for h := observedHeight; h > 0 && observedHeight-h < t.reorgWindow; h-- {
		prevCached, ok := t.getCachedHeaderAnyAge(h - 1)
		if !ok {
			break
		}
		if prevCached.hdr.Hash == fresh.hdr.Prev {
			break
		}
		fPrev, err := t.fetchConsensusHeader(ctx, h-1)
		if err != nil {
			break
		}
		if fPrev.hdr.Hash == prevCached.hdr.Hash {
			break
		}
		forkHeight = h - 1
		fresh = fPrev
	}

	var orphaned []string
	t.mu.Lock()
	for h, entry := range t.cache {
		if h >= forkHeight {
			orphaned = append(orphaned, entry.hdr.Hash.String())
			delete(t.cache, h)
		}
	}
	t.cache[fresh.hdr.Height] = fresh
	t.cachedTipAt = time.Time{} // force fresh tip on next CurrentHeight
	t.mu.Unlock()

	sort.Strings(orphaned)
	t.reorgMu.RLock()
	hooks := append([]ReorgHandler(nil), t.reorgHooks...)
	t.reorgMu.RUnlock()
	for _, fn := range hooks {
		fn(forkHeight, orphaned)
	}
}

// verifyHeaderLocalPoW independently re-verifies 80-byte double-SHA-256, target bounds,
// header self-PoW, and network difficulty floor, returning raw 80 bytes and exact block work.
func verifyHeaderLocalPoW(h *headers.Header, wantHeight uint32, minDifficulty float64) ([80]byte, *big.Int, error) {
	var raw [80]byte
	if h == nil {
		return raw, nil, fmt.Errorf("%w: nil header", headers.ErrProofOfWork)
	}
	if h.Height != wantHeight {
		return raw, nil, fmt.Errorf("%w: wanted height %d, got %d", headers.ErrProofOfWork, wantHeight, h.Height)
	}
	binary.LittleEndian.PutUint32(raw[0:4], h.Version)
	copy(raw[4:36], h.Prev[:])
	copy(raw[36:68], h.MerkleRoot[:])
	binary.LittleEndian.PutUint32(raw[68:72], h.Time)
	binary.LittleEndian.PutUint32(raw[72:76], h.Bits)
	binary.LittleEndian.PutUint32(raw[76:80], h.Nonce)

	gotHash := chainhash.Hash(pow.HeaderHash(raw[:]))
	if gotHash != h.Hash {
		return raw, nil, fmt.Errorf("%w: height %d hash mismatch (computed %s, claimed %s)", headers.ErrProofOfWork, wantHeight, gotHash, h.Hash)
	}
	target := pow.CompactToTarget(h.Bits)
	if target == nil || target.Sign() <= 0 {
		return raw, nil, fmt.Errorf("%w: height %d invalid compact bits %08x", headers.ErrProofOfWork, wantHeight, h.Bits)
	}
	var floor *big.Int
	if minDifficulty > 0 {
		floor = floorTargetForDiff(minDifficulty)
		if target.Cmp(floor) > 0 {
			return raw, nil, fmt.Errorf("%w: height %d bits %08x below network difficulty floor %.1f", headers.ErrProofOfWork, wantHeight, h.Bits, minDifficulty)
		}
	}
	if !pow.CheckHeader(raw[:], floor) {
		return raw, nil, fmt.Errorf("%w: height %d hash exceeds target", headers.ErrProofOfWork, wantHeight)
	}
	return raw, workForTarget(target), nil
}

var (
	diff1Target = pow.CompactToTarget(0x1d00ffff)
	twoPow256   = new(big.Int).Lsh(big.NewInt(1), 256)
)

func floorTargetForDiff(minDifficulty float64) *big.Int {
	f := new(big.Float).SetInt(diff1Target)
	f.Quo(f, big.NewFloat(minDifficulty))
	t, _ := f.Int(nil)
	return t
}

func workForTarget(target *big.Int) *big.Int {
	if target == nil || target.Sign() <= 0 {
		return big.NewInt(0)
	}
	denom := new(big.Int).Add(target, big.NewInt(1))
	return new(big.Int).Div(twoPow256, denom)
}
