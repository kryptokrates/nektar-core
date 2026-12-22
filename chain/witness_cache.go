package chain

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/lightwebinc/bcommon/headers"
)

const (
	diskHeaderCacheMagic   = "NKTHDR01"
	diskHeaderRecordBytes  = 84 // 4-byte BE height + 80-byte raw block header
	maxDiskHeaderCacheRecs = 20_000
)

func decodeRawHeader80(height uint32, raw [80]byte) headers.Header {
	var prev, merkle chainhash.Hash
	copy(prev[:], raw[4:36])
	copy(merkle[:], raw[36:68])
	return headers.Header{
		Height:     height,
		Hash:       chainhash.DoubleHashH(raw[:]),
		Version:    binary.LittleEndian.Uint32(raw[0:4]),
		Prev:       prev,
		MerkleRoot: merkle,
		Time:       binary.LittleEndian.Uint32(raw[68:72]),
		Bits:       binary.LittleEndian.Uint32(raw[72:76]),
		Nonce:      binary.LittleEndian.Uint32(raw[76:80]),
	}
}

// LoadExtraDiskCache reads and locally PoW-verifies deep headers from an additional
// (e.g. host-shared ~/.nektar/<net>/headers-pow-cache.bin) cache without changing diskPath.
// Zero trust is placed in disk contents: every 80-byte header must pass verifyHeaderLocalPoW.
func (t *WitnessedTracker) LoadExtraDiskCache(path string) int {
	if t == nil {
		return 0
	}
	clean := strings.TrimSpace(path)
	if clean == "" {
		return 0
	}
	raw, err := os.ReadFile(clean)
	if err != nil {
		return 0
	}
	return t.loadRawDiskCacheBytes(raw)
}

func (t *WitnessedTracker) loadRawDiskCacheBytes(raw []byte) int {
	if len(raw) < len(diskHeaderCacheMagic) || !bytes.Equal(raw[:len(diskHeaderCacheMagic)], []byte(diskHeaderCacheMagic)) {
		return 0
	}
	body := raw[len(diskHeaderCacheMagic):]
	count := min(len(body)/diskHeaderRecordBytes, maxDiskHeaderCacheRecs)
	now := time.Now()
	loaded := make([]cachedHeader, 0, count)
	for i := range count {
		off := i * diskHeaderRecordBytes
		height := binary.BigEndian.Uint32(body[off : off+4])
		var hdrRaw [80]byte
		copy(hdrRaw[:], body[off+4:off+diskHeaderRecordBytes])
		hdr := decodeRawHeader80(height, hdrRaw)
		verRaw, work, pErr := verifyHeaderLocalPoW(&hdr, height, t.minDifficulty)
		if pErr != nil {
			continue
		}
		loaded = append(loaded, cachedHeader{
			hdr:       hdr,
			raw:       verRaw,
			work:      work,
			fetchedAt: now,
		})
	}
	if len(loaded) > 0 {
		t.putCachedHeaders(loaded)
		var maxH uint32
		for _, ch := range loaded {
			if ch.hdr.Height > maxH {
				maxH = ch.hdr.Height
			}
		}
		t.mu.Lock()
		if t.cachedTip == 0 && maxH > 0 {
			// Preserve maxH as an offline fallback tip without stamping cachedTipAt=now:
			// otherwise CurrentHeight() treats an hours-old disk cache as fresh for tipCacheTTL
			// (30s) and /readyz fails closed with 503 spv_headers_stale on every cold restart.
			t.cachedTip = maxH
		}
		t.mu.Unlock()
	}
	return len(loaded)
}

// AttachDiskCache binds a sovereign PoW-verified on-disk cache of deep immutable headers
// (Paper 008 §4 / Paper 011 Step 11). Every loaded 80-byte header is independently PoW-verified
// via verifyHeaderLocalPoW before entering memory (zero trust in disk contents).
func (t *WitnessedTracker) AttachDiskCache(path string) int {
	if t == nil {
		return 0
	}
	clean := strings.TrimSpace(path)
	if clean == "" {
		return 0
	}
	t.diskMu.Lock()
	t.diskPath = clean
	raw, err := os.ReadFile(clean)
	t.diskMu.Unlock()
	if err != nil {
		return 0
	}
	return t.loadRawDiskCacheBytes(raw)
}

// PersistDeepHeaders atomically flushes verified deep headers (height + reorgWindow < cachedTip)
// to the attached disk cache, merging any valid existing on-disk deep headers from peer processes
// sharing the same cache path and using a PID-scoped temp file for atomic replacement.
func (t *WitnessedTracker) PersistDeepHeaders() error {
	if t == nil {
		return nil
	}
	t.diskMu.Lock()
	defer t.diskMu.Unlock()
	if t.diskPath == "" {
		return nil
	}
	t.mu.RLock()
	tip := t.cachedTip
	if tip <= t.reorgWindow {
		t.mu.RUnlock()
		return nil
	}
	cutoff := tip - t.reorgWindow
	merged := make(map[uint32][80]byte, len(t.cache))
	for h, e := range t.cache {
		if h < cutoff {
			merged[h] = e.raw
		}
	}
	t.mu.RUnlock()
	if len(merged) == 0 {
		return nil
	}
	// Union any valid deep headers written by sibling processes sharing the same disk cache.
	if existing, rErr := os.ReadFile(t.diskPath); rErr == nil &&
		len(existing) >= len(diskHeaderCacheMagic) &&
		bytes.Equal(existing[:len(diskHeaderCacheMagic)], []byte(diskHeaderCacheMagic)) {
		body := existing[len(diskHeaderCacheMagic):]
		count := min(len(body)/diskHeaderRecordBytes, maxDiskHeaderCacheRecs)
		for i := range count {
			off := i * diskHeaderRecordBytes
			h := binary.BigEndian.Uint32(body[off : off+4])
			if h >= cutoff {
				continue
			}
			if _, exists := merged[h]; exists {
				continue
			}
			var hdrRaw [80]byte
			copy(hdrRaw[:], body[off+4:off+diskHeaderRecordBytes])
			hdr := decodeRawHeader80(h, hdrRaw)
			if verRaw, _, pErr := verifyHeaderLocalPoW(&hdr, h, t.minDifficulty); pErr == nil {
				merged[h] = verRaw
			}
		}
	}
	heights := make([]uint32, 0, len(merged))
	for h := range merged {
		heights = append(heights, h)
	}
	slices.Sort(heights)
	if len(heights) > maxDiskHeaderCacheRecs {
		heights = heights[len(heights)-maxDiskHeaderCacheRecs:]
	}
	buf := make([]byte, len(diskHeaderCacheMagic)+len(heights)*diskHeaderRecordBytes)
	copy(buf, diskHeaderCacheMagic)
	for i, h := range heights {
		off := len(diskHeaderCacheMagic) + i*diskHeaderRecordBytes
		binary.BigEndian.PutUint32(buf[off:off+4], h)
		raw := merged[h]
		copy(buf[off+4:off+diskHeaderRecordBytes], raw[:])
	}
	if err := os.MkdirAll(filepath.Dir(t.diskPath), 0o700); err != nil {
		return err
	}
	tmpPath := fmt.Sprintf("%s.tmp.%d.%d", t.diskPath, os.Getpid(), time.Now().UnixNano())
	if err := os.WriteFile(tmpPath, buf, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, t.diskPath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

func (t *WitnessedTracker) persistDeepHeadersIfNeeded(stored []cachedHeader) {
	if t == nil || len(stored) == 0 {
		return
	}
	t.diskMu.Lock()
	hasPath := t.diskPath != ""
	t.diskMu.Unlock()
	if !hasPath {
		return
	}
	t.mu.RLock()
	tip := t.cachedTip
	reorgWin := t.reorgWindow
	t.mu.RUnlock()
	if tip <= reorgWin {
		return
	}
	cutoff := tip - reorgWin
	hasDeep := false
	for _, e := range stored {
		if e.hdr.Height < cutoff {
			hasDeep = true
			break
		}
	}
	if !hasDeep {
		return
	}
	if !t.diskFlushing.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer t.diskFlushing.Store(false)
		if pErr := t.PersistDeepHeaders(); pErr != nil {
			log.Printf("chain: persist deep header cache: %v", pErr)
		}
	}()
}

// LatestCachedTip returns the highest locally cached PoW-verified BSV block height and hash
// without performing network I/O (safe on hot write paths for NotBefore lower time bounds).
func (t *WitnessedTracker) LatestCachedTip() (height uint32, blockHashHex string, ok bool) {
	if t == nil {
		return 0, "", false
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.cachedTip == 0 {
		return 0, "", false
	}
	entry, found := t.cache[t.cachedTip]
	if !found {
		return 0, "", false
	}
	return t.cachedTip, entry.hdr.Hash.String(), true
}

// SeedFromTracker copies PoW-verified 80-byte headers (and fresh tip metadata) from src into t,
// independently re-verifying local PoW on every copied record before inserting into t's cache.
func (t *WitnessedTracker) SeedFromTracker(src *WitnessedTracker) int {
	if t == nil || src == nil || t == src {
		return 0
	}
	src.mu.RLock()
	snap := make([]cachedHeader, 0, len(src.cache))
	for _, e := range src.cache {
		snap = append(snap, e)
	}
	srcTip := src.cachedTip
	srcTipAt := src.cachedTipAt
	src.mu.RUnlock()
	if len(snap) == 0 {
		return 0
	}
	verified := make([]cachedHeader, 0, len(snap))
	for _, e := range snap {
		hdr := e.hdr
		verRaw, work, pErr := verifyHeaderLocalPoW(&hdr, hdr.Height, t.minDifficulty)
		if pErr != nil {
			continue
		}
		verified = append(verified, cachedHeader{
			hdr:       hdr,
			raw:       verRaw,
			work:      work,
			fetchedAt: e.fetchedAt,
		})
	}
	if len(verified) > 0 {
		t.putCachedHeaders(verified)
	}
	if srcTip > 0 && time.Since(srcTipAt) < t.tipCacheTTL {
		t.mu.Lock()
		if srcTip > t.cachedTip {
			t.cachedTip = srcTip
			t.cachedTipAt = srcTipAt
		}
		t.mu.Unlock()
	}
	return len(verified)
}
