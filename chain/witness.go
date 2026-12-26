package chain

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/script/interpreter/scriptflag"
	"github.com/bsv-blockchain/go-sdk/spv"
	"github.com/bsv-blockchain/go-sdk/transaction/chaintracker"
	"github.com/lightwebinc/bcommon/headers"
	"golang.org/x/sync/singleflight"
)

// Default settle depths (confirmations required before irreversible value-final settlement).
const (
	DefaultMainnetSettleDepth = 6
	DefaultTestnetSettleDepth = 2
	DefaultRegtestSettleDepth = 1
	DefaultMemorySettleDepth  = 1

	// TestnetMinDifficulty enforces Bitcoin's consensus minimum difficulty (1.0, bits 0x1d00ffff)
	// on testnet headers so a lying source cannot forge trivial regtest-like targets.
	TestnetMinDifficulty = 1.0

	defaultLinkWindow    = 6
	defaultReorgWindow   = 100
	defaultNearTipTTL    = 30 * time.Second
	defaultDeepHeaderTTL = 24 * time.Hour
	defaultTipCacheTTL   = 30 * time.Second
	defaultTipStaleMax   = 5 * time.Minute
	defaultMaxTipSkew    = 6
	maxHeaderCacheSize   = 20_000
)

var (
	// ErrHeaderDisagreement indicates independent header witnesses returned conflicting valid headers.
	ErrHeaderDisagreement = errors.New("chain: independent header witnesses disagree")
	// ErrHeaderQuorumUnavailable indicates fewer than the required quorum of header witnesses responded.
	ErrHeaderQuorumUnavailable = errors.New("chain: header witness quorum unavailable")
	// ErrCircularHeaderAnchor indicates header witnesses are not independent from proof/settler origins.
	ErrCircularHeaderAnchor = errors.New("chain: header anchor is circular or insufficiently independent")
)

// HeaderWitnessSource is the minimal interface satisfied by *headers.Client and mock test witnesses.
type HeaderWitnessSource interface {
	HeaderAt(ctx context.Context, height uint32) (*headers.Header, error)
	CurrentHeight(ctx context.Context) (uint32, error)
	IsValidRootForHeight(ctx context.Context, root *chainhash.Hash, height uint32) (bool, error)
}

// HeaderProvenanceSource is an optional extension to HeaderWitnessSource that reports
// whether a verified header came from a pushed BRC-135 header lane ("lane") or an HTTP anchor ("anchor")
// per 1BSV Paper 008 §4.
type HeaderProvenanceSource interface {
	HeaderAtWithSource(ctx context.Context, height uint32) (*headers.Header, string, error)
}

// NamedWitness binds an independent HeaderWitnessSource to its canonical origin and label.
type NamedWitness struct {
	Name          string
	Origin        string
	Kind          headers.Kind
	Source        HeaderWitnessSource
	SovereignLane bool // true for co-located loopback BRC-135 overlay-bridge header lane (Paper 008 §4)
}

// ReorgHandler receives fork notifications when a cached block header changes on the witnessed chain.
type ReorgHandler func(forkHeight uint32, orphanedHashes []string)

type cachedHeader struct {
	hdr       headers.Header
	raw       [80]byte
	work      *big.Int
	source    string // "lane" | "anchor" (1BSV Paper 008 §4)
	fetchedAt time.Time
}

// WitnessedTracker is a multi-witness, PoW-checked, Prev-hash-linked, cumulative-work-checked,
// reorg-aware ChainTracker that also implements spv.MedianTimePastProvider and spv.ActivationHeightsProvider.
type WitnessedTracker struct {
	network       string
	witnesses     []NamedWitness
	quorum        int
	minDifficulty float64
	linkWindow    uint32
	reorgWindow   uint32
	nearTipTTL    time.Duration
	tipCacheTTL   time.Duration

	mu          sync.RWMutex
	cache       map[uint32]cachedHeader
	cachedTip   uint32
	cachedTipAt time.Time

	laneHits   atomic.Uint64
	anchorHits atomic.Uint64
	// offlineUntilUnixNano prevents repeated 15s network timeouts on every fragment in airplane mode.
	offlineUntilUnixNano atomic.Int64

	tipSF singleflight.Group
	hdrSF singleflight.Group

	reorgMu    sync.RWMutex
	reorgHooks []ReorgHandler

	diskMu       sync.Mutex
	diskPath     string
	diskFlushing atomic.Bool
}

var (
	_ chaintracker.ChainTracker     = (*WitnessedTracker)(nil)
	_ spv.MedianTimePastProvider    = (*WitnessedTracker)(nil)
	_ spv.ActivationHeightsProvider = (*WitnessedTracker)(nil)
)

// NewWitnessedTrackerFromSpec parses comma-separated header sources, enforces live-network witness
// independence, and builds a WitnessedTracker with local PoW, Prev-linkage, cumulative work, and reorg cache.
func NewWitnessedTrackerFromSpec(network, headerSpec, chainSpec, settleSpec string, httpClient *http.Client) (*WitnessedTracker, error) {
	if err := ValidateHeaderIndependence(network, headerSpec, chainSpec, settleSpec); err != nil {
		return nil, err
	}
	netNorm := normalizeNetworkName(network)
	minDiff := 0.0
	switch netNorm {
	case "main":
		minDiff = headers.MainnetMinDifficulty
	case "testnet":
		minDiff = TestnetMinDifficulty
	}
	parts := splitSpecs(headerSpec)
	witnesses := make([]NamedWitness, 0, len(parts))
	for _, p := range parts {
		trimmed := strings.TrimSpace(p)
		if after, isLane := strings.CutPrefix(trimmed, "lane:"); isLane {
			rawURL := strings.TrimSpace(after)
			orig, oErr := NormalizeSpecOrigin(trimmed)
			if oErr != nil {
				return nil, fmt.Errorf("chain: header source %q: %w", p, oErr)
			}
			cli := NewHeaderAnchorClient(rawURL, httpClient)
			cli.MinDifficulty = minDiff
			cli.IsLane = true
			witnesses = append(witnesses, NamedWitness{
				Name:          trimmed,
				Origin:        orig,
				Kind:          headers.BlockHeadersService,
				Source:        cli,
				SovereignLane: isLoopbackOrigin(orig),
			})
			continue
		}
		if after, ok := strings.CutPrefix(trimmed, "anchor:"); ok {
			rawURL := strings.TrimSpace(after)
			orig, oErr := NormalizeSpecOrigin(trimmed)
			if oErr != nil {
				return nil, fmt.Errorf("chain: header source %q: %w", p, oErr)
			}
			cli := NewHeaderAnchorClient(rawURL, httpClient)
			cli.MinDifficulty = minDiff
			witnesses = append(witnesses, NamedWitness{
				Name:   trimmed,
				Origin: orig,
				Kind:   headers.BlockHeadersService,
				Source: cli,
			})
			continue
		}
		hc, origin, err := ParseHeaderClient(netNorm, trimmed, httpClient)
		if err != nil {
			return nil, err
		}
		witnesses = append(witnesses, NamedWitness{
			Name:   trimmed,
			Origin: origin,
			Kind:   hc.Kind,
			Source: hc,
		})
	}
	return NewWitnessedTracker(netNorm, witnesses)
}

// NewWitnessedTracker constructs a WitnessedTracker over explicit NamedWitness instances.
// Live networks ("main", "testnet") require >=2 distinct-origin non-Native witnesses, OR a single
// co-located loopback BRC-135 SovereignLane witness verified locally against the network PoW floor.
func NewWitnessedTracker(network string, witnesses []NamedWitness) (*WitnessedTracker, error) {
	netNorm := normalizeNetworkName(network)
	if len(witnesses) == 0 {
		return nil, fmt.Errorf("%w: at least one header witness is required", ErrCircularHeaderAnchor)
	}
	seenOrigins := make(map[string]bool, len(witnesses))
	for _, w := range witnesses {
		if w.Source == nil {
			return nil, fmt.Errorf("chain: nil header witness source %q", w.Name)
		}
		if (netNorm == "main" || netNorm == "testnet") && w.Kind == headers.Native {
			return nil, fmt.Errorf("%w: Native header witness %q forbidden on %s", ErrCircularHeaderAnchor, w.Name, netNorm)
		}
		orig := strings.ToLower(strings.TrimSpace(w.Origin))
		if orig == "" {
			orig = strings.ToLower(strings.TrimSpace(w.Name))
		}
		if seenOrigins[orig] {
			return nil, fmt.Errorf("%w: duplicate header witness origin %q", ErrCircularHeaderAnchor, orig)
		}
		seenOrigins[orig] = true
	}
	quorum := 1
	minDiff := 0.0
	switch netNorm {
	case "main", "testnet":
		if len(witnesses) < 2 {
			if len(witnesses) != 1 || !witnesses[0].SovereignLane {
				return nil, fmt.Errorf("%w: live network %q requires >=2 distinct-origin header witnesses (or a loopback BRC-135 lane: source)", ErrCircularHeaderAnchor, netNorm)
			}
			quorum = 1
		} else {
			quorum = max(len(witnesses)/2+1, 2)
		}
		if netNorm == "main" {
			minDiff = headers.MainnetMinDifficulty
		} else {
			minDiff = TestnetMinDifficulty
		}
	default:
		if len(witnesses) >= 2 {
			quorum = len(witnesses)/2 + 1
		}
	}

	return &WitnessedTracker{
		network:       netNorm,
		witnesses:     witnesses,
		quorum:        quorum,
		minDifficulty: minDiff,
		linkWindow:    defaultLinkWindow,
		reorgWindow:   defaultReorgWindow,
		nearTipTTL:    defaultNearTipTTL,
		tipCacheTTL:   defaultTipCacheTTL,
		cache:         make(map[uint32]cachedHeader, 256),
	}, nil
}

// HeaderWithSourceAt returns the verified header, raw 80 bytes, and provenance ("lane" vs "anchor")
// per 1BSV Paper 008 §4 so operators can observe sovereign lane delivery vs anchor fallback.
func (t *WitnessedTracker) HeaderWithSourceAt(ctx context.Context, height uint32) (*headers.Header, []byte, string, error) {
	if t.isNativeOnly() {
		return nil, nil, "anchor", errors.New("chain: regtest Native header source does not provide full 80-byte headers")
	}
	var entry cachedHeader
	if hit, ok := t.getCachedHeader(height); ok {
		entry = hit
	} else {
		var err error
		entry, err = t.fetchAndLinkHeaderShared(ctx, height)
		if err != nil {
			return nil, nil, "", err
		}
	}
	hdr := entry.hdr
	raw := make([]byte, 80)
	copy(raw, entry.raw[:])
	src := entry.source
	if src == "" {
		src = "anchor"
	}
	return &hdr, raw, src, nil
}

// SourceCounts returns cumulative counts of verified headers sourced from a pushed BRC-135 lane vs HTTP anchor.
func (t *WitnessedTracker) SourceCounts() (lane uint64, anchor uint64) {
	if t == nil {
		return 0, 0
	}
	return t.laneHits.Load(), t.anchorHits.Load()
}

// Network returns the normalized network name ("main", "testnet", "regtest", "memory").
func (t *WitnessedTracker) Network() string { return t.network }

// OnReorg registers a callback invoked whenever a header fork/reorg is detected.
func (t *WitnessedTracker) OnReorg(fn ReorgHandler) {
	if fn == nil {
		return
	}
	t.reorgMu.Lock()
	t.reorgHooks = append(t.reorgHooks, fn)
	t.reorgMu.Unlock()
}

// ActivationHeights implements spv.ActivationHeightsProvider so go-sdk/spv.Verify applies
// exact network-specific Genesis/Chronicle script validation flags.
func (t *WitnessedTracker) ActivationHeights() scriptflag.ActivationHeights {
	switch t.network {
	case "main":
		return scriptflag.MainNetActivationHeights
	case "testnet":
		return scriptflag.TestNetActivationHeights
	default:
		return scriptflag.ActivationHeights{}
	}
}

func (t *WitnessedTracker) fetchAndLinkHeaderShared(ctx context.Context, height uint32) (cachedHeader, error) {
	if err := ctx.Err(); err != nil {
		return cachedHeader{}, err
	}
	if until := t.offlineUntilUnixNano.Load(); until > 0 && time.Now().UnixNano() < until {
		return cachedHeader{}, ErrHeaderQuorumUnavailable
	}
	key := strconv.FormatUint(uint64(height), 10)
	ch := t.hdrSF.DoChan(key, func() (any, error) {
		if hit, ok := t.getCachedHeader(height); ok {
			return hit, nil
		}
		// Never shrink the shared singleflight fetch budget to a single caller's short remaining
		// deadline (individual callers already select on <-ctx.Done() below), and only arm the
		// 15s airplane-mode circuit breaker when no online chain tip has ever been observed.
		sfCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer cancel()
		entry, _, err := t.fetchAndLinkHeader(sfCtx, height, true)
		if err != nil && errors.Is(err, ErrHeaderQuorumUnavailable) {
			t.mu.RLock()
			hasTip := t.cachedTip > 0
			t.mu.RUnlock()
			if !hasTip {
				t.offlineUntilUnixNano.Store(time.Now().Add(15 * time.Second).UnixNano())
			}
		} else if err == nil {
			t.offlineUntilUnixNano.Store(0)
		}
		return entry, err
	})
	select {
	case <-ctx.Done():
		return cachedHeader{}, ctx.Err()
	case res := <-ch:
		if res.Err != nil {
			return cachedHeader{}, res.Err
		}
		return res.Val.(cachedHeader), nil
	}
}

// HeaderAt returns a verified, PoW-checked, Prev-hash-linked, multi-witness-agreed header at height.
func (t *WitnessedTracker) HeaderAt(ctx context.Context, height uint32) (*headers.Header, error) {
	if t.isNativeOnly() {
		return nil, errors.New("chain: regtest Native header source does not provide full 80-byte headers")
	}
	if hit, ok := t.getCachedHeader(height); ok {
		hdr := hit.hdr
		return &hdr, nil
	}
	entry, err := t.fetchAndLinkHeaderShared(ctx, height)
	if err != nil {
		return nil, err
	}
	hdr := entry.hdr
	return &hdr, nil
}

// HeaderBytes returns the verified 80-byte raw block header at height (using HeaderCache).
func (t *WitnessedTracker) HeaderBytes(ctx context.Context, height uint32) ([]byte, error) {
	if hit, ok := t.getCachedHeader(height); ok {
		out := make([]byte, 80)
		copy(out, hit.raw[:])
		return out, nil
	}
	entry, err := t.fetchAndLinkHeaderShared(ctx, height)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 80)
	copy(out, entry.raw[:])
	return out, nil
}

// IsValidRootForHeight verifies that root matches the multi-witness, PoW-checked, Prev-linked
// block header at height, automatically re-checking and firing OnReorg on near-tip cache mismatch.
func (t *WitnessedTracker) IsValidRootForHeight(ctx context.Context, root *chainhash.Hash, height uint32) (bool, error) {
	if root == nil {
		return false, nil
	}
	if t.isNativeOnly() {
		// Regtest-only fallback for native overlay bridge.
		return t.witnesses[0].Source.IsValidRootForHeight(ctx, root, height)
	}

	if hit, ok := t.getCachedHeader(height); ok {
		return t.verifyRootAgainstCached(ctx, hit, root, height)
	}

	entry, err := t.fetchAndLinkHeaderShared(ctx, height)
	if err != nil {
		if errors.Is(err, headers.ErrUnknownHeight) {
			return t.classifyUnknownHeight(ctx, height)
		}
		return false, err
	}
	return entry.hdr.MerkleRoot == *root, nil
}

func (t *WitnessedTracker) classifyUnknownHeight(ctx context.Context, height uint32) (bool, error) {
	tip, err := t.CurrentHeight(ctx)
	if err != nil {
		return false, fmt.Errorf("%w: unknown height %d and tip unavailable: %w", ErrTrackerUnavailable, height, err)
	}
	if height > tip {
		return false, fmt.Errorf("%w: block height %d ahead of witnessed tip %d", ErrTrackerUnavailable, height, tip)
	}
	return false, nil
}

func (t *WitnessedTracker) verifyRootAgainstCached(ctx context.Context, hit cachedHeader, root *chainhash.Hash, height uint32) (bool, error) {
	if hit.hdr.MerkleRoot == *root {
		return true, nil
	}
	// Never trust a cached mismatch across a possible reorg: re-fetch directly from witnesses
	// if the cached entry is older than 2s or within reorgWindow of tip.
	if time.Since(hit.fetchedAt) < 2*time.Second && !t.isNearTip(height) {
		return false, nil
	}
	fresh, reorgHandled, err := t.fetchAndLinkHeader(ctx, height, false)
	if err != nil {
		if errors.Is(err, headers.ErrUnknownHeight) {
			return t.classifyUnknownHeight(ctx, height)
		}
		return false, err
	}
	if !reorgHandled && fresh.hdr.Hash != hit.hdr.Hash {
		t.handleReorg(ctx, height, fresh)
	}
	return fresh.hdr.MerkleRoot == *root, nil
}

func findQuorumTipCluster(heights []uint32, quorum int, maxSkew uint32) (uint32, bool) {
	if len(heights) < quorum || quorum <= 0 {
		return 0, false
	}
	sorted := append([]uint32(nil), heights...)
	slices.Sort(sorted)
	for i := len(sorted) - 1; i >= quorum-1; i-- {
		low := sorted[i-quorum+1]
		high := sorted[i]
		if high-low <= maxSkew {
			return low, true
		}
	}
	return 0, false
}

// CurrentHeight queries all witnesses for their tip, returns immediately once a quorum cluster agrees
// within maxTipSkew (or quorum becomes impossible) while canceling slow stragglers, verifies the
// conservative tip's 80-byte PoW header (never trusting bare JSON heights), and triggers reorg
// detection when the tip regresses or changes hash.
func (t *WitnessedTracker) CurrentHeight(ctx context.Context) (uint32, error) {
	if t.isNativeOnly() {
		h, err := t.witnesses[0].Source.CurrentHeight(ctx)
		if err != nil {
			return 0, err
		}
		if h == 0 {
			return 0, fmt.Errorf("%w: native witness reported height 0", ErrHeaderQuorumUnavailable)
		}
		return h, nil
	}

	t.mu.RLock()
	if t.cachedTip > 0 && time.Since(t.cachedTipAt) < t.tipCacheTTL {
		tip := t.cachedTip
		t.mu.RUnlock()
		return tip, nil
	}
	t.mu.RUnlock()

	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if until := t.offlineUntilUnixNano.Load(); until > 0 && time.Now().UnixNano() < until {
		t.mu.RLock()
		tip := t.cachedTip
		t.mu.RUnlock()
		if tip > 0 {
			return tip, nil
		}
		return 0, ErrHeaderQuorumUnavailable
	}
	ch := t.tipSF.DoChan("tip", func() (any, error) {
		sfCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer cancel()
		h, err := t.fetchCurrentHeightUncached(sfCtx)
		if err != nil && errors.Is(err, ErrHeaderQuorumUnavailable) {
			t.mu.RLock()
			hasTip := t.cachedTip > 0
			t.mu.RUnlock()
			if !hasTip {
				t.offlineUntilUnixNano.Store(time.Now().Add(15 * time.Second).UnixNano())
			}
		} else if err == nil {
			t.offlineUntilUnixNano.Store(0)
		}
		return h, err
	})
	select {
	case <-ctx.Done():
		return 0, ctx.Err()
	case res := <-ch:
		if res.Err != nil {
			return 0, res.Err
		}
		return res.Val.(uint32), nil
	}
}

// CachedHeight returns the most recently PoW-verified chain tip height immediately (<1ms)
// while triggering an asynchronous singleflight refresh if the tip cache TTL has expired.
// If no tip has ever been cached yet, it performs a bounded synchronous fetch.
func (t *WitnessedTracker) CachedHeight(ctx context.Context) (uint32, error) {
	if t.isNativeOnly() {
		return t.CurrentHeight(ctx)
	}
	t.mu.RLock()
	tip := t.cachedTip
	age := time.Since(t.cachedTipAt)
	ttl := t.tipCacheTTL
	t.mu.RUnlock()
	if tip > 0 {
		if age >= ttl {
			t.tipSF.DoChan("tip", func() (any, error) {
				sfCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				return t.fetchCurrentHeightUncached(sfCtx)
			})
		}
		return tip, nil
	}
	return t.CurrentHeight(ctx)
}

func (t *WitnessedTracker) fetchCurrentHeightUncached(ctx context.Context) (uint32, error) {
	t.mu.RLock()
	if t.cachedTip > 0 && time.Since(t.cachedTipAt) < t.tipCacheTTL {
		tip := t.cachedTip
		t.mu.RUnlock()
		return tip, nil
	}
	prevTip := t.cachedTip
	prevTipAt := t.cachedTipAt
	t.mu.RUnlock()

	tip, err := t.collectQuorumTipHeight(ctx)
	if err != nil {
		// Stale-while-revalidate on transient quorum outages (e.g. upstream HTTP 429):
		// NEVER mask ErrHeaderDisagreement, and never serve a tip older than defaultTipStaleMax.
		if prevTip > 0 && time.Since(prevTipAt) < defaultTipStaleMax && errors.Is(err, ErrHeaderQuorumUnavailable) {
			return prevTip, nil
		}
		return 0, err
	}

	// Verify the tip header's PoW and Prev-linkage rather than trusting a bare JSON integer.
	// useCache=true fetches tip itself fresh while reusing already-verified cached ancestors,
	// automatically falling back to uncached linkWindow refetch if Prev-hash linkage diverges.
	entry, reorgHandled, err := t.fetchAndLinkHeader(ctx, tip, true)
	if err != nil {
		return 0, fmt.Errorf("chain: verify tip header %d: %w", tip, err)
	}

	// Detect reorg if previous cached tip height now has a different hash (when outside linkWindow).
	if !reorgHandled {
		t.checkTipReorg(ctx, prevTip, tip, entry)
	}

	t.mu.Lock()
	t.cachedTip = tip
	t.cachedTipAt = time.Now()
	t.mu.Unlock()
	return tip, nil
}

func (t *WitnessedTracker) collectQuorumTipHeight(ctx context.Context) (uint32, error) {
	type res struct {
		h   uint32
		err error
	}
	qCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	resCh := make(chan res, len(t.witnesses))
	for _, w := range t.witnesses {
		go func(witness NamedWitness) {
			h, err := witness.Source.CurrentHeight(qCtx)
			resCh <- res{h: h, err: err}
		}(w)
	}

	var heights []uint32
	var errs []error
	for received := 0; received < len(t.witnesses); received++ {
		r := <-resCh
		switch {
		case r.err != nil:
			errs = append(errs, r.err)
		case r.h == 0:
			errs = append(errs, errors.New("witness reported height 0"))
		default:
			heights = append(heights, r.h)
			if qTip, ok := findQuorumTipCluster(heights, t.quorum, defaultMaxTipSkew); ok {
				cancel()
				return qTip, nil
			}
		}
		remaining := len(t.witnesses) - received - 1
		if len(heights)+remaining < t.quorum {
			cancel()
			break
		}
	}
	if len(heights) < t.quorum {
		return 0, fmt.Errorf("%w: got %d/%d tip heights (%w)", ErrHeaderQuorumUnavailable, len(heights), t.quorum, errors.Join(errs...))
	}
	tip, ok := findQuorumTipCluster(heights, t.quorum, defaultMaxTipSkew)
	if !ok {
		slices.Sort(heights)
		return 0, fmt.Errorf("%w: witness tip heights diverge excessively: %v", ErrHeaderDisagreement, heights)
	}
	return tip, nil
}

func (t *WitnessedTracker) checkTipReorg(ctx context.Context, prevTip, tip uint32, entry cachedHeader) {
	checkH := min(prevTip, tip)
	if checkH == 0 {
		return
	}
	prevEntry, ok := t.getCachedHeaderAnyAge(checkH)
	if !ok {
		return
	}
	if checkH == tip {
		if prevEntry.hdr.Hash != entry.hdr.Hash {
			t.handleReorg(ctx, tip, entry)
		}
		return
	}
	if tip-checkH <= t.reorgWindow {
		if freshPrev, fErr := t.fetchConsensusHeader(ctx, checkH); fErr == nil && freshPrev.hdr.Hash != prevEntry.hdr.Hash {
			t.handleReorg(ctx, checkH, freshPrev)
		}
	}
}

// MedianTimePast implements spv.MedianTimePastProvider by computing Bitcoin's consensus
// 11-block median timestamp over verified, linked headers ending at the current witnessed tip.
func (t *WitnessedTracker) MedianTimePast(ctx context.Context) (uint32, error) {
	tip, err := t.CurrentHeight(ctx)
	if err != nil {
		return 0, err
	}
	return t.MedianTimePastAt(ctx, tip)
}

// MedianTimePastAt computes the 11-block median timestamp ending at height (inclusive).
func (t *WitnessedTracker) MedianTimePastAt(ctx context.Context, height uint32) (uint32, error) {
	if t.isNativeOnly() {
		return 0, errors.New("chain: regtest Native header source cannot compute 11-block MTP")
	}
	start := uint32(0)
	if height >= 10 {
		start = height - 10
	}
	times := make([]uint32, 0, int(height-start)+1)
	for h := start; h <= height; h++ {
		hdr, err := t.HeaderAt(ctx, h)
		if err != nil {
			return 0, fmt.Errorf("chain: MTP header at height %d: %w", h, err)
		}
		times = append(times, hdr.Time)
	}
	if len(times) == 0 {
		return 0, errors.New("chain: empty MTP header window")
	}
	slices.Sort(times)
	return times[len(times)/2], nil
}

// StartBackground runs an active periodic tip & near-tip header poll so block reorganizations
// (including equal-height tip replacements) are detected proactively within `interval` on idle nodes/Hubs.
func (t *WitnessedTracker) StartBackground(ctx context.Context, interval time.Duration) {
	if t == nil || t.isNativeOnly() {
		return
	}
	if interval <= 0 {
		interval = 30 * time.Second
	}
	go func() {
		// Immediately sync the live PoW tip on startup so cold-booted nodes replace their
		// compile-time header checkpoint within ~500ms instead of waiting a full interval
		// (which otherwise causes /readyz to report 503 spv_headers_stale on fresh boots).
		initCtx, initCancel := context.WithTimeout(ctx, 15*time.Second)
		_, _ = t.CurrentHeight(initCtx)
		initCancel()

		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				pCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
				_, _ = t.CurrentHeight(pCtx)
				cancel()
			}
		}
	}()
}

// LatestHeaderAge returns the wallclock age of the witnessed chain tip header's block timestamp,
// plus that tip height (or ok=false if no chain tip has been witnessed yet).
// Historical SPV proof headers cached for older UTXOs never masquerade as a stale chain tip.
func (t *WitnessedTracker) LatestHeaderAge() (age time.Duration, height uint32, ok bool) {
	if t == nil {
		return 0, 0, false
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.cachedTip == 0 || t.cachedTipAt.IsZero() {
		return 0, 0, false
	}
	e, exists := t.cache[t.cachedTip]
	if !exists || e.hdr.Time == 0 {
		return 0, 0, false
	}
	d := max(time.Since(time.Unix(int64(e.hdr.Time), 0)), 0)
	return d, t.cachedTip, true
}
