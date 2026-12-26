package chain

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/transaction/chaintracker"
	bhchain "github.com/lightwebinc/bheader/chain"
	bhsource "github.com/lightwebinc/bheader/source"
	bhtracker "github.com/lightwebinc/bheader/tracker"

	"github.com/kryptokrates/nektar-core/sysutil"
)

// DefaultLocalBHeaderURL is the default loopback address of Lightweb's local bheaderd daemon.
const DefaultLocalBHeaderURL = "http://127.0.0.1:8090"

// BHeaderTip represents the JSON response from bheaderd's GET /v1/tip route.
type BHeaderTip struct {
	Height  uint32 `json:"height"`
	Hash    string `json:"hash,omitempty"`
	Network string `json:"network,omitempty"`
}

// BHeaderClient is a lightweight zero-leakage ChainTracker backed by a local bheaderd daemon
// (github.com/lightwebinc/bheader). It verifies BUMP Merkle roots against the user's own local
// PoW-verified header store without querying any remote third-party API.
type BHeaderClient struct {
	BaseURL string
	Network string
	HTTP    *http.Client
}

var _ chaintracker.ChainTracker = (*BHeaderClient)(nil)

// NewBHeaderClient creates a ChainTracker targeting a bheaderd HTTP endpoint (e.g. http://127.0.0.1:8090).
func NewBHeaderClient(baseURL, network string, httpClient *http.Client) *BHeaderClient {
	u := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if u == "" {
		u = DefaultLocalBHeaderURL
	}
	hc := httpClient
	if hc == nil {
		hc = &http.Client{Timeout: 3 * time.Second}
	}
	return &BHeaderClient{
		BaseURL: u,
		Network: normalizeNetworkName(network),
		HTTP:    hc,
	}
}

// Tip queries GET /v1/tip on the bheaderd endpoint.
func (c *BHeaderClient) Tip(ctx context.Context) (*BHeaderTip, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+"/v1/tip", nil) //nolint:gosec // G704: loopback/operator-configured bheaderd URL
	if err != nil {
		return nil, err
	}
	resp, err := c.HTTP.Do(req) //nolint:gosec // G704: loopback/operator-configured bheaderd URL
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusServiceUnavailable {
		return nil, fmt.Errorf("%w: bheaderd catching up (HTTP 503)", ErrTrackerUnavailable)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("bheaderd /v1/tip returned HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return nil, err
	}
	var tip BHeaderTip
	if err := json.Unmarshal(raw, &tip); err != nil {
		return nil, fmt.Errorf("bheaderd /v1/tip decode: %w", err)
	}
	if tip.Height == 0 {
		return nil, errors.New("bheaderd /v1/tip returned height 0")
	}
	return &tip, nil
}

// CurrentHeight implements chaintracker.ChainTracker.
func (c *BHeaderClient) CurrentHeight(ctx context.Context) (uint32, error) {
	tip, err := c.Tip(ctx)
	if err != nil {
		return 0, err
	}
	return tip.Height, nil
}

// IsValidRootForHeight implements chaintracker.ChainTracker via GET /v1/root/<height>.
// Per 1BSV Paper 011 §7.3, HTTP 503 (catching up) and near-tip HTTP 404 (height > tip) return
// a retryable ErrTrackerUnavailable ("cannot say yet") rather than (false, nil) forged-BUMP.
func (c *BHeaderClient) IsValidRootForHeight(ctx context.Context, root *chainhash.Hash, height uint32) (bool, error) {
	if root == nil {
		return false, errors.New("bheaderd: nil merkle root")
	}
	reqURL := fmt.Sprintf("%s/v1/root/%d", c.BaseURL, height)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil) //nolint:gosec // G704: loopback/operator-configured bheaderd URL
	if err != nil {
		return false, err
	}
	resp, err := c.HTTP.Do(req) //nolint:gosec // G704: loopback/operator-configured bheaderd URL
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusServiceUnavailable {
		return false, fmt.Errorf("%w: bheaderd /v1/root/%d catching up (HTTP 503)", ErrTrackerUnavailable, height)
	}
	if resp.StatusCode == http.StatusNotFound {
		tip, tErr := c.Tip(ctx)
		if tErr != nil {
			return false, fmt.Errorf("%w: bheaderd /v1/root/%d 404 and tip check failed: %w", ErrTrackerUnavailable, height, tErr)
		}
		if height > tip.Height {
			return false, fmt.Errorf("%w: block height %d ahead of local bheaderd tip %d", ErrTrackerUnavailable, height, tip.Height)
		}
		return false, nil
	}
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("bheaderd /v1/root/%d returned HTTP %d", height, resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return false, err
	}
	gotRoot, err := parseBHeaderRootBody(raw)
	if err != nil {
		return false, fmt.Errorf("bheaderd /v1/root/%d: %w", height, err)
	}
	return strings.EqualFold(gotRoot, root.String()), nil
}

func parseBHeaderRootBody(raw []byte) (string, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return "", errors.New("empty response body")
	}
	if strings.HasPrefix(trimmed, "{") {
		var obj struct {
			Root       string `json:"root"`
			MerkleRoot string `json:"merkleRoot"`
			Merkle     string `json:"merkle_root"`
		}
		if err := json.Unmarshal([]byte(trimmed), &obj); err != nil {
			return "", err
		}
		for _, cand := range []string{obj.MerkleRoot, obj.Root, obj.Merkle} {
			if s := strings.TrimSpace(cand); len(s) == 64 {
				return s, nil
			}
		}
		return "", errors.New("missing 64-hex merkle root in JSON response")
	}
	trimmed = strings.Trim(trimmed, "\"'")
	if len(trimmed) != 64 {
		return "", fmt.Errorf("unexpected root length %d", len(trimmed))
	}
	return trimmed, nil
}

// DiscoverLocalBHeaderd probes a co-located bheaderd instance (NEKTAR_BHEADER_URL, BHEADER_URL,
// or DefaultLocalBHeaderURL) with a fast loopback timeout and verifies network alignment before
// returning a ready-to-use BHeaderClient. Set NEKTAR_NO_BHEADER=1 to disable auto-discovery.
func DiscoverLocalBHeaderd(ctx context.Context, network string, httpClient *http.Client) (*BHeaderClient, *BHeaderTip, bool) {
	if strings.TrimSpace(os.Getenv("NEKTAR_NO_BHEADER")) == "1" {
		return nil, nil, false
	}
	explicitURL := strings.TrimSpace(os.Getenv("NEKTAR_BHEADER_URL"))
	if explicitURL == "" {
		explicitURL = strings.TrimSpace(os.Getenv("BHEADER_URL"))
	}
	candidate := explicitURL
	probeTimeout := 250 * time.Millisecond
	if candidate == "" {
		candidate = DefaultLocalBHeaderURL
	} else {
		probeTimeout = 750 * time.Millisecond
	}
	if explicitURL == "" && !sysutil.IsLoopbackEndpointURL(candidate) {
		return nil, nil, false
	}

	probeCtx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()

	hc := httpClient
	if hc == nil {
		hc = &http.Client{Timeout: 3 * time.Second}
	}
	cli := NewBHeaderClient(candidate, network, hc)
	tip, err := cli.Tip(probeCtx)
	if err != nil || tip == nil || tip.Height == 0 {
		return nil, nil, false
	}
	wantNet := normalizeNetworkName(network)
	if tip.Network != "" && wantNet != "" && normalizeNetworkName(tip.Network) != wantNet {
		return nil, nil, false
	}
	return cli, tip, true
}

// EmbeddedBHeaderTracker embeds Lightweb's pure-Go stdlib `bheader v0.5.0` full-DAA PoW header
// tracker directly in-process (genesis-to-tip cumulative work, post-504,032 144-block median-3 DAA,
// 11-block MedianTimePast, checkpoints, and zero-leakage local `<Dir>/<network>.headers` SPV).
type EmbeddedBHeaderTracker struct {
	tr     *bhtracker.Tracker
	cancel context.CancelFunc
}

var _ chaintracker.ChainTracker = (*EmbeddedBHeaderTracker)(nil)

// OpenEmbeddedBHeaderTracker opens an embedded `bheader/tracker.Tracker` for `"main"` or `"testnet"`
// persisted in `dir` (or in-memory when `dir == ""`), optionally launching background header sources.
func OpenEmbeddedBHeaderTracker(parentCtx context.Context, network, dir string, sources ...bhsource.Source) (*EmbeddedBHeaderTracker, error) {
	var params *bhchain.Params
	switch normalizeNetworkName(network) {
	case "main":
		params = bhchain.Mainnet()
	case "testnet":
		params = bhchain.Testnet()
	default:
		return nil, fmt.Errorf("bheader: unsupported embedded network %q (want main or testnet)", network)
	}
	cleanDir := strings.TrimSpace(dir)
	if cleanDir != "" {
		if err := os.MkdirAll(filepath.Clean(cleanDir), 0o700); err != nil {
			return nil, fmt.Errorf("bheader: mkdir %s: %w", cleanDir, err)
		}
	}
	tr, err := bhtracker.New(bhtracker.Options{
		Params: params,
		Dir:    cleanDir,
	})
	if err != nil {
		return nil, fmt.Errorf("bheader: open tracker: %w", err)
	}
	ctx, cancel := context.WithCancel(parentCtx)
	for _, src := range sources {
		if src == nil {
			continue
		}
		s := src
		go func() {
			_ = s.Run(ctx, tr)
		}()
	}
	return &EmbeddedBHeaderTracker{tr: tr, cancel: cancel}, nil
}

// Tracker returns the underlying `bheader/tracker.Tracker` for direct header offering (`Offer` / `OfferAll`).
func (e *EmbeddedBHeaderTracker) Tracker() *bhtracker.Tracker {
	if e == nil {
		return nil
	}
	return e.tr
}

// Ready reports whether the embedded chain has passed all compiled checkpoints and minimum cumulative PoW.
func (e *EmbeddedBHeaderTracker) Ready() bool {
	return e != nil && e.tr != nil && e.tr.Ready()
}

// CurrentHeight implements chaintracker.ChainTracker, failing closed with ErrTrackerUnavailable until Ready.
func (e *EmbeddedBHeaderTracker) CurrentHeight(_ context.Context) (uint32, error) {
	if e == nil || e.tr == nil {
		return 0, ErrTrackerUnavailable
	}
	if !e.tr.Ready() {
		return 0, fmt.Errorf("%w: %w", ErrTrackerUnavailable, bhtracker.ErrNotReady)
	}
	return e.tr.Tip().Height, nil
}

// HashAt returns the PoW-verified block hash at height (satisfying `borg/reader.Headers`).
func (e *EmbeddedBHeaderTracker) HashAt(_ context.Context, height uint32) (chainhash.Hash, error) {
	var out chainhash.Hash
	if e == nil || e.tr == nil || !e.tr.Ready() {
		return out, fmt.Errorf("%w: %w", ErrTrackerUnavailable, bhtracker.ErrNotReady)
	}
	in, ok := e.tr.ByHeight(height)
	if !ok {
		return out, fmt.Errorf("%w: height %d not held by local bheader tracker", ErrTrackerUnavailable, height)
	}
	copy(out[:], in.Hash[:])
	return out, nil
}

// IsValidRootForHeight verifies root against the embedded full-DAA header chain.
// Heights above the current local tip or queries before Ready return ErrTrackerUnavailable ("cannot say yet")
// rather than misclassifying a freshly mined block as a forged BUMP (`false, nil`).
func (e *EmbeddedBHeaderTracker) IsValidRootForHeight(_ context.Context, root *chainhash.Hash, height uint32) (bool, error) {
	if root == nil {
		return false, errors.New("bheader: nil merkle root")
	}
	if e == nil || e.tr == nil {
		return false, ErrTrackerUnavailable
	}
	var bhRoot bhchain.Hash
	copy(bhRoot[:], root[:])
	ok, err := e.tr.Verify(bhRoot, height)
	if err != nil {
		if errors.Is(err, bhtracker.ErrNotReady) {
			return false, fmt.Errorf("%w: %w", ErrTrackerUnavailable, err)
		}
		return false, err
	}
	if !ok {
		tip := e.tr.Tip().Height
		if height > tip {
			return false, fmt.Errorf("%w: block height %d ahead of embedded bheader tip %d", ErrTrackerUnavailable, height, tip)
		}
	}
	return ok, nil
}

// Close stops background header sources and closes the backing `<network>.headers` file.
func (e *EmbeddedBHeaderTracker) Close() error {
	if e == nil {
		return nil
	}
	if e.cancel != nil {
		e.cancel()
	}
	if e.tr != nil {
		return e.tr.Close()
	}
	return nil
}
