package chain

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/transaction/chaintracker"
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
// Accepts both JSON responses ({"merkleRoot":"..."} or {"root":"..."}) and plain 64-hex text.
func (c *BHeaderClient) IsValidRootForHeight(ctx context.Context, root *chainhash.Hash, height uint32) (bool, error) {
	if root == nil {
		return false, errors.New("bheaderd: nil merkle root")
	}
	reqURL := fmt.Sprintf("%s/v1/root/%d", c.BaseURL, height)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return false, err
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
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
	if explicitURL == "" && !isLoopbackURL(candidate) {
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

func isLoopbackURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	host := u.Hostname()
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
