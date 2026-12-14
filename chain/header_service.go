package chain

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/transaction/chaintracker"
	"github.com/lightwebinc/bcommon/headers"
	obheaders "github.com/lightwebinc/overlay-bridge/headers"
	obchainclient "github.com/lightwebinc/overlay-bridge/headers/chainclient"
)

// SovereignHeaderJSON is the wire JSON returned by /v1/tip, /v1/root/{height}, and /v1/header/{id}.
// Matches lightwebinc/overlay-bridge/headers & bcommon/headers while also carrying full PoW header
// fields (version, prevHash, merkleRoot, time, bits, nonce, rawHex) so every downstream Hub checks
// Proof-of-Work locally against its own difficulty floor (1BSV Paper 008 §4).
type SovereignHeaderJSON struct {
	Height     uint32 `json:"height"`
	Hash       string `json:"hash,omitempty"`
	PrevHash   string `json:"prevHash,omitempty"`
	MerkleRoot string `json:"merkleRoot,omitempty"`
	Version    uint32 `json:"version,omitempty"`
	Time       uint32 `json:"time,omitempty"`
	Bits       uint32 `json:"bits,omitempty"`
	Nonce      uint32 `json:"nonce,omitempty"`
	RawHex     string `json:"rawHex,omitempty"`
	Source     string `json:"source,omitempty"`
	Known      bool   `json:"known"`
}

// HeaderStoreHandler returns an http.Handler serving both native LightBSV header routes
// (/v1/tip, /v1/root/{height}, /v1/header/{heightOrHash}) and the Chaintracks v2 read surface
// (/chaintracks/v2/height, /chaintracks/v2/header/height/{height}) matching overlay-bridge/headers.API.
func (p *Port) HeaderStoreHandler() http.Handler {
	return NewHeaderStoreHandler(p.witnessed, p.Height, func(height uint32) (SovereignHeaderJSON, int, error) {
		if p.testChain != nil {
			p.tcMu.Lock()
			tip := p.testChain.Height()
			p.tcMu.Unlock()
			if height > tip {
				return SovereignHeaderJSON{}, http.StatusNotFound, errors.New("height above tip")
			}
			return SovereignHeaderJSON{Height: height, Source: "memory", Known: true}, http.StatusOK, nil
		}
		return SovereignHeaderJSON{}, http.StatusServiceUnavailable, errors.New("no header store attached")
	})
}

type headerStoreServer struct {
	wt              *WitnessedTracker
	heightFn        func(context.Context) (uint32, error)
	fallbackResolve func(height uint32) (SovereignHeaderJSON, int, error)
}

func (s *headerStoreServer) resolveHeight(ctx context.Context, height uint32) (SovereignHeaderJSON, int, error) {
	if s.wt != nil {
		hdr, raw, src, err := s.wt.HeaderWithSourceAt(ctx, height)
		if err != nil {
			if errors.Is(err, headers.ErrUnknownHeight) {
				return SovereignHeaderJSON{}, http.StatusNotFound, err
			}
			return SovereignHeaderJSON{}, http.StatusBadGateway, err
		}
		return sovereignJSONFromHeader(hdr, raw, src), http.StatusOK, nil
	}
	if s.fallbackResolve != nil {
		return s.fallbackResolve(height)
	}
	return SovereignHeaderJSON{}, http.StatusServiceUnavailable, errors.New("no header store attached")
}

func (s *headerStoreServer) handleTip(w http.ResponseWriter, r *http.Request) {
	if s.heightFn == nil {
		http.Error(w, "no header store attached", http.StatusServiceUnavailable)
		return
	}
	h, err := s.heightFn(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	out := SovereignHeaderJSON{Height: h, Source: "anchor", Known: true}
	if s.wt != nil {
		if hdr, raw, src, hErr := s.wt.HeaderWithSourceAt(r.Context(), h); hErr == nil && hdr != nil {
			out = sovereignJSONFromHeader(hdr, raw, src)
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

func (s *headerStoreServer) handleChaintracksHeight(w http.ResponseWriter, r *http.Request) {
	if s.heightFn == nil {
		http.Error(w, "no header store attached", http.StatusServiceUnavailable)
		return
	}
	h, err := s.heightFn(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"height": h})
}

func (s *headerStoreServer) handleChaintracksHeaderByHeight(w http.ResponseWriter, r *http.Request) {
	h64, err := strconv.ParseUint(strings.TrimSpace(r.PathValue("height")), 10, 32)
	if err != nil {
		http.Error(w, "invalid height", http.StatusBadRequest)
		return
	}
	out, code, hErr := s.resolveHeight(r.Context(), uint32(h64))
	if hErr != nil || out.Hash == "" || out.MerkleRoot == "" {
		if code == 0 || code == http.StatusOK {
			code = http.StatusNotFound
		}
		w.WriteHeader(code)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"height":     out.Height,
		"hash":       out.Hash,
		"merkleRoot": out.MerkleRoot,
		"source":     out.Source,
	})
}

func (s *headerStoreServer) handleRootByHeight(w http.ResponseWriter, r *http.Request) {
	h64, err := strconv.ParseUint(strings.TrimSpace(r.PathValue("height")), 10, 32)
	if err != nil {
		http.Error(w, "invalid height", http.StatusBadRequest)
		return
	}
	out, code, hErr := s.resolveHeight(r.Context(), uint32(h64))
	if hErr != nil {
		http.Error(w, hErr.Error(), code)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

func (s *headerStoreServer) handleHeaderByID(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		http.Error(w, "height or hash required", http.StatusBadRequest)
		return
	}
	if h64, err := strconv.ParseUint(id, 10, 32); err == nil {
		out, code, hErr := s.resolveHeight(r.Context(), uint32(h64))
		if hErr != nil {
			http.Error(w, hErr.Error(), code)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
		return
	}
	if out, ok := s.lookupCachedHash(id); ok {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
		return
	}
	http.Error(w, "header not held", http.StatusNotFound)
}

func (s *headerStoreServer) lookupCachedHash(hashHex string) (SovereignHeaderJSON, bool) {
	if s.wt == nil {
		return SovereignHeaderJSON{}, false
	}
	s.wt.mu.RLock()
	defer s.wt.mu.RUnlock()
	for _, ce := range s.wt.cache {
		if strings.EqualFold(ce.hdr.Hash.String(), hashHex) {
			return sovereignJSONFromHeader(&ce.hdr, ce.raw[:], ce.source), true
		}
	}
	return SovereignHeaderJSON{}, false
}

// NewHeaderStoreHandler constructs a standalone LightBSV Sovereign Header Store HTTP handler backed
// directly by a WitnessedTracker (used by both Port.HeaderStoreHandler and standalone `nektar hub run`
// so `overlay-bridge -header-anchor=...` always receives PoW-verified headers and accurate "lane" vs "anchor" provenance).
func NewHeaderStoreHandler(
	wt *WitnessedTracker,
	heightFn func(context.Context) (uint32, error),
	fallbackResolve ...func(height uint32) (SovereignHeaderJSON, int, error),
) http.Handler {
	if heightFn == nil && wt != nil {
		heightFn = wt.CurrentHeight
	}
	var fb func(height uint32) (SovereignHeaderJSON, int, error)
	if len(fallbackResolve) > 0 {
		fb = fallbackResolve[0]
	}
	srv := &headerStoreServer{wt: wt, heightFn: heightFn, fallbackResolve: fb}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/tip", srv.handleTip)
	mux.HandleFunc("GET "+obheaders.DefaultChaintracksPrefix+"/height", srv.handleChaintracksHeight)
	mux.HandleFunc("GET "+obheaders.DefaultChaintracksPrefix+"/header/height/{height}", srv.handleChaintracksHeaderByHeight)
	mux.HandleFunc("GET /v1/root/{height}", srv.handleRootByHeight)
	mux.HandleFunc("GET /v1/header/{id}", srv.handleHeaderByID)
	return mux
}

func sovereignJSONFromHeader(hdr *headers.Header, raw []byte, source string) SovereignHeaderJSON {
	src := strings.TrimSpace(source)
	if src != "lane" && src != "anchor" {
		src = "anchor"
	}
	out := SovereignHeaderJSON{
		Height:     hdr.Height,
		Hash:       hdr.Hash.String(),
		PrevHash:   hdr.Prev.String(),
		MerkleRoot: hdr.MerkleRoot.String(),
		Version:    hdr.Version,
		Time:       hdr.Time,
		Bits:       hdr.Bits,
		Nonce:      hdr.Nonce,
		Source:     src,
		Known:      true,
	}
	if len(raw) == 80 {
		out.RawHex = hex.EncodeToString(raw)
	}
	return out
}

// HeaderAnchorClient is a PoW-verifying HeaderWitnessSource + ChainTracker client that anchors
// against a Spine Hub's Sovereign Header Store (or lightwebinc/overlay-bridge's /v1/tip &
// /v1/root/{height} header server), eliminating per-Hub third-party API rate limits.
// It performs local 80-byte PoW verification on every fetched header and delegates reorg-aware
// caching to WitnessedTracker (never caching orphaned headers indefinitely).
type HeaderAnchorClient struct {
	BaseURL       string
	Client        *http.Client
	MinDifficulty float64
	IsLane        bool // true when pointed at a co-located BRC-135 overlay-bridge header store
}

var (
	_ HeaderWitnessSource       = (*HeaderAnchorClient)(nil)
	_ HeaderProvenanceSource    = (*HeaderAnchorClient)(nil)
	_ chaintracker.ChainTracker = (*HeaderAnchorClient)(nil)
)

// NewHeaderAnchorClient creates a HeaderAnchorClient pointed at baseURL (e.g. https://overlay.nektar.run
// or http://127.0.0.1:9178 for overlay-bridge).
func NewHeaderAnchorClient(baseURL string, cli *http.Client) *HeaderAnchorClient {
	if cli == nil {
		cli = &http.Client{Timeout: 10 * time.Second}
	}
	return &HeaderAnchorClient{
		BaseURL: strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		Client:  cli,
	}
}

// ChainClient returns Lightweb's stock overlay-bridge/headers/chainclient.Client pointed at this
// header store's base URL (RFC-004 Phase 4).
func (c *HeaderAnchorClient) ChainClient() *obchainclient.Client {
	return &obchainclient.Client{
		Base: c.BaseURL,
		HTTP: c.Client,
	}
}

func (c *HeaderAnchorClient) CurrentHeight(ctx context.Context) (uint32, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+"/v1/tip", nil)
	if err == nil {
		resp, doErr := c.Client.Do(req)
		if doErr == nil {
			defer resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				var out SovereignHeaderJSON
				if dErr := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&out); dErr == nil && out.Height > 0 {
					return out.Height, nil
				}
			} else if resp.StatusCode != http.StatusNotFound {
				return 0, fmt.Errorf("header anchor %s/v1/tip: HTTP %d", c.BaseURL, resp.StatusCode)
			}
		}
	}
	return c.ChainClient().CurrentHeight(ctx)
}

func (c *HeaderAnchorClient) HeaderAt(ctx context.Context, height uint32) (*headers.Header, error) {
	hdr, _, err := c.HeaderAtWithSource(ctx, height)
	return hdr, err
}

// HeaderAtWithSource fetches and PoW-verifies the header at height and preserves whether the
// upstream bridge/store reported it from the pushed BRC-135 "lane" or fallback "anchor" (Paper 008 §4).
func (c *HeaderAnchorClient) HeaderAtWithSource(ctx context.Context, height uint32) (*headers.Header, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s/v1/root/%d", c.BaseURL, height), nil)
	if err != nil {
		return nil, "", err
	}
	resp, err := c.Client.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, "", headers.ErrUnknownHeight
	}
	if resp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("header anchor %s/v1/root/%d: HTTP %d", c.BaseURL, height, resp.StatusCode)
	}
	var out SovereignHeaderJSON
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&out); err != nil {
		return nil, "", err
	}
	if out.MerkleRoot == "" {
		return nil, "", fmt.Errorf("header anchor %s/v1/root/%d: missing merkleRoot", c.BaseURL, height)
	}
	rootH, err := chainhash.NewHashFromHex(out.MerkleRoot)
	if err != nil || rootH == nil {
		return nil, "", fmt.Errorf("header anchor: invalid merkleRoot %q", out.MerkleRoot)
	}
	hdr := headers.Header{
		Height:     height,
		MerkleRoot: *rootH,
		Version:    out.Version,
		Time:       out.Time,
		Bits:       out.Bits,
		Nonce:      out.Nonce,
	}
	if out.Hash != "" {
		if h, hErr := chainhash.NewHashFromHex(out.Hash); hErr == nil && h != nil {
			hdr.Hash = *h
		}
	}
	if out.PrevHash != "" {
		if ph, pErr := chainhash.NewHashFromHex(out.PrevHash); pErr == nil && ph != nil {
			hdr.Prev = *ph
		}
	}
	// Always compute and verify local 80-byte PoW before accepting any remote header JSON.
	if out.Bits == 0 && out.RawHex == "" && c.MinDifficulty <= 0 {
		return nil, "", fmt.Errorf("header anchor %s/v1/root/%d missing PoW header fields (bits/rawHex)", c.BaseURL, height)
	}
	raw80, _, pErr := verifyHeaderLocalPoW(&hdr, height, c.MinDifficulty)
	if pErr != nil {
		return nil, "", fmt.Errorf("header anchor %s/v1/root/%d failed local PoW check: %w", c.BaseURL, height, pErr)
	}
	if out.RawHex != "" && !strings.EqualFold(strings.TrimSpace(out.RawHex), hex.EncodeToString(raw80[:])) {
		return nil, "", fmt.Errorf("header anchor %s/v1/root/%d rawHex mismatch", c.BaseURL, height)
	}
	src := strings.ToLower(strings.TrimSpace(out.Source))
	switch src {
	case "lane", "anchor":
	default:
		if c.IsLane {
			src = "lane"
		} else {
			src = "anchor"
		}
	}
	cp := hdr
	return &cp, src, nil
}

func (c *HeaderAnchorClient) IsValidRootForHeight(ctx context.Context, root *chainhash.Hash, height uint32) (bool, error) {
	if root == nil {
		return false, nil
	}
	hdr, err := c.HeaderAt(ctx, height)
	if err != nil {
		if errors.Is(err, headers.ErrUnknownHeight) {
			return false, nil
		}
		return false, err
	}
	return hdr.MerkleRoot == *root, nil
}
