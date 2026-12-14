package wallet

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/bsv-blockchain/go-sdk/wallet/substrates"
	"github.com/lightwebinc/bcommon/wirewallet"
)

// DefaultDesktopOriginator is the canonical app domain Nektar presents to BSV Desktop
// so permission dialogs and Connected Apps resolve https://nektar.run/manifest.json and favicon.ico.
const DefaultDesktopOriginator = "nektar.run"

// Standard BRC-100 local substrate URLs (bsvblockchain.com/docs/concepts/wallet-model/).
const (
	DefaultCicadaWireURL      = "http://127.0.0.1:3301"
	DefaultSecureJSONAPIURL   = "https://127.0.0.1:2121"
	DefaultDesktopWireURL     = "http://127.0.0.1:3321"
	defaultLocalhostCicadaURL = "http://localhost:3301"
	defaultLocalhostSecureURL = "https://localhost:2121"
	defaultLocalhostJSONURL   = "http://localhost:3321"
)

// DesktopTransport identifies the BRC-100 transport spoken by a local desktop wallet.
type DesktopTransport string

const (
	DesktopTransportHTTPJSON       DesktopTransport = "http-json"
	DesktopTransportSecureHTTPJSON DesktopTransport = "secure-json-api"
	DesktopTransportBinary         DesktopTransport = "binary-wire"
)

// NormalizeDesktopOrigin converts an originator string (such as "nektar", "nektar.run",
// or "http://localhost:18420") into a valid Origin URL header and bare Originator domain
// accepted by BSV Desktop's strict URL parser on :2121 / :3321.
func NormalizeDesktopOrigin(originator string) (originURL, originatorHost string) {
	raw := strings.TrimSpace(originator)
	if raw == "" || strings.EqualFold(raw, "nektar") {
		return "https://" + DefaultDesktopOriginator, DefaultDesktopOriginator
	}
	if strings.HasPrefix(raw, "http://") || strings.HasPrefix(raw, "https://") {
		if u, err := url.Parse(raw); err == nil && u.Host != "" {
			return u.Scheme + "://" + u.Host, u.Host
		}
		return "https://" + DefaultDesktopOriginator, DefaultDesktopOriginator
	}
	lower := strings.ToLower(raw)
	if strings.HasPrefix(lower, "localhost") || strings.HasPrefix(lower, "127.0.0.1") {
		return "http://" + raw, raw
	}
	if strings.Contains(raw, ".") {
		return "https://" + raw, raw
	}
	return "https://" + DefaultDesktopOriginator, DefaultDesktopOriginator
}

// DialDesktopWallet connects to a loopback BRC-100 wallet (Cicada binary wire on :3301,
// BSV Desktop secure-json-api on :2121, or json-api on :3321) and automatically selects
// the standard BRC-100 transport.
func DialDesktopWallet(ctx context.Context, originator, baseURL string, timeout time.Duration) (sdkwallet.Interface, error) {
	w, _, _, err := dialDesktopWalletResolved(ctx, originator, baseURL, timeout)
	return w, err
}

func dialDesktopWalletResolved(ctx context.Context, originator, baseURL string, timeout time.Duration) (sdkwallet.Interface, string, string, error) {
	trimmed := strings.TrimSpace(baseURL)
	autoDiscover := trimmed == "" || strings.EqualFold(strings.TrimRight(trimmed, "/"), DefaultDesktopWireURL)
	if trimmed == "" {
		trimmed = DefaultDesktopWireURL
	}
	if err := wirewallet.CheckURL(trimmed); err != nil {
		return nil, "", trimmed, err
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}

	candidates := []string{trimmed}
	if autoDiscover {
		// BRC-100 WalletClient('auto') discovery order for local machine wallets:
		// 1. Cicada binary wire (:3301) -> zero-custom-code bcommon/wirewallet
		// 2. BSV Desktop secure-json-api (:2121)
		// 3. BSV Desktop json-api (:3321)
		candidates = []string{
			DefaultCicadaWireURL,
			defaultLocalhostCicadaURL,
			DefaultSecureJSONAPIURL,
			defaultLocalhostSecureURL,
			DefaultDesktopWireURL,
			defaultLocalhostJSONURL,
		}
	}

	probeTimeout := min(timeout, 2*time.Second)
	_, origHost := NormalizeDesktopOrigin(originator)

	for _, cand := range candidates {
		if wirewallet.CheckURL(cand) != nil {
			continue
		}
		if !isLoopbackTCPReachable(ctx, cand, 200*time.Millisecond) {
			continue
		}
		pCtx, cancel := context.WithTimeout(ctx, probeTimeout)
		if netName, ok := probeHTTPJSONDesktopNetwork(pCtx, originator, cand, probeTimeout); ok {
			cancel()
			return NewDesktopJSONClient(originator, cand, &http.Client{Timeout: timeout}), netName, cand, nil
		}
		w, err := wirewallet.Dial(origHost, cand, timeout)
		if err == nil {
			if netRes, nErr := w.GetNetwork(pCtx, nil, origHost); nErr == nil && netRes != nil && netRes.Network != "" {
				cancel()
				return w, string(netRes.Network), cand, nil
			}
		}
		cancel()
		if !autoDiscover {
			if err != nil {
				return nil, "", cand, err
			}
			return w, "", cand, nil
		}
	}

	return nil, "", trimmed, fmt.Errorf("desktop wallet %s unreachable (TCP connect failed)", trimmed)
}

func probeHTTPJSONDesktopNetwork(ctx context.Context, originator, baseURL string, timeout time.Duration) (string, bool) {
	originURL, origHost := NormalizeDesktopOrigin(originator)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(baseURL, "/")+"/getNetwork", bytes.NewReader([]byte("{}")))
	if err != nil {
		return "", false
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Origin", originURL)
	req.Header.Set("Originator", origHost)

	cli := &http.Client{Timeout: timeout}
	resp, err := cli.Do(req)
	if err != nil {
		return "", false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return "", false
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return "", false
	}
	var res struct {
		Network string `json:"network"`
	}
	_ = json.Unmarshal(trimmed, &res)
	return strings.TrimSpace(res.Network), true
}

type desktopOriginatorCtxKey struct{}

func withDesktopOriginator(ctx context.Context, originator string) context.Context {
	if strings.TrimSpace(originator) == "" {
		return ctx
	}
	return context.WithValue(ctx, desktopOriginatorCtxKey{}, originator)
}

// desktopOriginTransport wraps http.RoundTripper so official go-sdk substrates.HTTPWalletJSON
// always sends BSV Desktop's required Origin + canonical Originator headers and normalizes
// empty/"null" JSON bodies to "{}" without duplicating SDK serialization logic.
type desktopOriginTransport struct {
	base              http.RoundTripper
	defaultOriginator string
}

func isIdempotentDesktopReadPath(path string) bool {
	switch strings.TrimPrefix(strings.TrimSpace(path), "/") {
	case "getNetwork", "isAuthenticated", "getVersion", "getPublicKey":
		return true
	default:
		return false
	}
}

func (t *desktopOriginTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	orig := t.defaultOriginator
	if v, ok := req.Context().Value(desktopOriginatorCtxKey{}).(string); ok && strings.TrimSpace(v) != "" {
		orig = v
	}
	originURL, origHost := NormalizeDesktopOrigin(orig)

	var body []byte
	if req.Body != nil {
		var err error
		body, err = io.ReadAll(req.Body)
		_ = req.Body.Close()
		if err != nil {
			return nil, err
		}
		trimmed := bytes.TrimSpace(body)
		if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
			body = []byte("{}")
		}
	} else {
		body = []byte("{}")
	}

	rt := t.base
	if rt == nil {
		rt = http.DefaultTransport
	}
	maxAttempts := 1
	if isIdempotentDesktopReadPath(req.URL.Path) {
		maxAttempts = 2
	}
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		clone := req.Clone(req.Context())
		clone.Header.Set("Origin", originURL)
		clone.Header.Set("Originator", origHost)
		clone.Header.Set("Accept", "application/json")
		clone.Header.Set("Content-Type", "application/json")
		clone.Body = io.NopCloser(bytes.NewReader(body))
		clone.ContentLength = int64(len(body))

		resp, err := rt.RoundTrip(clone)
		if err != nil || attempt >= maxAttempts || resp.StatusCode != http.StatusServiceUnavailable {
			return resp, err
		}
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if !strings.Contains(string(respBody), "WALLET_BRIDGE_UNAVAILABLE") {
			resp.Body = io.NopCloser(bytes.NewReader(respBody))
			return resp, nil
		}
		select {
		case <-req.Context().Done():
			return nil, req.Context().Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
	return nil, errors.New("desktop wallet: exhausted read retries")
}

// DesktopJSONClient adapts go-sdk's official substrates.HTTPWalletJSON to sdkwallet.Interface
// for BSV Desktop / Metanet Desktop (:2121 secure-json-api and :3321 json-api).
// Standard BRC-100 calls delegate directly to go-sdk substrates.HTTPWalletJSON; only the 4 calls
// where BSV Desktop requires BytesList BEEF arrays or omitted optional fields use thin wire shims.
type DesktopJSONClient struct {
	baseURL    string
	httpClient *http.Client
	originator string
	sdk        *substrates.HTTPWalletJSON
}

var _ sdkwallet.Interface = (*DesktopJSONClient)(nil)

// NewDesktopJSONClient creates a BRC-100 HTTP-JSON client backed by go-sdk substrates.HTTPWalletJSON.
func NewDesktopJSONClient(originator, baseURL string, httpClient *http.Client) *DesktopJSONClient {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = DefaultDesktopWireURL
	}
	baseURL = strings.TrimRight(baseURL, "/")
	timeout := 30 * time.Second
	var baseRT http.RoundTripper
	if httpClient != nil {
		if httpClient.Timeout > 0 {
			timeout = httpClient.Timeout
		}
		baseRT = httpClient.Transport
	}
	wrappedClient := &http.Client{
		Timeout: timeout,
		Transport: &desktopOriginTransport{
			base:              baseRT,
			defaultOriginator: originator,
		},
	}
	_, origHost := NormalizeDesktopOrigin(originator)
	return &DesktopJSONClient{
		baseURL:    baseURL,
		httpClient: wrappedClient,
		originator: originator,
		sdk:        substrates.NewHTTPWalletJSON(origHost, baseURL, wrappedClient),
	}
}

func (c *DesktopJSONClient) call(ctx context.Context, method string, payload any, originator string) ([]byte, error) {
	var reqBody []byte
	var err error
	if payload == nil {
		reqBody = []byte("{}")
	} else {
		reqBody, err = json.Marshal(payload)
		if err != nil {
			return nil, fmt.Errorf("desktop wallet json marshal %s: %w", method, err)
		}
	}
	req, err := http.NewRequestWithContext(withDesktopOriginator(ctx, originator), http.MethodPost, c.baseURL+"/"+method, bytes.NewReader(reqBody))
	if err != nil {
		return nil, fmt.Errorf("desktop wallet request %s: %w", method, err)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("desktop wallet %s: %w", method, err)
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return nil, fmt.Errorf("desktop wallet read %s: %w", method, err)
	}
	if resp.StatusCode != http.StatusOK {
		msg := strings.TrimSpace(string(data))
		if msg == "" {
			msg = resp.Status
		}
		return nil, fmt.Errorf("desktop wallet %s: HTTP %d: %s", method, resp.StatusCode, msg)
	}
	return data, nil
}

// flexBytes decodes either a BRC-100 JSON byte array ([1, 0, ...]) or a base64 string.
type flexBytes []byte

func (f *flexBytes) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*f = nil
		return nil
	}
	if trimmed[0] == '[' {
		var bl sdkwallet.BytesList
		if err := json.Unmarshal(trimmed, &bl); err != nil {
			return err
		}
		*f = flexBytes(bl)
		return nil
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return err
		}
		if s == "" {
			*f = nil
			return nil
		}
		dec, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			return err
		}
		*f = flexBytes(dec)
		return nil
	}
	return fmt.Errorf("flexBytes: unsupported JSON value %s", string(trimmed))
}

func (c *DesktopJSONClient) IsAuthenticated(ctx context.Context, args any, originator string) (*sdkwallet.AuthenticatedResult, error) {
	return c.sdk.IsAuthenticated(withDesktopOriginator(ctx, originator), args)
}

func (c *DesktopJSONClient) WaitForAuthentication(ctx context.Context, args any, originator string) (*sdkwallet.AuthenticatedResult, error) {
	return c.sdk.WaitForAuthentication(withDesktopOriginator(ctx, originator), args)
}

func (c *DesktopJSONClient) GetHeight(ctx context.Context, args any, originator string) (*sdkwallet.GetHeightResult, error) {
	return c.sdk.GetHeight(withDesktopOriginator(ctx, originator), args)
}

func (c *DesktopJSONClient) GetHeaderForHeight(ctx context.Context, args sdkwallet.GetHeaderArgs, originator string) (*sdkwallet.GetHeaderResult, error) {
	return c.sdk.GetHeaderForHeight(withDesktopOriginator(ctx, originator), args)
}

func (c *DesktopJSONClient) GetNetwork(ctx context.Context, args any, originator string) (*sdkwallet.GetNetworkResult, error) {
	res, err := c.sdk.GetNetwork(withDesktopOriginator(ctx, originator), args)
	if err != nil {
		return nil, err
	}
	if res == nil || res.Network == "" {
		return nil, errors.New("desktop wallet getNetwork returned empty network")
	}
	return res, nil
}

func (c *DesktopJSONClient) GetVersion(ctx context.Context, args any, originator string) (*sdkwallet.GetVersionResult, error) {
	return c.sdk.GetVersion(withDesktopOriginator(ctx, originator), args)
}
