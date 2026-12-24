package discovery

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/lightwebinc/bcommon/guard"

	"github.com/kryptokrates/nektar-core/chain"
	"github.com/kryptokrates/nektar-core/core"

	"github.com/kryptokrates/nektar-core/protocol"
	"github.com/kryptokrates/nektar-core/sysutil"
)

func isInsufficientFundsForCarrier(err error) bool {
	if err == nil {
		return false
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "insufficient") ||
		strings.Contains(low, "no spendable") ||
		strings.Contains(low, "balance") ||
		strings.Contains(low, "0 sats") ||
		strings.Contains(low, "no funding")
}

// RequestSponsoredPostage claims a starter `nk\x02` carrier funding tree (`count` slots, 1..4)
// from a reachable Hub / Spine `POST /v1/postage/sponsor` endpoint (solving Hashcash PoW on HTTP 402),
// allowing brand-new 0-sat Seller nodes to publish OfferAds/BoxAds and earn their first sats.
func (s *Service) RequestSponsoredPostage(
	ctx context.Context,
	fundLock *script.Script,
	count int,
) (*transaction.Transaction, *transaction.MerklePath, uint32, error) {
	if s == nil || fundLock == nil || len(*fundLock) == 0 {
		return nil, nil, 0, errors.New("discovery: sponsor postage requires funding script")
	}
	if s.isOffline() {
		return nil, nil, 0, core.ErrOfflineMode
	}
	pubHex := s.AnnouncePubHex()
	if pubHex == "" {
		return nil, nil, 0, errors.New("discovery: sponsor postage requires identity pubkey")
	}
	if count <= 0 || count > 4 {
		count = 4
	}
	var candidates []string
	if envURL := strings.TrimRight(strings.TrimSpace(os.Getenv("NEKTAR_SPONSOR_URL")), "/"); envURL != "" {
		candidates = appendUnique(candidates, envURL)
	}
	for _, h := range s.ActiveHosts() {
		candidates = appendUnique(candidates, strings.TrimRight(strings.TrimSpace(h), "/"))
	}
	if len(candidates) == 0 {
		return nil, nil, 0, errors.New("discovery: no sponsor endpoint or active hub configured")
	}

	reqPayload, err := json.Marshal(map[string]any{
		"pubKey":           pubHex,
		"fundingScriptHex": hex.EncodeToString(*fundLock),
		"count":            count,
	})
	if err != nil {
		return nil, nil, 0, err
	}

	var lastErr error
	for _, base := range candidates {
		endpoint := base + "/v1/postage/sponsor"
		tx, mp, h, sErr := s.requestSponsoredPostageOnce(ctx, endpoint, reqPayload)
		if sErr == nil && tx != nil {
			return tx, mp, h, nil
		}
		lastErr = sErr
	}
	if lastErr == nil {
		lastErr = errors.New("discovery: postage sponsorship unavailable")
	}
	return nil, nil, 0, lastErr
}

func (s *Service) requestSponsoredPostageOnce(
	ctx context.Context,
	endpoint string,
	reqPayload []byte,
) (*transaction.Transaction, *transaction.MerklePath, uint32, error) {
	if s.mem == nil || s.mem.Chain() == nil || s.mem.Chain().WalletInterface() == nil {
		return nil, nil, 0, errors.New("discovery: BRC-100 wallet required for BRC-104 sponsored postage")
	}
	sCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	extractChallenge := func(resp *http.Response) string {
		chal := strings.TrimSpace(resp.Header.Get("X-Nektar-PoW-Challenge"))
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
		_ = resp.Body.Close()
		if chal == "" {
			var cObj struct {
				PoWChallenge string `json:"powChallenge"`
			}
			if json.Unmarshal(body, &cObj) == nil {
				chal = strings.TrimSpace(cObj.PoWChallenge)
			}
		}
		return chal
	}

	doAuthPost := func(powSolution string) (*http.Response, error) {
		bodyToSend := reqPayload
		if powSolution != "" {
			var bodyMap map[string]any
			if json.Unmarshal(reqPayload, &bodyMap) == nil && bodyMap != nil {
				bodyMap["pow"] = powSolution
				if b, mErr := json.Marshal(bodyMap); mErr == nil {
					bodyToSend = b
				}
			}
		}
		resp, _, err := FetchWithBRC104And105Detailed(
			sCtx,
			s.mem.Chain(),
			s.httpClient,
			nil,
			nil,
			"postage_sponsor",
			http.MethodPost,
			endpoint,
			map[string]string{"Content-Type": "application/json"},
			bodyToSend,
		)
		return resp, err
	}

	// Step 1: Cheap unauthenticated PoW probe (avoids burning a BRC-104 handshake before solving PoW).
	probeReq, err := http.NewRequestWithContext(sCtx, http.MethodPost, endpoint, bytes.NewReader(reqPayload))
	if err != nil {
		return nil, nil, 0, err
	}
	probeReq.Header.Set("Content-Type", "application/json")
	probeResp, err := s.httpClient.Do(probeReq)
	if err != nil {
		return nil, nil, 0, err
	}
	powSol := ""
	switch probeResp.StatusCode {
	case http.StatusPaymentRequired, http.StatusTooManyRequests:
		chal := extractChallenge(probeResp)
		if chal == "" {
			return nil, nil, 0, fmt.Errorf("sponsor %s returned %d without X-Nektar-PoW-Challenge", endpoint, probeResp.StatusCode)
		}
		sol, pErr := protocol.SolvePoW(chal)
		if pErr != nil {
			return nil, nil, 0, fmt.Errorf("solve sponsor PoW: %w", pErr)
		}
		powSol = sol
	default:
		_ = probeResp.Body.Close()
	}

	// Step 2: Mutually authenticated BRC-104 request proving ownership of the 0-sat caller's identity key.
	resp, err := doAuthPost(powSol)
	if err != nil {
		return nil, nil, 0, err
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		if chal := extractChallenge(resp); chal != "" {
			sol, pErr := protocol.SolvePoW(chal)
			if pErr != nil {
				return nil, nil, 0, fmt.Errorf("solve escalated sponsor PoW: %w", pErr)
			}
			resp, err = doAuthPost(sol)
			if err != nil {
				return nil, nil, 0, err
			}
		} else {
			return nil, nil, 0, fmt.Errorf("sponsor %s rate limited (HTTP 429)", endpoint)
		}
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 512<<10))
	if resp.StatusCode != http.StatusOK {
		return nil, nil, 0, fmt.Errorf("sponsor %s HTTP %d: %s", endpoint, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var out struct {
		OK      bool   `json:"ok"`
		TxID    string `json:"txid"`
		BEEFHex string `json:"beefHex"`
	}
	if err := json.Unmarshal(body, &out); err != nil || !out.OK || out.BEEFHex == "" {
		return nil, nil, 0, fmt.Errorf("sponsor %s invalid response", endpoint)
	}
	rawBeef, err := hex.DecodeString(strings.TrimSpace(out.BEEFHex))
	if err != nil {
		return nil, nil, 0, fmt.Errorf("sponsor %s invalid beefHex: %w", endpoint, err)
	}
	_, tx, _, err := guard.ParseBEEF(rawBeef, guard.DefaultBound)
	if err != nil || tx == nil {
		return nil, nil, 0, fmt.Errorf("sponsor %s parse BEEF: %w", endpoint, err)
	}
	var mp *transaction.MerklePath
	var h uint32
	if tx.MerklePath != nil {
		mp = tx.MerklePath
		h = mp.BlockHeight
	}
	return tx, mp, h, nil
}

// EnsureTestnetStarterFuel tops up a 0-sat embedded Testnet wallet via a reachable Testnet Hub's
// guarded `/v1/faucet` endpoint, SPV-verifying the returned AtomicBEEF before importing it.
// If all endpoints are offline or rate-limited (HTTP 429/503), it returns an error cleanly without
// crashing or blocking local signed-draft memory operations.
func (s *Service) EnsureTestnetStarterFuel(ctx context.Context) (string, uint64, error) {
	if s == nil || s.mem == nil || s.mem.Chain() == nil {
		return "", 0, errors.New("discovery: chain port unavailable")
	}
	ch := s.mem.Chain()
	if ch.Network() != "testnet" {
		return "", 0, nil
	}
	if os.Getenv("NEKTAR_DISABLE_AUTO_FUEL") == "1" {
		return "", 0, errors.New("discovery: auto-fuel disabled by NEKTAR_DISABLE_AUTO_FUEL=1")
	}
	for _, envKey := range []string{"NEKTAR_SPONSOR_URL", "NEKTAR_FAUCET_URL"} {
		switch strings.ToLower(strings.TrimSpace(os.Getenv(envKey))) {
		case "off", "none", "disabled":
			return "", 0, fmt.Errorf("discovery: auto-fuel disabled by %s=%s", envKey, strings.TrimSpace(os.Getenv(envKey)))
		}
	}
	if bal := ch.BalanceSats(); bal > 0 { //nolint:contextcheck // BalanceSats has no ctx
		return "", bal, nil
	}
	var candidates []string
	for _, envKey := range []string{"NEKTAR_SPONSOR_URL", "NEKTAR_FAUCET_URL"} {
		if u := strings.TrimRight(strings.TrimSpace(os.Getenv(envKey)), "/"); u != "" {
			candidates = appendUnique(candidates, u)
		}
	}
	for _, h := range s.ActiveHosts() { //nolint:contextcheck // ActiveHosts has no ctx
		candidates = appendUnique(candidates, strings.TrimSuffix(strings.TrimRight(strings.TrimSpace(h), "/"), "/hub"))
	}
	for _, seed := range DefaultSeedSpecs("testnet") {
		candidates = appendUnique(candidates, strings.TrimRight(seed.URL, "/"))
	}
	cl := s.httpClient
	if cl == nil {
		cl = sysutil.SafeHTTPClientForNetwork("testnet", 6*time.Second)
	}
	return RequestStarterFuelFromEndpoints(ctx, ch, cl, candidates)
}

// RequestStarterFuelFromEndpoints requests spendable Testnet starter fuel from candidate `/v1/faucet`
// origins, verifies the returned AtomicBEEF pays ch's funding script (and passes SPV ancestry verification
// when a ChainTracker is configured), and imports it into ch.
func RequestStarterFuelFromEndpoints(
	ctx context.Context,
	ch *chain.Port,
	httpClient *http.Client,
	candidates []string,
) (string, uint64, error) {
	if ch == nil {
		return "", 0, errors.New("discovery: nil chain port")
	}
	if ch.Mainnet() {
		return "", 0, errors.New("discovery: starter fuel faucet is disabled on mainnet")
	}
	if ch.WalletMode() != "embedded" {
		return "", 0, errors.New("discovery: starter fuel auto-import requires embedded wallet mode")
	}
	if bal := ch.BalanceSats(); bal > 0 { //nolint:contextcheck // BalanceSats has no ctx
		return "", bal, nil
	}
	addr, err := ch.FundAddress()
	if err != nil || strings.TrimSpace(addr) == "" {
		return "", 0, fmt.Errorf("discovery: resolve funding address: %w", err)
	}
	fundScript, err := ch.Signer().FundScript()
	if err != nil || fundScript == nil {
		return "", 0, fmt.Errorf("discovery: resolve funding script: %w", err)
	}
	if len(candidates) == 0 {
		return "", 0, errors.New("discovery: no testnet starter-fuel endpoints configured")
	}
	if httpClient == nil {
		httpClient = sysutil.SafeHTTPClientForNetwork(ch.Network(), 6*time.Second)
	}
	reqBody, _ := json.Marshal(map[string]string{"address": addr})

	var lastErr error
	for _, base := range candidates {
		base = strings.TrimRight(strings.TrimSpace(base), "/")
		if base == "" {
			continue
		}
		txid, sats, fErr := requestStarterFuelOnce(ctx, ch, httpClient, base, reqBody, fundScript)
		if fErr == nil && txid != "" && sats > 0 {
			return txid, sats, nil
		}
		if fErr != nil {
			lastErr = fErr
		}
	}
	if lastErr == nil {
		lastErr = errors.New("discovery: testnet starter fuel unavailable")
	}
	return "", 0, lastErr
}

func requestStarterFuelOnce(
	ctx context.Context,
	ch *chain.Port,
	httpClient *http.Client,
	base string,
	reqBody []byte,
	fundScript *script.Script,
) (string, uint64, error) {
	rCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(rCtx, http.MethodPost, base+"/v1/faucet", bytes.NewReader(reqBody))
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := httpClient.Do(req)
	if err != nil {
		return "", 0, fmt.Errorf("faucet %s unreachable: %w", base, err)
	}
	var parsed struct {
		TxID    string `json:"txid"`
		BEEFHex string `json:"beefHex"`
		Sats    uint64 `json:"sats"`
		Error   string `json:"error"`
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&parsed)
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusOK || strings.TrimSpace(parsed.TxID) == "" {
		if parsed.Error != "" {
			return "", 0, fmt.Errorf("faucet %s HTTP %d: %s", base, resp.StatusCode, parsed.Error)
		}
		return "", 0, fmt.Errorf("faucet %s HTTP %d", base, resp.StatusCode)
	}
	if strings.TrimSpace(parsed.BEEFHex) == "" {
		return "", 0, fmt.Errorf("faucet %s returned txid %s without AtomicBEEF", base, parsed.TxID)
	}
	rawBeef, err := hex.DecodeString(strings.TrimSpace(parsed.BEEFHex))
	if err != nil {
		return "", 0, fmt.Errorf("faucet %s invalid beefHex: %w", base, err)
	}
	_, tx, txHash, err := guard.ParseBEEF(rawBeef, guard.DefaultBound)
	if err != nil || tx == nil || txHash == nil {
		return "", 0, fmt.Errorf("faucet %s invalid AtomicBEEF: %w", base, err)
	}
	if !strings.EqualFold(txHash.String(), strings.TrimSpace(parsed.TxID)) {
		return "", 0, fmt.Errorf("faucet %s txid mismatch (%s != %s)", base, parsed.TxID, txHash.String())
	}
	var gotSats uint64
	for _, o := range tx.Outputs {
		if o != nil && o.LockingScript != nil && bytes.Equal(*o.LockingScript, *fundScript) {
			gotSats += o.Satoshis
		}
	}
	if gotSats == 0 || (parsed.Sats > 0 && gotSats < parsed.Sats) {
		return "", 0, fmt.Errorf("faucet %s output pays %d sats to funding script (declared %d)", base, gotSats, parsed.Sats)
	}
	if ch.Network() != "memory" && ch.Tracker() != nil {
		if _, vErr := chain.VerifyCounterpartyPaymentBEEF(rCtx, rawBeef, ch.Tracker(), chain.PaymentVerifyOpts{
			ExpectedAmountSats: gotSats,
			SettleDepth:        ch.SettleDepth(),
			AllowZeroConf:      true,
		}); vErr != nil {
			return "", 0, fmt.Errorf("faucet %s SPV verification failed: %w", base, vErr)
		}
	}
	if _, impErr := ch.ImportBEEF(rCtx, rawBeef); impErr != nil {
		return "", 0, fmt.Errorf("faucet %s import BEEF failed: %w", base, impErr)
	}
	return parsed.TxID, gotSats, nil
}

func normalizeHostURL(raw string) string {
	u := strings.TrimSpace(raw)
	if u == "" {
		return ""
	}
	if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
		u = "https://" + u
	}
	parsed, err := url.Parse(u)
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return ""
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return ""
	}
	parsed.Scheme = scheme
	return strings.TrimRight(parsed.String(), "/")
}

func normalizeHosts(in []string) []string {
	var out []string
	seen := make(map[string]bool)
	for _, h := range in {
		u := normalizeHostURL(h)
		if u != "" && !seen[u] {
			seen[u] = true
			out = append(out, u)
		}
	}
	return out
}

func appendUnique(list []string, item string) []string {
	if slices.Contains(list, item) {
		return list
	}
	return append(list, item)
}

func packMatches(doms []string, want map[string]bool) bool {
	for _, d := range doms {
		if want[strings.ToLower(strings.TrimSpace(d))] {
			return true
		}
	}
	return false
}
