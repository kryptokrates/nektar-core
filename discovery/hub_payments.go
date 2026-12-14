package discovery

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	authhttp "github.com/bsv-blockchain/go-sdk/auth/clients/authhttp"
	"github.com/bsv-blockchain/go-sdk/transaction"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	lru "github.com/hashicorp/golang-lru/v2"
	"github.com/lightwebinc/bcommon/guard"
	"github.com/lightwebinc/bcommon/heldpay"

	"github.com/kryptokrates/nektar-core/chain"
	nwallet "github.com/kryptokrates/nektar-core/wallet"
)

// PayeeApprover validates the server's BRC-104/105 payee identity key and satoshi amount
// fail-closed before CreateAction signs or broadcasts any BRC-29 payment.
type PayeeApprover func(payeePubHex string, sats uint64) error

// NewHeldPayClient wraps base with Lightweb's stock bcommon/heldpay.Tap transport so callers
// sending BRC-105 x-bsv-payment headers automatically detect HTTP 202 ERR_PAYMENT_HELD responses
// and retain the exact payment header for zero-double-pay retry after confirmation.
func NewHeldPayClient(base *http.Client) (*http.Client, *heldpay.Tap) {
	var next http.RoundTripper
	var checkRedir func(*http.Request, []*http.Request) error
	var jar http.CookieJar
	timeout := 30 * time.Second
	if base != nil {
		next = base.Transport
		timeout = base.Timeout
		checkRedir = base.CheckRedirect
		jar = base.Jar
	}
	tap := &heldpay.Tap{Next: next}
	return &http.Client{
		Transport:     tap,
		Timeout:       timeout,
		CheckRedirect: checkRedir,
		Jar:           jar,
	}, tap
}

// BRC105PaymentMeta summarizes any BRC-29 payment created locally during `FetchWithBRC104And105Detailed`.
type BRC105PaymentMeta struct {
	TxID             string
	PaidSats         uint64
	ServerIdentity   string
	OutputIndex      uint32
	PaymentBEEF      []byte
	DerivationPrefix string
	DerivationSuffix string
}

// gatedPaymentWallet wraps a BRC-100 wallet.Interface so go-sdk's AuthFetch enforces Nektar's
// operator HubFeeApprover fail-closed BEFORE CreateAction builds or signs any BRC-105 payment.
type gatedPaymentWallet struct {
	sdkwallet.Interface
	port          *chain.Port
	action        string
	approver      HubFeeApprover
	payeeApprover PayeeApprover
	recorder      HubFeeRecorder

	mu             sync.Mutex
	lastTxID       string
	lastSats       uint64
	serverIdentity string
	outputIndex    uint32
	paymentBEEF    []byte
	derivPrefix    string
	derivSuffix    string
}

func (g *gatedPaymentWallet) CreateAction(ctx context.Context, args sdkwallet.CreateActionArgs, originator string) (*sdkwallet.CreateActionResult, error) {
	var totalOut uint64
	var payeeHex, derivPrefix, derivSuffix string
	var outIdx uint32
	for i, o := range args.Outputs {
		totalOut += o.Satoshis
		if o.CustomInstructions != "" && payeeHex == "" {
			var ci struct {
				Payee            string `json:"payee"`
				DerivationPrefix string `json:"derivationPrefix"`
				DerivationSuffix string `json:"derivationSuffix"`
			}
			if json.Unmarshal([]byte(o.CustomInstructions), &ci) == nil {
				if ci.Payee != "" {
					payeeHex = strings.ToLower(strings.TrimSpace(ci.Payee))
					outIdx = uint32(i)
				}
				if ci.DerivationPrefix != "" {
					derivPrefix = strings.TrimSpace(ci.DerivationPrefix)
				}
				if ci.DerivationSuffix != "" {
					derivSuffix = strings.TrimSpace(ci.DerivationSuffix)
				}
			}
		}
	}
	if g.payeeApprover != nil {
		if err := g.payeeApprover(payeeHex, totalOut); err != nil {
			return nil, err
		}
	}
	if g.approver == nil {
		return nil, errors.New("discovery: operator hub fee approver policy is required before paying BRC-105 termsroute")
	}
	if err := g.approver(g.action, totalOut); err != nil {
		return nil, err
	}
	// Only serialize external wirewallet (:3321) builds under payBuildMu; the embedded wallet's
	// Engine.utxoMu already reserves UTXOs atomically in microseconds without holding a global
	// lock across ARC network round-trips.
	if g.port != nil && g.port.WalletMode() != "embedded" {
		g.port.LockPaymentBuild()
		defer g.port.UnlockPaymentBuild()
	}
	createCtx := ctx
	if g.port != nil &&
		g.port.WalletMode() == "embedded" &&
		g.port.Network() != "memory" &&
		g.port.Network() != "regtest" &&
		totalOut <= g.port.ZeroConfMaxSats() {
		// SpendGuard runs synchronously before returning; Buyer's ARC POST runs on the bounded
		// outgoingBroadcastSem pool while Seller's acceptance.Verifier verifies SPV & submits once.
		createCtx = nwallet.WithAsyncBroadcast(ctx)
	}
	res, err := g.Interface.CreateAction(createCtx, args, originator)
	if err != nil {
		return nil, err
	}
	g.mu.Lock()
	g.lastTxID = res.Txid.String()
	g.lastSats = totalOut
	if payeeHex != "" {
		g.serverIdentity = payeeHex
		g.outputIndex = outIdx
	}
	if derivPrefix != "" {
		g.derivPrefix = derivPrefix
	}
	if derivSuffix != "" {
		g.derivSuffix = derivSuffix
	}
	if len(res.Tx) > 0 {
		g.paymentBEEF = append([]byte(nil), res.Tx...)
	}
	g.mu.Unlock()
	if g.recorder != nil && totalOut > 0 {
		g.recorder(totalOut)
	}
	return res, nil
}

func (g *gatedPaymentWallet) meta() BRC105PaymentMeta {
	g.mu.Lock()
	defer g.mu.Unlock()
	return BRC105PaymentMeta{
		TxID:             g.lastTxID,
		PaidSats:         g.lastSats,
		ServerIdentity:   g.serverIdentity,
		OutputIndex:      g.outputIndex,
		PaymentBEEF:      append([]byte(nil), g.paymentBEEF...),
		DerivationPrefix: g.derivPrefix,
		DerivationSuffix: g.derivSuffix,
	}
}

type brc105CallCtxKey struct{}

// pooledBRC104Wallet dispatches BRC-104 handshake crypto directly to the underlying BRC-100 wallet
// while routing per-request BRC-105 402 CreateAction calls through the caller's context-bound
// gatedPaymentWallet so a single pooled *authhttp.AuthFetch safely serves concurrent callers.
type pooledBRC104Wallet struct {
	sdkwallet.Interface
}

func (w *pooledBRC104Wallet) CreateAction(ctx context.Context, args sdkwallet.CreateActionArgs, originator string) (*sdkwallet.CreateActionResult, error) {
	gw, ok := ctx.Value(brc105CallCtxKey{}).(*gatedPaymentWallet)
	if !ok || gw == nil {
		return nil, errors.New("discovery: missing per-request gatedPaymentWallet context for BRC-105 payment")
	}
	return gw.CreateAction(ctx, args, originator)
}

type authFetchCacheKey struct {
	port      *chain.Port
	transport http.RoundTripper
	timeout   time.Duration
}

const maxPooledAuthFetchClients = 64

var (
	authFetchPoolOnce sync.Once
	authFetchPool     *lru.Cache[authFetchCacheKey, *authhttp.AuthFetch]
)

func getPooledAuthFetch(port *chain.Port, baseHTTP *http.Client) *authhttp.AuthFetch {
	authFetchPoolOnce.Do(func() {
		authFetchPool, _ = lru.New[authFetchCacheKey, *authhttp.AuthFetch](maxPooledAuthFetchClients)
	})
	var tr http.RoundTripper
	timeout := 30 * time.Second
	var checkRedir func(*http.Request, []*http.Request) error
	var jar http.CookieJar
	if baseHTTP != nil {
		tr = baseHTTP.Transport
		if baseHTTP.Timeout > 0 {
			timeout = baseHTTP.Timeout
		}
		checkRedir = baseHTTP.CheckRedirect
		jar = baseHTTP.Jar
	}
	// Do not pool clients carrying custom stateful CheckRedirect closures or CookieJars.
	canPool := authFetchPool != nil && checkRedir == nil && jar == nil
	key := authFetchCacheKey{port: port, transport: tr, timeout: timeout}
	if canPool {
		if existing, ok := authFetchPool.Get(key); ok && existing != nil {
			return existing
		}
	}
	hc := &http.Client{
		Transport:     tr,
		Timeout:       timeout,
		CheckRedirect: checkRedir,
		Jar:           jar,
	}
	pw := &pooledBRC104Wallet{Interface: port.WalletInterface()}
	af := authhttp.New(pw, authhttp.WithHttpClient(hc), authhttp.WithoutLogging())
	if canPool {
		// Race-safe put-if-absent so concurrent cold callers converge on one AuthFetch & Peer session map.
		if existing, ok := authFetchPool.Get(key); ok && existing != nil {
			return existing
		}
		authFetchPool.Add(key, af)
	}
	return af
}

func inspectHeldPayResponse(resp *http.Response) (string, bool) {
	if resp == nil || resp.Body == nil {
		return "", false
	}
	legacy := resp.StatusCode == http.StatusPaymentRequired && resp.Header.Get("x-bsv-payment-version") == ""
	if resp.StatusCode != http.StatusAccepted && !legacy {
		return "", false
	}
	const maxHeldBody = 4 << 10
	body, rerr := io.ReadAll(io.LimitReader(resp.Body, maxHeldBody+1))
	_ = resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(body))
	if rerr != nil {
		return "", false
	}
	var e struct {
		Code        string `json:"code"`
		Description string `json:"description"`
	}
	if json.Unmarshal(body, &e) == nil && e.Code == heldpay.Code {
		return e.Description, true
	}
	return "", false
}

func reconstructHeldPaymentHeader(meta BRC105PaymentMeta, existingHdr string) string {
	if strings.TrimSpace(existingHdr) != "" {
		return existingHdr
	}
	if len(meta.PaymentBEEF) == 0 || meta.DerivationPrefix == "" || meta.DerivationSuffix == "" {
		return ""
	}
	raw, err := json.Marshal(map[string]any{
		"derivationPrefix": meta.DerivationPrefix,
		"derivationSuffix": meta.DerivationSuffix,
		"transaction":      base64.StdEncoding.EncodeToString(meta.PaymentBEEF),
	})
	if err != nil {
		return ""
	}
	return string(raw)
}

// FetchWithBRC104And105 executes an authenticated BRC-104 + BRC-105 HTTP request against a LightBSV
// endpoint using go-sdk's official `authhttp.AuthFetch` and `bcommon/heldpay` hold detection.
func FetchWithBRC104And105(
	ctx context.Context,
	port *chain.Port,
	baseHTTP *http.Client,
	approver HubFeeApprover,
	recorder HubFeeRecorder,
	action string,
	method string,
	targetURL string,
	headers map[string]string,
	body []byte,
) (*http.Response, error) {
	resp, _, err := FetchWithBRC104And105Detailed(ctx, port, baseHTTP, approver, recorder, action, method, targetURL, headers, body)
	return resp, err
}

// FetchWithBRC104And105Detailed is like FetchWithBRC104And105 and also returns the locally created
// BRC-29 payment metadata (`TxID`, `PaidSats`, `ServerIdentity`).
func FetchWithBRC104And105Detailed(
	ctx context.Context,
	port *chain.Port,
	baseHTTP *http.Client,
	approver HubFeeApprover,
	recorder HubFeeRecorder,
	action string,
	method string,
	targetURL string,
	headers map[string]string,
	body []byte,
) (*http.Response, BRC105PaymentMeta, error) {
	return FetchWithBRC104And105PayeeCheck(ctx, port, baseHTTP, approver, nil, recorder, action, method, targetURL, headers, body)
}

// FetchWithBRC104And105PayeeCheck executes an authenticated BRC-104 + BRC-105 HTTP request while
// enforcing payeeApprover against the server's BRC-105 payee identity BEFORE signing any payment.
func FetchWithBRC104And105PayeeCheck(
	ctx context.Context,
	port *chain.Port,
	baseHTTP *http.Client,
	approver HubFeeApprover,
	payeeApprover PayeeApprover,
	recorder HubFeeRecorder,
	action string,
	method string,
	targetURL string,
	headers map[string]string,
	body []byte,
) (*http.Response, BRC105PaymentMeta, error) {
	if port == nil || port.WalletInterface() == nil {
		return nil, BRC105PaymentMeta{}, errors.New("discovery: BRC-100 wallet required for BRC-104/105 request")
	}
	gw := &gatedPaymentWallet{
		Interface:     port.WalletInterface(),
		port:          port,
		action:        action,
		approver:      approver,
		payeeApprover: payeeApprover,
		recorder:      recorder,
	}
	af := getPooledAuthFetch(port, baseHTTP)
	callCtx := context.WithValue(ctx, brc105CallCtxKey{}, gw)

	var preSuppliedPay string
	hdrCopy := make(map[string]string, len(headers))
	for k, v := range headers {
		hdrCopy[k] = v
		if strings.EqualFold(k, "x-bsv-payment") {
			preSuppliedPay = v
		}
	}
	resp, err := af.Fetch(callCtx, targetURL, &authhttp.SimplifiedFetchRequestOptions{
		Method:  method,
		Headers: hdrCopy,
		Body:    body,
	})
	meta := gw.meta()
	if err != nil {
		return nil, meta, err
	}
	why, held := inspectHeldPayResponse(resp)
	if !held {
		return resp, meta, nil
	}
	heldPayHdr := reconstructHeldPaymentHeader(meta, preSuppliedPay)
	if heldPayHdr == "" {
		return resp, meta, nil
	}
	// Attempt zero-double-pay resend if the payment mines within ctx deadline.
	tx, ok := parseHeldPaymentTx(heldPayHdr)
	if !ok {
		return resp, meta, fmt.Errorf("termsroute payment held for confirmation: %s", why)
	}
	_ = resp.Body.Close()
	if err := waitPortTxMined(ctx, port, tx); err != nil {
		return nil, meta, fmt.Errorf("termsroute payment %s held (%s) and not yet mined: %w", tx.TxID().String(), why, err)
	}
	heldPayHdr = refreshHeldPaymentBEEF(heldPayHdr, tx)
	hdrCopy["x-bsv-payment"] = heldPayHdr
	resp2, err2 := af.Fetch(callCtx, targetURL, &authhttp.SimplifiedFetchRequestOptions{
		Method:  method,
		Headers: hdrCopy,
		Body:    body,
	})
	return resp2, gw.meta(), err2
}

func parseHeldPaymentTx(rawHdr string) (*transaction.Transaction, bool) {
	var p struct {
		Transaction string `json:"transaction"`
	}
	if json.Unmarshal([]byte(rawHdr), &p) != nil || p.Transaction == "" {
		return nil, false
	}
	beef, err := base64.StdEncoding.DecodeString(p.Transaction)
	if err != nil {
		return nil, false
	}
	_, tx, _, err := guard.ParseBEEF(beef, guard.DefaultBound)
	if err != nil || tx == nil {
		return nil, false
	}
	return tx, true
}

// refreshHeldPaymentBEEF re-encodes tx (now carrying its mined MerklePath) into the BRC-105
// x-bsv-payment JSON header so stateless SPV & termsroute servers accept the retry without
// an extra chain-view RPC round-trip. Falls back to rawHdr unchanged on any encoding error.
func refreshHeldPaymentBEEF(rawHdr string, tx *transaction.Transaction) string {
	if tx == nil || tx.MerklePath == nil {
		return rawHdr
	}
	minedBEEF, err := tx.AtomicBEEF(false)
	if err != nil || len(minedBEEF) == 0 {
		return rawHdr
	}
	var m map[string]any
	if json.Unmarshal([]byte(rawHdr), &m) != nil || m == nil {
		return rawHdr
	}
	m["transaction"] = base64.StdEncoding.EncodeToString(minedBEEF)
	updated, err := json.Marshal(m)
	if err != nil {
		return rawHdr
	}
	return string(updated)
}

func waitPortTxMined(ctx context.Context, port *chain.Port, tx *transaction.Transaction) error {
	if tx == nil {
		return errors.New("nil transaction")
	}
	txid := tx.TxID().String()
	t := time.NewTicker(500 * time.Millisecond)
	defer t.Stop()
	for {
		if mp, _, ok, err := port.ProofChecked(ctx, txid); err == nil && ok && mp != nil {
			tx.MerklePath = mp
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
}
