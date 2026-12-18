package chain

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/broadcaster"
	"github.com/lightwebinc/bcommon/chainview"
	"github.com/lightwebinc/bcommon/nodeapi"
	"github.com/sony/gobreaker/v2"

	nwallet "github.com/kryptokrates/nektar-core/wallet"
)

// BroadcasterOptions configures the single streamlined BSV Broadcaster skeleton.
type BroadcasterOptions struct {
	APIKey  string
	RPCUser string
	RPCPass string
	Client  *http.Client
}

// BSVBroadcaster is Nektar's single streamlined transaction broadcasting skeleton,
// sending BRC-30 Extended Format (EF) directly to Arcade v2 / ARC endpoints in a single HTTP RTT
// (Paper 007 §9), with EWMA fastest-healthy endpoint selection, per-endpoint gobreaker circuit
// breakers, and ARC /txs batch support.
type BSVBroadcaster struct {
	endpoints []*broadcaster.Arc
	breakers  []*gobreaker.CircuitBreaker[any]
	urls      []string
	ewmaNs    []atomic.Int64 // smoothed RTT in nanoseconds (0 = unmeasured)
	failUntil []atomic.Int64 // unix nanos until failed endpoint is de-prioritized
	nextIdx   atomic.Uint64
}

var (
	_                            nwallet.Broadcaster = (*BSVBroadcaster)(nil)
	defaultBroadcasterHTTPClient                     = &http.Client{Timeout: 30 * time.Second}
)

// rpcBroadcaster adapts a local bitcoind/Teranode RPC endpoint for regtest under the same Broadcaster interface.
type rpcBroadcaster struct {
	url string
	rpc *nodeapi.RPC
}

var _ nwallet.Broadcaster = (*rpcBroadcaster)(nil)

func (r *rpcBroadcaster) Name() string { return "rpc:" + r.url }

func (r *rpcBroadcaster) Broadcast(ctx context.Context, tx *transaction.Transaction) error {
	if tx == nil {
		return errors.New("chain: nil transaction")
	}
	_, err := r.rpc.SendRawTransaction(ctx, tx.Hex())
	return err
}

func (r *rpcBroadcaster) Proof(_ context.Context, _ string) (*transaction.MerklePath, uint32, bool, error) {
	return nil, 0, false, nil
}

// ParseBroadcaster parses a single or comma-separated settlement spec into Nektar's single
// nwallet.Broadcaster skeleton plus the list of HTTP BSV Broadcaster base URLs (for /policy fee quotes).
//
// Supported specs:
//   - broadcaster:main | arcade:main                 -> official US + EU BSV Broadcaster endpoints
//   - broadcaster:testnet | arcade:test              -> official Testnet3 BSV Broadcaster endpoint
//   - broadcaster:https://host | arcade:https://host -> BSV Broadcaster instance (yours or public)
//   - arc:https://host[/v1]                          -> ARC-compatible instance (/v1 added if bare path)
//   - https://host                                   -> BSV Broadcaster base URL directly
//   - comma-separated combinations of the above      -> round-robin + failover BSVBroadcaster
//   - rpc:http://node:port                           -> local regtest RPC sendrawtransaction
func ParseBroadcaster(spec string, opts BroadcasterOptions) (nwallet.Broadcaster, []string, error) {
	norm := NormalizeSettleSpec(spec)
	parts := splitSpecs(norm)
	if len(parts) == 0 {
		return nil, nil, errors.New("chain: empty broadcaster spec")
	}

	// Local regtest RPC single endpoint.
	if len(parts) == 1 && strings.HasPrefix(parts[0], "rpc:") {
		rawURL := strings.TrimSpace(strings.TrimPrefix(parts[0], "rpc:"))
		if err := validateHTTPURL(rawURL); err != nil {
			return nil, nil, fmt.Errorf("chain: bad rpc broadcaster spec %q: %w", parts[0], err)
		}
		rpc := &nodeapi.RPC{
			URL:    rawURL,
			User:   opts.RPCUser,
			Pass:   opts.RPCPass,
			Client: opts.Client,
		}
		return &rpcBroadcaster{url: rawURL, rpc: rpc}, nil, nil
	}

	endpoints := make([]*broadcaster.Arc, 0, len(parts))
	urls := make([]string, 0, len(parts))
	seen := make(map[string]bool, len(parts))

	for _, part := range parts {
		apiURL, err := parseBroadcasterHTTPURL(part)
		if err != nil {
			return nil, nil, err
		}
		if seen[apiURL] {
			continue
		}
		seen[apiURL] = true
		arcClient := &broadcaster.Arc{
			ApiUrl: apiURL,
			ApiKey: opts.APIKey,
		}
		if opts.Client != nil {
			arcClient.Client = opts.Client
		}
		endpoints = append(endpoints, arcClient)
		urls = append(urls, apiURL)
	}
	if len(endpoints) == 0 {
		return nil, nil, fmt.Errorf("chain: no valid BSV Broadcaster endpoints in %q", spec)
	}
	breakers := make([]*gobreaker.CircuitBreaker[any], len(endpoints))
	for i, ep := range endpoints {
		breakers[i] = gobreaker.NewCircuitBreaker[any](gobreaker.Settings{
			Name:        "arc:" + ep.ApiUrl,
			MaxRequests: 2,
			Interval:    30 * time.Second,
			Timeout:     10 * time.Second,
			ReadyToTrip: func(counts gobreaker.Counts) bool {
				return counts.ConsecutiveFailures >= 5
			},
		})
	}
	return &BSVBroadcaster{
		endpoints: endpoints,
		breakers:  breakers,
		urls:      urls,
		ewmaNs:    make([]atomic.Int64, len(endpoints)),
		failUntil: make([]atomic.Int64, len(endpoints)),
	}, urls, nil
}

func parseBroadcasterHTTPURL(item string) (string, error) {
	s := strings.TrimSpace(item)
	var rawURL string
	appendV1 := false
	switch {
	case strings.HasPrefix(s, "broadcaster:"):
		rawURL = strings.TrimPrefix(s, "broadcaster:")
	case strings.HasPrefix(s, "arcade:"):
		rawURL = strings.TrimPrefix(s, "arcade:")
	case strings.HasPrefix(s, "arc:"):
		rawURL = strings.TrimPrefix(s, "arc:")
		appendV1 = true
	case strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://"):
		rawURL = s
	default:
		return "", fmt.Errorf("chain: unsupported broadcaster spec %q (use broadcaster:URL, arcade:URL, or rpc:URL)", item)
	}
	if err := validateHTTPURL(rawURL); err != nil {
		return "", fmt.Errorf("chain: bad broadcaster URL %q: %w", item, err)
	}
	u, _ := url.Parse(rawURL)
	if appendV1 && strings.Trim(u.Path, "/") == "" {
		u.Path = "/v1"
	}
	return strings.TrimRight(u.String(), "/"), nil
}

func validateHTTPURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return err
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("must be an http or https URL")
	}
	return nil
}

// Name returns a human-readable identifier for this BSV Broadcaster configuration.
func (b *BSVBroadcaster) Name() string {
	if len(b.urls) == 1 {
		return "broadcaster:" + b.urls[0]
	}
	return fmt.Sprintf("broadcaster:%s(+%d)", b.urls[0], len(b.urls)-1)
}

// encodeTxForArcade returns BRC-30 Extended Format hex whenever all inputs have hydrated
// SourceTransaction outputs (Paper 007 §9: never strip EF back to raw hex when parent outputs
// are in hand), falling back to standard BRC-12 raw hex otherwise.
func encodeTxForArcade(tx *transaction.Transaction) string {
	if tx == nil {
		return ""
	}
	if len(tx.Inputs) > 0 {
		if efHex, err := tx.EFHex(); err == nil && efHex != "" {
			return efHex
		}
	}
	return tx.Hex()
}

// endpointOrder ranks healthy broadcaster endpoints by lowest EWMA RTT first, de-prioritizing
// recently failed or circuit-open endpoints while probing unmeasured endpoints once on startup.
func (b *BSVBroadcaster) endpointOrder() []int {
	n := len(b.endpoints)
	order := make([]int, n)
	for i := range n {
		order[i] = i
	}
	if n <= 1 {
		return order
	}
	nowNs := time.Now().UnixNano()
	seq := b.nextIdx.Add(1) - 1
	score := func(idx int) int64 {
		if idx < len(b.breakers) && b.breakers[idx].State() == gobreaker.StateOpen {
			return 1<<62 + int64(idx)
		}
		if idx < len(b.failUntil) && b.failUntil[idx].Load() > nowNs {
			return 1<<61 + int64(idx)
		}
		ewma := int64(0)
		if idx < len(b.ewmaNs) {
			ewma = b.ewmaNs[idx].Load()
		}
		if ewma == 0 {
			// Probe unmeasured endpoints in order during cold start (respecting round-robin tie-break).
			return int64((uint64(idx) + seq) % uint64(n))
		}
		return ewma + 1000
	}
	// Insertion sort (n is typically 2-4).
	for i := 1; i < n; i++ {
		cur := order[i]
		curS := score(cur)
		j := i - 1
		for j >= 0 && score(order[j]) > curS {
			order[j+1] = order[j]
			j--
		}
		order[j+1] = cur
	}
	return order
}

func (b *BSVBroadcaster) recordEndpointRTT(idx int, d time.Duration) {
	if idx < 0 || idx >= len(b.ewmaNs) {
		return
	}
	ns := max(d.Nanoseconds(), int64(time.Microsecond))
	prev := b.ewmaNs[idx].Load()
	if prev == 0 {
		b.ewmaNs[idx].Store(ns)
		return
	}
	// EWMA alpha = 0.25
	b.ewmaNs[idx].Store((prev*3 + ns) / 4)
}

func (b *BSVBroadcaster) markEndpointTransientFail(idx int) {
	if idx < 0 || idx >= len(b.failUntil) {
		return
	}
	b.failUntil[idx].Store(time.Now().Add(30 * time.Second).UnixNano())
}

// Broadcast submits tx in BRC-30 Extended Format (EF) directly to Arcade v2 / ARC endpoints
// in a single HTTP RTT, preferring the fastest healthy endpoint (EWMA RTT) with automatic
// failover on transport/timeout/429/5xx errors.
func (b *BSVBroadcaster) Broadcast(ctx context.Context, tx *transaction.Transaction) error {
	if tx == nil {
		return errors.New("chain: nil transaction")
	}
	n := len(b.endpoints)
	if n == 0 {
		return errors.New("chain: no BSV Broadcaster endpoints configured")
	}
	order := b.endpointOrder()

	var lastTransportErr error
	for _, idx := range order {
		if ctx.Err() != nil {
			return fmt.Errorf("%w: %w", nwallet.ErrBroadcastUnknown, ctx.Err())
		}
		ep := b.endpoints[idx]
		var cb *gobreaker.CircuitBreaker[any]
		if idx < len(b.breakers) {
			cb = b.breakers[idx]
		}
		t0 := time.Now()
		done, retryErr, fatalErr := b.broadcastOnEndpoint(ctx, ep, cb, tx)
		if done {
			b.recordEndpointRTT(idx, time.Since(t0))
			return nil
		}
		if fatalErr != nil {
			return fatalErr
		}
		if retryErr != nil {
			if _, ok := errors.AsType[*orphanMempoolError](retryErr); !ok {
				b.markEndpointTransientFail(idx)
			}
			lastTransportErr = retryErr
		}
	}
	if lastTransportErr != nil {
		return fmt.Errorf("%w: all BSV Broadcaster endpoints failed (last: %w)", nwallet.ErrBroadcastUnknown, lastTransportErr)
	}
	return fmt.Errorf("%w: broadcast failed", nwallet.ErrBroadcastUnknown)
}

type arcSingleResp struct {
	Status      int    `json:"status"`
	TxID        string `json:"txid"`
	TxStatus    string `json:"txStatus"`
	Title       string `json:"title"`
	Detail      string `json:"detail"`
	ExtraInfo   string `json:"extraInfo"`
	Description string `json:"description"`
}

func isAcceptedArcadeStatus(st string) bool {
	switch strings.ToUpper(strings.TrimSpace(st)) {
	case "SEEN_MULTIPLE_NODES", "SEEN_ON_NETWORK", "ACCEPTED_BY_NETWORK", "STUMP_PROCESSING",
		"MINED", "CONFIRMED", "IMMUTABLE", "SUCCESS",
		"RECEIVED", "STORED", "QUEUED", "ANNOUNCED_TO_NETWORK", "REQUESTED_BY_NETWORK", "SENT_TO_NETWORK":
		return true
	}
	return false
}

func isRefusedArcadeStatus(st string) bool {
	switch strings.ToUpper(strings.TrimSpace(st)) {
	case "REJECTED", "DOUBLE_SPEND_ATTEMPTED", "INVALID", "MALFORMED":
		return true
	}
	return false
}

func isOrphanArcadeStatus(st string) bool {
	switch strings.ToUpper(strings.TrimSpace(st)) {
	case "SEEN_IN_ORPHAN_MEMPOOL", "ORPHAN", "MINED_IN_STALE_BLOCK":
		return true
	}
	return false
}

type orphanMempoolError struct {
	msg string
}

func (e *orphanMempoolError) Error() string { return e.msg }

func collectTopologicalSourceParents(tx *transaction.Transaction) []*transaction.Transaction {
	if tx == nil {
		return nil
	}
	visited := make(map[string]bool)
	var out []*transaction.Transaction
	var visit func(cur *transaction.Transaction, depth int)
	visit = func(cur *transaction.Transaction, depth int) {
		if cur == nil || depth > 64 {
			return
		}
		for _, inp := range cur.Inputs {
			if inp == nil || inp.SourceTransaction == nil {
				continue
			}
			p := inp.SourceTransaction
			pid := p.TxID().String()
			if visited[pid] {
				continue
			}
			visited[pid] = true
			visit(p, depth+1)
			out = append(out, p)
		}
	}
	visit(tx, 0)
	return out
}

// EndpointHealthSnapshot reports the live circuit-breaker and latency state of one ARC settler URL.
type EndpointHealthSnapshot struct {
	URL          string  `json:"url"`
	BreakerState string  `json:"breakerState"` // closed | half-open | open
	EWMARTTMs    float64 `json:"ewmaRttMs"`
	Degraded     bool    `json:"degraded"`
}

// EndpointHealth returns live health telemetry across all configured ARC endpoints.
func (b *BSVBroadcaster) EndpointHealth() []EndpointHealthSnapshot {
	if b == nil {
		return nil
	}
	now := time.Now().UnixNano()
	out := make([]EndpointHealthSnapshot, 0, len(b.endpoints))
	for i, ep := range b.endpoints {
		if ep == nil {
			continue
		}
		st := "closed"
		degraded := false
		if i < len(b.breakers) && b.breakers[i] != nil {
			switch b.breakers[i].State() {
			case gobreaker.StateOpen:
				st = "open"
				degraded = true
			case gobreaker.StateHalfOpen:
				st = "half-open"
				degraded = true
			}
		}
		if i < len(b.failUntil) && b.failUntil[i].Load() > now {
			degraded = true
		}
		var rttMs float64
		if i < len(b.ewmaNs) {
			rttMs = float64(b.ewmaNs[i].Load()) / float64(time.Millisecond)
		}
		out = append(out, EndpointHealthSnapshot{
			URL:          ep.ApiUrl,
			BreakerState: st,
			EWMARTTMs:    rttMs,
			Degraded:     degraded,
		})
	}
	return out
}

func (b *BSVBroadcaster) broadcastOnEndpoint(ctx context.Context, ep *broadcaster.Arc, cb *gobreaker.CircuitBreaker[any], tx *transaction.Transaction) (bool, error, error) {
	if cb != nil && cb.State() == gobreaker.StateOpen {
		return false, fmt.Errorf("%s: circuit breaker open", ep.ApiUrl), nil
	}
	rawTx := encodeTxForArcade(tx)
	txid := tx.TxID().String()
	statusCode, respBody, reqErr := postSingleTxWithBreaker(ctx, ep, cb, rawTx)
	if errors.Is(reqErr, gobreaker.ErrOpenState) || errors.Is(reqErr, gobreaker.ErrTooManyRequests) {
		return false, fmt.Errorf("%s: %w", ep.ApiUrl, reqErr), nil
	}
	if reqErr != nil {
		return false, fmt.Errorf("%s: %w", ep.ApiUrl, reqErr), nil
	}
	done, retryErr, fatalErr := b.interpretSingleTxResponse(ctx, ep, txid, statusCode, respBody)
	var oe *orphanMempoolError
	if !done && fatalErr == nil && errors.As(retryErr, &oe) {
		parents := collectTopologicalSourceParents(tx)
		if len(parents) > 0 {
			for _, anc := range parents {
				_, _, _ = postSingleTxWithBreaker(ctx, ep, cb, anc.Hex())
			}
			statusCode2, respBody2, reqErr2 := postSingleTxWithBreaker(ctx, ep, cb, rawTx)
			if reqErr2 == nil {
				return b.interpretSingleTxResponse(ctx, ep, txid, statusCode2, respBody2)
			}
		}
	}
	return done, retryErr, fatalErr
}

func isRetryableEndpointHTTPStatus(code int) bool {
	switch code {
	case http.StatusUnauthorized,
		http.StatusForbidden,
		http.StatusNotFound,
		http.StatusMethodNotAllowed,
		http.StatusGone,
		http.StatusTooManyRequests:
		return true
	default:
		return code >= 500
	}
}

func postSingleTxWithBreaker(ctx context.Context, ep *broadcaster.Arc, cb *gobreaker.CircuitBreaker[any], rawTx string) (int, []byte, error) {
	doPost := func() (int, []byte, error) {
		payload, err := json.Marshal(arcBatchReq{RawTx: rawTx})
		if err != nil {
			return 0, nil, err
		}
		reqURL := strings.TrimRight(ep.ApiUrl, "/") + "/tx"
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, reqURL, bytes.NewReader(payload))
		if err != nil {
			return 0, nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		if ep.ApiKey != "" {
			req.Header.Set("Authorization", "Bearer "+ep.ApiKey)
		}
		cli := ep.Client
		if cli == nil {
			cli = defaultBroadcasterHTTPClient
		}
		resp, err := cli.Do(req)
		if err != nil {
			return 0, nil, err
		}
		body, rErr := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		_ = resp.Body.Close()
		if rErr != nil {
			return resp.StatusCode, nil, rErr
		}
		return resp.StatusCode, body, nil
	}
	if cb == nil {
		return doPost()
	}
	var (
		code int
		body []byte
	)
	_, cbErr := cb.Execute(func() (any, error) {
		var err error
		code, body, err = doPost()
		if err != nil {
			return nil, err
		}
		if isRetryableEndpointHTTPStatus(code) {
			return nil, fmt.Errorf("HTTP %d", code)
		}
		return nil, nil
	})
	if cbErr != nil && code == 0 {
		return 0, nil, cbErr
	}
	return code, body, nil
}

func (b *BSVBroadcaster) interpretSingleTxResponse(ctx context.Context, ep *broadcaster.Arc, txid string, statusCode int, body []byte) (bool, error, error) {
	var parsed arcSingleResp
	_ = json.Unmarshal(body, &parsed)
	detail := strings.TrimSpace(strings.Join([]string{parsed.Title, parsed.Detail, parsed.ExtraInfo, parsed.Description}, " "))
	if detail == "" {
		detail = strings.TrimSpace(string(body))
	}
	if nwallet.IsAlreadyKnownBroadcastError(errors.New(detail)) {
		return true, nil, nil
	}
	if isOrphanArcadeStatus(parsed.TxStatus) {
		return false, &orphanMempoolError{msg: fmt.Sprintf("%s [%s]: %s", ep.ApiUrl, parsed.TxStatus, detail)}, nil
	}
	if isRefusedArcadeStatus(parsed.TxStatus) {
		return false, nil, fmt.Errorf("arcade refused (%s) tx %s [%s]: %s", ep.ApiUrl, txid, parsed.TxStatus, detail)
	}
	if statusCode >= 200 && statusCode < 300 {
		if parsed.TxID != "" && !strings.EqualFold(strings.TrimSpace(parsed.TxID), txid) {
			return false, nil, fmt.Errorf("broadcaster %s acknowledged %s, expected %s", ep.ApiUrl, parsed.TxID, txid)
		}
		if parsed.TxStatus == "" || isAcceptedArcadeStatus(parsed.TxStatus) {
			return true, nil, nil
		}
		if accepted, refusedErr := b.resolveInvalidResponseStatus(ctx, ep, txid, detail); accepted || refusedErr != nil {
			return accepted, nil, refusedErr
		}
		return false, fmt.Errorf("%s [%s]: %s", ep.ApiUrl, parsed.TxStatus, detail), nil
	}
	if isRetryableEndpointHTTPStatus(statusCode) {
		return false, fmt.Errorf("%s [HTTP %d]: %s", ep.ApiUrl, statusCode, detail), nil
	}
	f := &transaction.BroadcastFailure{
		Code:        fmt.Sprintf("%d", statusCode),
		Description: detail,
	}
	if isRetryableBroadcasterFailure(f) {
		return false, fmt.Errorf("%s [HTTP %d]: %s", ep.ApiUrl, statusCode, detail), nil
	}
	return false, nil, fmt.Errorf("arcade refused (%s) tx %s [HTTP %d]: %s", ep.ApiUrl, txid, statusCode, detail)
}

func (b *BSVBroadcaster) resolveInvalidResponseStatus(ctx context.Context, ep *broadcaster.Arc, txid, fallbackDesc string) (bool, error) {
	st, extra, ok := b.queryEndpointStatus(ctx, ep, txid)
	if !ok {
		return false, nil
	}
	if isAcceptedArcadeStatus(st) {
		return true, nil
	}
	if isRefusedArcadeStatus(st) {
		if extra == "" {
			extra = fallbackDesc
		}
		return false, fmt.Errorf("arcade refused (%s) tx %s [%s]: %s", ep.ApiUrl, txid, st, extra)
	}
	return false, nil
}

// Status queries configured BSV Broadcaster endpoints (fastest healthy first) for immediate
// network propagation status of txid without sleeping for third-party block explorers.
func (b *BSVBroadcaster) Status(ctx context.Context, txid string) (accepted bool, txStatus string, err error) {
	if ctx.Err() != nil {
		return false, "", ctx.Err()
	}
	for _, idx := range b.endpointOrder() {
		ep := b.endpoints[idx]
		if ep == nil {
			continue
		}
		st, extra, ok := b.queryEndpointStatus(ctx, ep, txid)
		if !ok {
			continue
		}
		if isAcceptedArcadeStatus(st) {
			return true, st, nil
		}
		if isRefusedArcadeStatus(st) {
			return false, st, fmt.Errorf("arcade refused (%s) tx %s [%s]: %s", ep.ApiUrl, txid, st, extra)
		}
	}
	return false, "", nil
}

type arcBatchReq struct {
	RawTx string `json:"rawTx"`
}

type arcBatchItemResp struct {
	Status    int    `json:"status"`
	TxID      string `json:"txid"`
	TxStatus  string `json:"txStatus"`
	Title     string `json:"title"`
	Detail    string `json:"detail"`
	ExtraInfo string `json:"extraInfo"`
}

// BroadcastBatch submits up to len(txs) transactions in a single ARC POST /txs batch HTTP request
// (100-400x fewer HTTP roundtrips at 1,000 TPS), automatically falling back to bounded concurrent
// Broadcast calls if an endpoint does not expose /txs (HTTP 404/405).
func (b *BSVBroadcaster) BroadcastBatch(ctx context.Context, txs []*transaction.Transaction) []error {
	errs := make([]error, len(txs))
	if len(txs) == 0 {
		return errs
	}
	if len(txs) == 1 {
		errs[0] = b.Broadcast(ctx, txs[0])
		return errs
	}
	if len(b.endpoints) == 0 {
		for i := range errs {
			errs[i] = errors.New("chain: no BSV Broadcaster endpoints configured")
		}
		return errs
	}
	if batchErrs, ok := b.tryBroadcastBatchHTTP(ctx, txs); ok {
		return batchErrs
	}
	return b.broadcastBatchParallel(ctx, txs)
}

func (b *BSVBroadcaster) tryBroadcastBatchHTTP(ctx context.Context, txs []*transaction.Transaction) ([]error, bool) {
	reqItems := make([]arcBatchReq, len(txs))
	for i, tx := range txs {
		if tx != nil {
			reqItems[i] = arcBatchReq{RawTx: encodeTxForArcade(tx)}
		}
	}
	payload, mErr := json.Marshal(reqItems)
	if mErr != nil {
		return nil, false
	}
	for _, idx := range b.endpointOrder() {
		if idx < len(b.breakers) && b.breakers[idx].State() == gobreaker.StateOpen {
			continue
		}
		ep := b.endpoints[idx]
		t0 := time.Now()
		body, statusCode, err := postBatchToEndpoint(ctx, ep, payload)
		if err != nil {
			b.markEndpointTransientFail(idx)
			continue
		}
		if statusCode == http.StatusNotFound || statusCode == http.StatusMethodNotAllowed {
			// Endpoint only implements single /tx; break out to bounded parallel Broadcast.
			return nil, false
		}
		if statusCode < 200 || statusCode >= 300 {
			if statusCode == http.StatusTooManyRequests || statusCode >= 500 {
				b.markEndpointTransientFail(idx)
			}
			continue
		}
		var items []arcBatchItemResp
		if json.Unmarshal(body, &items) != nil || len(items) != len(txs) {
			continue
		}
		b.recordEndpointRTT(idx, time.Since(t0))
		errs := make([]error, len(txs))
		for i, it := range items {
			errs[i] = classifyBatchItemStatus(ep.ApiUrl, i, it)
		}
		return errs, true
	}
	return nil, false
}

func postBatchToEndpoint(ctx context.Context, ep *broadcaster.Arc, payload []byte) ([]byte, int, error) {
	reqURL := strings.TrimRight(ep.ApiUrl, "/") + "/txs"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, reqURL, bytes.NewReader(payload))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if ep.ApiKey != "" {
		req.Header.Set("Authorization", "Bearer "+ep.ApiKey)
	}
	cli := ep.Client
	if cli == nil {
		cli = defaultBroadcasterHTTPClient
	}
	resp, err := cli.Do(req)
	if err != nil {
		return nil, 0, err
	}
	body, rErr := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	_ = resp.Body.Close()
	return body, resp.StatusCode, rErr
}

func classifyBatchItemStatus(apiURL string, idx int, it arcBatchItemResp) error {
	st := strings.ToUpper(strings.TrimSpace(it.TxStatus))
	switch st {
	case "SEEN_MULTIPLE_NODES", "SEEN_ON_NETWORK", "ACCEPTED_BY_NETWORK",
		"MINED", "CONFIRMED", "IMMUTABLE", "SUCCESS",
		"RECEIVED", "STORED", "QUEUED", "ANNOUNCED_TO_NETWORK", "REQUESTED_BY_NETWORK", "SENT_TO_NETWORK":
		return nil
	default:
		switch {
		case it.Status >= 200 && it.Status < 300 && st == "":
			return nil
		case nwallet.IsAlreadyKnownBroadcastError(errors.New(it.Detail + " " + it.ExtraInfo)):
			return nil
		default:
			return fmt.Errorf("broadcaster %s refused batch tx %d [%s]: %s %s", apiURL, idx, st, it.Title, it.Detail)
		}
	}
}

func (b *BSVBroadcaster) broadcastBatchParallel(ctx context.Context, txs []*transaction.Transaction) []error {
	errs := make([]error, len(txs))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 32)
	for i, tx := range txs {
		wg.Add(1)
		go func(idx int, t *transaction.Transaction) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				errs[idx] = fmt.Errorf("%w: %w", nwallet.ErrBroadcastUnknown, ctx.Err())
				return
			}
			errs[idx] = b.Broadcast(ctx, t)
		}(i, tx)
	}
	wg.Wait()
	return errs
}

type arcStatusPayload struct {
	TxID        string `json:"txid"`
	MerklePath  string `json:"merklePath"`
	BlockHeight uint32 `json:"blockHeight"`
	TxStatus    string `json:"txStatus"`
	ExtraInfo   string `json:"extraInfo"`
}

func (b *BSVBroadcaster) queryEndpointStatus(ctx context.Context, ep *broadcaster.Arc, txid string) (string, string, bool) {
	if ep == nil || txid == "" || ctx.Err() != nil {
		return "", "", false
	}
	reqURL := strings.TrimRight(ep.ApiUrl, "/") + "/tx/" + url.PathEscape(txid)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return "", "", false
	}
	req.Header.Set("Accept", "application/json")
	if ep.ApiKey != "" {
		req.Header.Set("Authorization", "Bearer "+ep.ApiKey)
	}
	cli := ep.Client
	if cli == nil {
		cli = defaultBroadcasterHTTPClient
	}
	resp, err := cli.Do(req)
	if err != nil {
		return "", "", false
	}
	body, rErr := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	_ = resp.Body.Close()
	if rErr != nil || resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", "", false
	}
	var st arcStatusPayload
	if json.Unmarshal(body, &st) != nil {
		return "", "", false
	}
	if st.TxID != "" && !strings.EqualFold(strings.TrimSpace(st.TxID), txid) {
		return "", "", false
	}
	status := strings.TrimSpace(st.TxStatus)
	if status == "" {
		return "", "", false
	}
	return status, strings.TrimSpace(st.ExtraInfo), true
}

const (
	proofStateUnknown      uint8 = 0
	proofStateFound        uint8 = 1
	proofStateKnownUnmined uint8 = 2
	proofStateAnswered404  uint8 = 3
)

// Proof queries configured BSV Broadcaster endpoints (EWMA fastest-healthy first, ctx-aware
// GET /tx/{txid}) for a mined BUMP MerklePath. HTTP 404 or a valid JSON status with empty
// merklePath returns (nil, 0, false, nil) cleanly.
func (b *BSVBroadcaster) Proof(ctx context.Context, txid string) (*transaction.MerklePath, uint32, bool, error) {
	mp, h, state, err := b.ProofWithMempool(ctx, txid)
	return mp, h, state == proofStateFound, err
}

// ProofWithMempool is like Proof but encodes the lookup outcome in state (0=unknown, 1=found,
// 2=authoritatively known unmined in mempool) so callers can skip rate-limited WoC fallbacks.
func (b *BSVBroadcaster) ProofWithMempool(ctx context.Context, txid string) (*transaction.MerklePath, uint32, uint8, error) {
	if ctx.Err() != nil {
		return nil, 0, proofStateUnknown, ctx.Err()
	}
	var lastErr error
	answered := false
	for _, idx := range b.endpointOrder() {
		ep := b.endpoints[idx]
		if ep == nil {
			continue
		}
		if ctx.Err() != nil {
			return nil, 0, proofStateUnknown, ctx.Err()
		}
		gotMP, h, st, qErr := queryEndpointProof(ctx, ep, txid)
		switch st {
		case proofStateFound:
			return gotMP, h, proofStateFound, nil
		case proofStateKnownUnmined:
			return nil, 0, proofStateKnownUnmined, nil
		case proofStateAnswered404:
			answered = true
		}
		if qErr != nil {
			lastErr = qErr
		}
	}
	if answered {
		return nil, 0, proofStateUnknown, nil
	}
	return nil, 0, proofStateUnknown, lastErr
}

func isUnminedMempoolStatus(st string) bool {
	switch strings.ToUpper(strings.TrimSpace(st)) {
	case "SEEN_MULTIPLE_NODES", "SEEN_ON_NETWORK", "ACCEPTED_BY_NETWORK", "STUMP_PROCESSING",
		"RECEIVED", "STORED", "QUEUED", "ANNOUNCED_TO_NETWORK", "REQUESTED_BY_NETWORK", "SENT_TO_NETWORK":
		return true
	}
	return false
}

func queryEndpointProof(ctx context.Context, ep *broadcaster.Arc, txid string) (*transaction.MerklePath, uint32, uint8, error) {
	reqURL := strings.TrimRight(ep.ApiUrl, "/") + "/tx/" + url.PathEscape(txid)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, 0, proofStateUnknown, err
	}
	req.Header.Set("Accept", "application/json")
	if ep.ApiKey != "" {
		req.Header.Set("Authorization", "Bearer "+ep.ApiKey)
	}
	cli := ep.Client
	if cli == nil {
		cli = defaultBroadcasterHTTPClient
	}
	resp, err := cli.Do(req)
	if err != nil {
		return nil, 0, proofStateUnknown, err
	}
	body, rErr := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	_ = resp.Body.Close()
	if rErr != nil {
		return nil, 0, proofStateUnknown, rErr
	}
	if resp.StatusCode == http.StatusNotFound {
		return nil, 0, proofStateAnswered404, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, 0, proofStateUnknown, fmt.Errorf("broadcaster %s status HTTP %d for %s", ep.ApiUrl, resp.StatusCode, txid)
	}
	var st arcStatusPayload
	if jErr := json.Unmarshal(body, &st); jErr != nil {
		return nil, 0, proofStateUnknown, fmt.Errorf("broadcaster %s decode status for %s: %w", ep.ApiUrl, txid, jErr)
	}
	if strings.TrimSpace(st.MerklePath) == "" {
		if isUnminedMempoolStatus(st.TxStatus) {
			return nil, 0, proofStateKnownUnmined, nil
		}
		return nil, 0, proofStateAnswered404, nil
	}
	mp, pErr := transaction.NewMerklePathFromHex(st.MerklePath)
	if pErr != nil {
		return nil, 0, proofStateAnswered404, fmt.Errorf("broadcaster %s invalid merklePath for %s: %w", ep.ApiUrl, txid, pErr)
	}
	h := st.BlockHeight
	if h == 0 {
		h = mp.BlockHeight
	}
	return mp, h, proofStateFound, nil
}

// ClassifyBroadcastRefusal delegates to Lightweb's stock bcommon/chainview.RefusedAnswer
// to distinguish permanent on-chain transaction refusals (double-spend, missing input, invalid script)
// from transient transport or broadcaster outages.
func ClassifyBroadcastRefusal(err error) (string, bool) {
	return chainview.RefusedAnswer(err)
}

func isRetryableBroadcasterFailure(f *transaction.BroadcastFailure) bool {
	if f == nil {
		return true
	}
	if _, refused := chainview.RefusedAnswer(fmt.Errorf("arcade answered %s: %s", strings.TrimSpace(f.Code), f.Description)); refused {
		return false
	}
	switch strings.TrimSpace(f.Code) {
	case "429", "500", "502", "503", "504", "ERR_INVALID_RESPONSE":
		return true
	}
	return nwallet.IsUncertainBroadcastError(errors.New(f.Description))
}
