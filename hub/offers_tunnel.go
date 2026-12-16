package hub

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"

	"github.com/kryptokrates/nektar-core/core"
)

const (
	offerTunnelMaxSkewSec       = 60
	offerTunnelMaxReqBodyBytes  = 256 << 10 // 256 KiB buyer query cap
	offerTunnelMaxRespBodyBytes = 4 << 20   // 4 MiB raw reply body cap
	offerTunnelReplyTimeout     = 12 * time.Second
	offerTunnelKeepalivePeriod  = 15 * time.Second
	offerTunnelQueueDepth       = 32
)

var (
	// TagOfferTunnelStreamV1 domain-separates provider SSE reverse-tunnel registration signatures.
	TagOfferTunnelStreamV1 = []byte("nektar:offer-tunnel:v1")
	// TagOfferTunnelReplyV1 domain-separates provider HTTP response replies posted back through the Hub.
	TagOfferTunnelReplyV1 = []byte("nektar:offer-tunnel-reply:v1")
)

// OfferTunnelRequest is pushed from the Hub to a NAT-traversal Provider over SSE.
type OfferTunnelRequest struct {
	ReqID      string            `json:"reqId"`
	OfferID    string            `json:"offerId"`
	Method     string            `json:"method"`     // always "POST"
	Path       string            `json:"path"`       // "/v1/adjudicate" | "/v1/adjudicate/batch"
	Headers    map[string]string `json:"headers"`    // strictly allowlisted buyer headers only
	BodyBase64 string            `json:"bodyBase64"` // raw JSON request body
	ExpiresAt  int64             `json:"expiresAt"`  // unix ms
}

// OfferTunnelReply is posted by the Provider to POST /v1/offers/tunnel/reply after locally evaluating a tunneled query.
type OfferTunnelReply struct {
	ReqID          string            `json:"reqId"`
	ProviderPubHex string            `json:"providerPubHex"`
	StatusCode     int               `json:"statusCode"`
	Headers        map[string]string `json:"headers,omitempty"`
	BodyBase64     string            `json:"bodyBase64"`
	SigHex         string            `json:"sigHex"`
}

// OfferTunnelStreamDigest computes the canonical 32-byte digest signed by a Provider when opening GET /v1/offers/tunnel/stream.
func OfferTunnelStreamDigest(providerPubHex, tsStr, nonce string) []byte {
	return core.DSHA256(core.Concat(
		TagOfferTunnelStreamV1,
		core.Field([]byte(strings.ToLower(strings.TrimSpace(providerPubHex)))),
		core.Field([]byte(strings.TrimSpace(tsStr))),
		core.Field([]byte(strings.TrimSpace(nonce))),
	))
}

// OfferTunnelReplyDigest computes the canonical 32-byte digest signed by a Provider over reqId, statusCode, and SHA256(rawBodyBytes).
func OfferTunnelReplyDigest(providerPubHex, reqID string, statusCode int, rawBodyBytes []byte) []byte {
	bodySum := sha256.Sum256(rawBodyBytes)
	return core.DSHA256(core.Concat(
		TagOfferTunnelReplyV1,
		core.Field([]byte(strings.ToLower(strings.TrimSpace(providerPubHex)))),
		core.Field([]byte(strings.TrimSpace(reqID))),
		core.Field([]byte(strconv.Itoa(statusCode))),
		core.Field(bodySum[:]),
	))
}

type offerTunnelConn struct {
	connID    uint64
	pubHex    string
	sendCh    chan OfferTunnelRequest
	closeCh   chan struct{}
	closeOnce sync.Once
}

func (c *offerTunnelConn) close() {
	c.closeOnce.Do(func() { close(c.closeCh) })
}

type offerTunnelInflight struct {
	providerPubHex string
	replyCh        chan OfferTunnelReply
	rawBody        []byte
}

type offerTunnelBroker struct {
	mu          sync.RWMutex
	conns       map[string]*offerTunnelConn // providerPubHex -> active connection
	inflight    map[string]*offerTunnelInflight
	seenNonces  map[string]int64 // "pub:nonce" -> expiry unix sec
	nextConnID  atomic.Uint64
	closedCh    chan struct{}
	closeOnce   sync.Once
}

func newOfferTunnelBroker() *offerTunnelBroker {
	return &offerTunnelBroker{
		conns:      make(map[string]*offerTunnelConn),
		inflight:   make(map[string]*offerTunnelInflight),
		seenNonces: make(map[string]int64),
		closedCh:   make(chan struct{}),
	}
}

func (b *offerTunnelBroker) Close() {
	b.closeOnce.Do(func() {
		close(b.closedCh)
		b.mu.Lock()
		for _, c := range b.conns {
			c.close()
		}
		b.conns = make(map[string]*offerTunnelConn)
		b.inflight = make(map[string]*offerTunnelInflight)
		b.mu.Unlock()
	})
}

func (b *offerTunnelBroker) checkAndRecordNonce(pubHex, nonce string, nowUnix int64) bool {
	if nonce == "" || len(nonce) > 128 {
		return false
	}
	key := pubHex + ":" + nonce
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.seenNonces) > 4096 {
		for k, exp := range b.seenNonces {
			if exp <= nowUnix {
				delete(b.seenNonces, k)
			}
		}
	}
	if exp, exists := b.seenNonces[key]; exists && exp > nowUnix {
		return false
	}
	b.seenNonces[key] = nowUnix + offerTunnelMaxSkewSec*2
	return true
}

// register atomically attaches a new SSE stream for pubHex, gracefully displacing and closing
// any stale prior connection for the same provider so reconnects never get blocked by half-open sockets.
func (b *offerTunnelBroker) register(pubHex string) *offerTunnelConn {
	c := &offerTunnelConn{
		connID:  b.nextConnID.Add(1),
		pubHex:  pubHex,
		sendCh:  make(chan OfferTunnelRequest, offerTunnelQueueDepth),
		closeCh: make(chan struct{}),
	}
	b.mu.Lock()
	if prev, ok := b.conns[pubHex]; ok && prev != nil {
		prev.close()
	}
	b.conns[pubHex] = c
	b.mu.Unlock()
	return c
}

func (b *offerTunnelBroker) unregister(pubHex string, connID uint64) {
	b.mu.Lock()
	if cur, ok := b.conns[pubHex]; ok && cur != nil && cur.connID == connID {
		delete(b.conns, pubHex)
	}
	b.mu.Unlock()
}

func (b *offerTunnelBroker) dispatch(pubHex string, req OfferTunnelRequest) (*offerTunnelInflight, error) {
	entry := &offerTunnelInflight{
		providerPubHex: pubHex,
		replyCh:        make(chan OfferTunnelReply, 1),
	}
	b.mu.Lock()
	c := b.conns[pubHex]
	if c == nil {
		b.mu.Unlock()
		return nil, errors.New("provider tunnel offline")
	}
	b.inflight[req.ReqID] = entry
	b.mu.Unlock()

	select {
	case c.sendCh <- req:
		return entry, nil
	case <-c.closeCh:
		b.deleteInflight(req.ReqID)
		return nil, errors.New("provider tunnel closed")
	default:
		b.deleteInflight(req.ReqID)
		return nil, errors.New("provider tunnel queue saturated")
	}
}

func (b *offerTunnelBroker) deleteInflight(reqID string) {
	b.mu.Lock()
	delete(b.inflight, reqID)
	b.mu.Unlock()
}

func (b *offerTunnelBroker) deliverReply(reply OfferTunnelReply, rawBody []byte) (int, error) {
	b.mu.RLock()
	entry, ok := b.inflight[reply.ReqID]
	b.mu.RUnlock()
	if !ok || entry == nil {
		return http.StatusNotFound, errors.New("unknown or expired tunnel reqId")
	}
	expectedPub := entry.providerPubHex
	if reply.ProviderPubHex != "" && !strings.EqualFold(strings.TrimSpace(reply.ProviderPubHex), expectedPub) {
		return http.StatusForbidden, errors.New("reply providerPubHex does not match target offer provider")
	}
	pub, _, err := core.ParseStrictCompressedPubKey(expectedPub)
	if err != nil {
		return http.StatusInternalServerError, fmt.Errorf("invalid expected provider pubkey: %w", err)
	}
	sigBytes, err := hex.DecodeString(strings.TrimSpace(reply.SigHex))
	if err != nil || len(sigBytes) == 0 {
		return http.StatusForbidden, errors.New("invalid hex reply sigHex")
	}
	sig, err := ec.ParseDERSignature(sigBytes)
	if err != nil {
		return http.StatusForbidden, fmt.Errorf("invalid DER reply signature: %w", err)
	}
	digest := OfferTunnelReplyDigest(expectedPub, reply.ReqID, reply.StatusCode, rawBody)
	if !sig.Verify(digest, pub) {
		return http.StatusForbidden, errors.New("tunnel reply ECDSA signature verification failed")
	}

	// Atomically remove reqId from inflight map ONLY after cryptographic verification passes.
	b.mu.Lock()
	popped, stillPresent := b.inflight[reply.ReqID]
	if stillPresent {
		delete(b.inflight, reply.ReqID)
	}
	b.mu.Unlock()
	if !stillPresent || popped == nil {
		return http.StatusConflict, errors.New("tunnel reqId already completed")
	}
	popped.rawBody = rawBody
	select {
	case popped.replyCh <- reply:
	default:
	}
	return http.StatusOK, nil
}

func (n *Node) getOfferTunnel() *offerTunnelBroker {
	n.offerTunnelMu.Lock()
	defer n.offerTunnelMu.Unlock()
	if n.offerTunnel == nil {
		n.offerTunnel = newOfferTunnelBroker()
	}
	return n.offerTunnel
}

var (
	tunnelInboundHeaderAllowlist = []string{
		"Content-Type",
		"Accept",
		"X-Bsv-Payment",
		"X-Nektar-Checkout-Token",
	}
	tunnelOutboundHeaderAllowlist = []string{
		"Content-Type",
		"X-Bsv-Payment-Version",
		"X-Bsv-Payment-Satoshis-Required",
		"X-Bsv-Payment-Derivation-Prefix",
		"X-Bsv-Payment-Satoshis-Paid",
		"X-Bsv-Payment-Txid",
		"X-Nektar-Payee-Pubkey",
		"X-Nektar-Payment-Protocol",
		"X-Nektar-Checkout-Url",
		"X-Nektar-Offer-Id",
		"X-Nektar-Offer-Rules-Root",
		"X-Nektar-Batch-Count",
	}
)

func (n *Node) handleOfferTunnelStream(w http.ResponseWriter, r *http.Request) {
	pubHex := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Nektar-Tunnel-Pub")))
	tsStr := strings.TrimSpace(r.Header.Get("X-Nektar-Tunnel-Ts"))
	nonce := strings.TrimSpace(r.Header.Get("X-Nektar-Tunnel-Nonce"))
	sigHex := strings.TrimSpace(r.Header.Get("X-Nektar-Tunnel-Sig"))

	if pubHex == "" || tsStr == "" || nonce == "" || sigHex == "" {
		writeJSON(w, http.StatusUnauthorized, map[string]string{
			"code":  "ERR_TUNNEL_AUTH_MISSING",
			"error": "tunnel stream requires X-Nektar-Tunnel-{Pub,Ts,Nonce,Sig} headers",
		})
		return
	}
	pub, _, err := core.ParseStrictCompressedPubKey(pubHex)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"code": "ERR_TUNNEL_AUTH_INVALID", "error": "invalid provider pubkey"})
		return
	}
	tsUnix, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"code": "ERR_TUNNEL_AUTH_INVALID", "error": "invalid tunnel timestamp"})
		return
	}
	nowUnix := time.Now().Unix()
	if tsUnix < nowUnix-offerTunnelMaxSkewSec || tsUnix > nowUnix+offerTunnelMaxSkewSec {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"code": "ERR_TUNNEL_AUTH_EXPIRED", "error": "tunnel auth timestamp outside 60s skew window"})
		return
	}
	sigBytes, err := hex.DecodeString(sigHex)
	if err != nil || len(sigBytes) == 0 {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"code": "ERR_TUNNEL_AUTH_INVALID", "error": "invalid hex tunnel signature"})
		return
	}
	sig, err := ec.ParseDERSignature(sigBytes)
	if err != nil || !sig.Verify(OfferTunnelStreamDigest(pubHex, tsStr, nonce), pub) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"code": "ERR_TUNNEL_AUTH_FAILED", "error": "tunnel stream signature verification failed"})
		return
	}
	broker := n.getOfferTunnel()
	if !broker.checkAndRecordNonce(pubHex, nonce, nowUnix) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"code": "ERR_TUNNEL_NONCE_REPLAY", "error": "tunnel auth nonce replayed"})
		return
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "streaming unsupported by response writer"})
		return
	}
	_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})

	conn := broker.register(pubHex)
	defer broker.unregister(pubHex, conn.connID)

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprintf(w, "event: ready\ndata: {\"ok\":true,\"providerPubHex\":%q}\n\n", pubHex)
	flusher.Flush()

	ticker := time.NewTicker(offerTunnelKeepalivePeriod)
	defer ticker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-conn.closeCh:
			return
		case <-broker.closedCh:
			return
		case <-ticker.C:
			if _, err := fmt.Fprint(w, ": ping\n\n"); err != nil {
				return
			}
			flusher.Flush()
		case req := <-conn.sendCh:
			payload, jErr := json.Marshal(req)
			if jErr != nil {
				continue
			}
			if _, err := fmt.Fprintf(w, "event: request\ndata: %s\n\n", payload); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

func (n *Node) handleOfferTunnelReply(w http.ResponseWriter, r *http.Request) {
	maxPayload := int64((offerTunnelMaxRespBodyBytes*4)/3 + (64 << 10))
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxPayload+1))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "failed to read tunnel reply body"})
		return
	}
	if int64(len(raw)) > maxPayload {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "tunnel reply exceeds 4 MiB body cap"})
		return
	}
	var reply OfferTunnelReply
	if err := json.Unmarshal(raw, &reply); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("decode tunnel reply: %v", err)})
		return
	}
	if strings.TrimSpace(reply.ReqID) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing reqId"})
		return
	}
	if reply.StatusCode < 100 || reply.StatusCode > 599 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid statusCode"})
		return
	}
	bodyBytes, err := base64.StdEncoding.DecodeString(reply.BodyBase64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid base64 bodyBase64"})
		return
	}
	if len(bodyBytes) > offerTunnelMaxRespBodyBytes {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "decoded tunnel reply exceeds 4 MiB"})
		return
	}
	status, dErr := n.getOfferTunnel().deliverReply(reply, bodyBytes)
	if dErr != nil {
		writeJSON(w, status, map[string]string{"error": dErr.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "reqId": reply.ReqID})
}

func (n *Node) handleOfferTunnelRelay(w http.ResponseWriter, r *http.Request, targetPath string) {
	id := strings.ToLower(strings.TrimSpace(r.PathValue("id")))
	if !hubOfferIDRe.MatchString(id) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid offer id"})
		return
	}
	if targetPath != "/v1/adjudicate" && targetPath != "/v1/adjudicate/batch" {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "disallowed tunnel relay path"})
		return
	}

	n.offersMu.RLock()
	offer, exists := n.offers[id]
	n.offersMu.RUnlock()
	if !exists {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "offer not found"})
		return
	}
	if offer.Status == "revoked" {
		writeJSON(w, http.StatusGone, map[string]string{"code": "ERR_OFFER_REVOKED", "error": "offer revoked by provider"})
		return
	}
	if offer.ExpiresAt <= time.Now().Unix() {
		writeJSON(w, http.StatusGone, map[string]string{"code": "ERR_OFFER_EXPIRED", "error": "offer expired"})
		return
	}
	if !offer.TunnelMode {
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"code":  "ERR_OFFER_TUNNEL_DISABLED",
			"error": "offer is not published in reverse-tunnel mode; call adjudicateUrl directly",
		})
		return
	}

	bodyBytes, err := io.ReadAll(io.LimitReader(r.Body, offerTunnelMaxReqBodyBytes+1))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "failed to read request body"})
		return
	}
	if len(bodyBytes) > offerTunnelMaxReqBodyBytes {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "tunneled adjudication request exceeds 256 KiB cap"})
		return
	}

	fwdHeaders := make(map[string]string, len(tunnelInboundHeaderAllowlist))
	for _, hName := range tunnelInboundHeaderAllowlist {
		if v := strings.TrimSpace(r.Header.Get(hName)); v != "" {
			fwdHeaders[hName] = v
		}
	}
	if fwdHeaders["Content-Type"] == "" {
		fwdHeaders["Content-Type"] = "application/json"
	}

	var rnd [16]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "entropy unavailable"})
		return
	}
	reqID := hex.EncodeToString(rnd[:])
	tReq := OfferTunnelRequest{
		ReqID:      reqID,
		OfferID:    id,
		Method:     http.MethodPost,
		Path:       targetPath,
		Headers:    fwdHeaders,
		BodyBase64: base64.StdEncoding.EncodeToString(bodyBytes),
		ExpiresAt:  time.Now().Add(offerTunnelReplyTimeout).UnixMilli(),
	}

	broker := n.getOfferTunnel()
	entry, dErr := broker.dispatch(strings.ToLower(strings.TrimSpace(offer.ProviderPubHex)), tReq)
	if dErr != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{
			"code":  "ERR_OFFER_PROVIDER_OFFLINE",
			"error": dErr.Error(),
		})
		return
	}
	defer broker.deleteInflight(reqID)

	timer := time.NewTimer(offerTunnelReplyTimeout)
	defer timer.Stop()

	select {
	case <-r.Context().Done():
		return
	case <-broker.closedCh:
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{
			"code":  "ERR_OFFER_PROVIDER_OFFLINE",
			"error": "hub shutting down",
		})
		return
	case <-timer.C:
		writeJSON(w, http.StatusGatewayTimeout, map[string]string{
			"code":  "ERR_OFFER_TUNNEL_TIMEOUT",
			"error": "provider tunnel did not reply within timeout",
		})
		return
	case reply := <-entry.replyCh:
		for _, hName := range tunnelOutboundHeaderAllowlist {
			for k, v := range reply.Headers {
				if strings.EqualFold(k, hName) && strings.TrimSpace(v) != "" {
					w.Header().Set(hName, v)
					break
				}
			}
		}
		if w.Header().Get("Content-Type") == "" {
			w.Header().Set("Content-Type", "application/json")
		}
		w.WriteHeader(reply.StatusCode)
		_, _ = w.Write(entry.rawBody)
	}
}
