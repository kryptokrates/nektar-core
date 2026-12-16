package hub

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
)

func TestOfferManifestRequiredInputsSignedHash(t *testing.T) {
	priv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatalf("NewPrivateKey: %v", err)
	}
	offer := signTestOffer(t, priv, RulebookServiceOffer{
		Schema:           RulebookCapabilityManifestSchema,
		ID:               "wire_oracle",
		Title:            "Wire Oracle",
		Summary:          "Checks wire limits",
		Shard:            "wire-oracle",
		AdjudicateURL:    "https://overlay.nektar.run/v1/offers/wire_oracle/adjudicate",
		TunnelMode:       true,
		MaxPublicTier:    25,
		VerdictPriceSats: 5,
		PaymentProtocol:  "BRC-105",
		RulesRoot:        strings.Repeat("a", 64),
		ABoxMode:         "anchored_tip",
		Version:          1,
		Status:           "active",
		SupportedVerdicts: []string{"PROVEN", "DENIED", "UNPROVABLE"},
		QueryCapabilities: []QueryCapability{
			{Predicate: "wire_approved", Arity: 1, Kind: "permission", Tier: 25, PlainSummary: "wire approved"},
		},
		RequiredInputs: []InputFactSpec{
			{
				Predicate:   "input_wire",
				Arity:       3,
				ArgNames:    []string{"TxId", "Bank", "AmountUsd"},
				ArgTypes:    []string{"string", "string", "int64"},
				ExampleAtom: `input_wire("tx_1", "bank_a", 100)`,
			},
		},
		HonestyBoundary: "Selective disclosure up to Tier 25.",
		IssuedAt:        time.Now().Unix(),
		ExpiresAt:       time.Now().Add(24 * time.Hour).Unix(),
	})
	if err := VerifyOfferSignature(offer); err != nil {
		t.Fatalf("VerifyOfferSignature failed: %v", err)
	}
	// Tampering with RequiredInputs must break signature.
	tampered := offer
	tampered.RequiredInputs = []InputFactSpec{{Predicate: "approved_by_cfo", Arity: 1}}
	if err := VerifyOfferSignature(tampered); err == nil {
		t.Fatal("expected VerifyOfferSignature to fail when RequiredInputs is tampered")
	}
	// Tampering with TunnelMode must break signature.
	tampered2 := offer
	tampered2.TunnelMode = false
	if err := VerifyOfferSignature(tampered2); err == nil {
		t.Fatal("expected VerifyOfferSignature to fail when TunnelMode is tampered")
	}
}

func TestHubOfferReverseTunnelEndToEndAuthAndAtomicReconnect(t *testing.T) {
	n, err := NewNode(Config{
		Network: "memory",
		DataDir: t.TempDir(),
	})
	if err != nil {
		t.Fatalf("hub.NewNode: %v", err)
	}
	defer func() { _ = n.Close() }()

	ts := httptest.NewServer(n.Handler())
	defer ts.Close()

	priv, _ := ec.NewPrivateKey()
	pubHex := hex.EncodeToString(priv.PubKey().Compressed())

	// 1. Publish a tunnel-enabled offer on the Hub.
	offer := signTestOffer(t, priv, RulebookServiceOffer{
		Schema:           RulebookCapabilityManifestSchema,
		ID:               "tunnel_oracle",
		Title:            "Tunnel Oracle",
		Summary:          "NAT-traversal paid rulebook",
		Shard:            "tunnel-oracle",
		AdjudicateURL:    ts.URL + "/v1/offers/tunnel_oracle/adjudicate",
		TunnelMode:       true,
		MaxPublicTier:    25,
		VerdictPriceSats: 5,
		PaymentProtocol:  "BRC-105",
		RulesRoot:        strings.Repeat("b", 64),
		ABoxMode:         "anchored_tip",
		Version:          1,
		Status:           "active",
		SupportedVerdicts: []string{"PROVEN", "DENIED", "UNPROVABLE"},
		QueryCapabilities: []QueryCapability{
			{Predicate: "allow_spend", Arity: 1, Kind: "permission", Tier: 25, PlainSummary: "allow spend"},
		},
		HonestyBoundary: "Tier <= 25 selective disclosure.",
		IssuedAt:        time.Now().Unix(),
		ExpiresAt:       time.Now().Add(24 * time.Hour).Unix(),
	})
	rawOffer, _ := json.Marshal(offer)
	pubResp, err := http.Post(ts.URL+"/v1/offers", "application/json", bytes.NewReader(rawOffer))
	if err != nil || pubResp.StatusCode != http.StatusOK {
		t.Fatalf("publish offer: status=%v err=%v", pubResp, err)
	}
	_ = pubResp.Body.Close()

	// 2. Unauthenticated SSE stream must be rejected (401).
	unauthResp, err := http.Get(ts.URL + "/v1/offers/tunnel/stream")
	if err != nil {
		t.Fatalf("unauth stream req: %v", err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated tunnel stream, got %d", unauthResp.StatusCode)
	}

	// 3. Buyer request while provider is offline returns 503 ERR_OFFER_PROVIDER_OFFLINE.
	offResp, err := http.Post(ts.URL+"/v1/offers/tunnel_oracle/adjudicate", "application/json", strings.NewReader(`{"queryAtom":"allow_spend(1)"}`))
	if err != nil {
		t.Fatalf("offline buyer req: %v", err)
	}
	_ = offResp.Body.Close()
	if offResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when provider offline, got %d", offResp.StatusCode)
	}

	openTunnel := func(ctx context.Context, nonce string) (*http.Response, error) {
		tsStr := strconv.FormatInt(time.Now().Unix(), 10)
		sig, _ := priv.Sign(OfferTunnelStreamDigest(pubHex, tsStr, nonce))
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/v1/offers/tunnel/stream", nil)
		req.Header.Set("X-Nektar-Tunnel-Pub", pubHex)
		req.Header.Set("X-Nektar-Tunnel-Ts", tsStr)
		req.Header.Set("X-Nektar-Tunnel-Nonce", nonce)
		req.Header.Set("X-Nektar-Tunnel-Sig", hex.EncodeToString(sig.Serialize()))
		return http.DefaultClient.Do(req)
	}

	// 4. Open Provider SSE stream #1 and verify replayed nonce is rejected.
	ctx1, cancel1 := context.WithCancel(context.Background())
	defer cancel1()
	stream1, err := openTunnel(ctx1, "nonce-1111111111111111")
	if err != nil || stream1.StatusCode != http.StatusOK {
		t.Fatalf("open stream1: err=%v resp=%v", err, stream1)
	}
	replayResp, err := openTunnel(context.Background(), "nonce-1111111111111111")
	if err != nil {
		t.Fatalf("replay stream req: %v", err)
	}
	_ = replayResp.Body.Close()
	if replayResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on replayed tunnel nonce, got %d", replayResp.StatusCode)
	}

	// Wait for stream1 ready event.
	scan1 := bufio.NewScanner(stream1.Body)
	for scan1.Scan() {
		if strings.HasPrefix(scan1.Text(), "data: ") {
			break
		}
	}

	// 5. Open Provider SSE stream #2 with a fresh nonce BEFORE closing stream #1 (atomic displacement!).
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	stream2, err := openTunnel(ctx2, "nonce-2222222222222222")
	if err != nil || stream2.StatusCode != http.StatusOK {
		t.Fatalf("open stream2: err=%v resp=%v", err, stream2)
	}
	defer func() { _ = stream2.Body.Close() }()

	// Stream #1 must be closed promptly by Hub atomic reconnect displacement.
	stream1Done := make(chan struct{})
	go func() {
		defer close(stream1Done)
		for scan1.Scan() {
		}
		_ = stream1.Body.Close()
	}()
	select {
	case <-stream1Done:
	case <-time.After(3 * time.Second):
		t.Fatal("expected stream1 to be atomically closed upon stream2 reconnect")
	}

	// Serve one batch request on stream #2, verifying forged reply rejection & genuine reply delivery + header stripping!
	var wg sync.WaitGroup
	wg.Add(1)
	var seenHeaders map[string]string
	var seenPath string
	go func() {
		defer wg.Done()
		sc := bufio.NewScanner(stream2.Body)
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		var eventType string
		for sc.Scan() {
			line := sc.Text()
			if strings.HasPrefix(line, "event: ") {
				eventType = strings.TrimSpace(strings.TrimPrefix(line, "event: "))
				continue
			}
			if eventType == "request" && strings.HasPrefix(line, "data: ") {
				var treq OfferTunnelRequest
				if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &treq); err != nil {
					t.Errorf("unmarshal tunnel req: %v", err)
					return
				}
				seenHeaders = treq.Headers
				seenPath = treq.Path

				// First attempt a forged signature reply -> must get 403 and NOT pop inflight reqId!
				respBody := []byte(`{"ok":true,"verdict":"PROVEN"}`)
				forgedPriv, _ := ec.NewPrivateKey()
				forgedSig, _ := forgedPriv.Sign(OfferTunnelReplyDigest(pubHex, treq.ReqID, http.StatusOK, respBody))
				forgedReply := OfferTunnelReply{
					ReqID:          treq.ReqID,
					ProviderPubHex: pubHex,
					StatusCode:     http.StatusOK,
					Headers:        map[string]string{"Content-Type": "application/json", "X-Bsv-Payment-Txid": "tx123"},
					BodyBase64:     base64.StdEncoding.EncodeToString(respBody),
					SigHex:         hex.EncodeToString(forgedSig.Serialize()),
				}
				frRaw, _ := json.Marshal(forgedReply)
				frResp, _ := http.Post(ts.URL+"/v1/offers/tunnel/reply", "application/json", bytes.NewReader(frRaw))
				if frResp != nil {
					if frResp.StatusCode != http.StatusForbidden {
						t.Errorf("expected 403 for forged tunnel reply, got %d", frResp.StatusCode)
					}
					_ = frResp.Body.Close()
				}

				// Now send genuine provider-signed reply -> must succeed (200) and wake Buyer!
				goodSig, _ := priv.Sign(OfferTunnelReplyDigest(pubHex, treq.ReqID, http.StatusOK, respBody))
				goodReply := forgedReply
				goodReply.SigHex = hex.EncodeToString(goodSig.Serialize())
				grRaw, _ := json.Marshal(goodReply)
				grResp, err := http.Post(ts.URL+"/v1/offers/tunnel/reply", "application/json", bytes.NewReader(grRaw))
				if err != nil || grResp.StatusCode != http.StatusOK {
					t.Errorf("genuine tunnel reply failed: err=%v resp=%v", err, grResp)
				}
				if grResp != nil {
					_ = grResp.Body.Close()
				}
				return
			}
		}
	}()

	// Buyer sends batch request with both allowlisted payment header AND forbidden Authorization/Cookie headers.
	buyerReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/offers/tunnel_oracle/adjudicate/batch", strings.NewReader(`{"queries":[{"queryAtom":"allow_spend(1)"}]}`))
	buyerReq.Header.Set("Content-Type", "application/json")
	buyerReq.Header.Set("x-bsv-payment", `{"derivationPrefix":"abc"}`)
	buyerReq.Header.Set("Authorization", "Bearer secret-operator-token")
	buyerReq.Header.Set("Cookie", "session=evil")

	buyerResp, err := http.DefaultClient.Do(buyerReq)
	if err != nil {
		t.Fatalf("buyer tunneled batch request: %v", err)
	}
	bodyBytes, _ := io.ReadAll(buyerResp.Body)
	_ = buyerResp.Body.Close()
	cancel2()
	wg.Wait()

	if buyerResp.StatusCode != http.StatusOK || string(bodyBytes) != `{"ok":true,"verdict":"PROVEN"}` {
		t.Fatalf("unexpected buyer response: code=%d body=%s", buyerResp.StatusCode, string(bodyBytes))
	}
	if buyerResp.Header.Get("X-Bsv-Payment-Txid") != "tx123" {
		t.Fatalf("expected X-Bsv-Payment-Txid header relayed, got %q", buyerResp.Header.Get("X-Bsv-Payment-Txid"))
	}
	if seenPath != "/v1/adjudicate/batch" {
		t.Fatalf("expected path /v1/adjudicate/batch, got %q", seenPath)
	}
	if seenHeaders["X-Bsv-Payment"] == "" {
		t.Fatalf("expected X-Bsv-Payment relayed to provider, got %+v", seenHeaders)
	}
	if _, hasAuth := seenHeaders["Authorization"]; hasAuth {
		t.Fatalf("SECURITY VIOLATION: Authorization header was not stripped by Hub tunnel!")
	}
	if _, hasCookie := seenHeaders["Cookie"]; hasCookie {
		t.Fatalf("SECURITY VIOLATION: Cookie header was not stripped by Hub tunnel!")
	}
}
