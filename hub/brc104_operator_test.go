package hub_test

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	authhttp "github.com/bsv-blockchain/go-sdk/auth/clients/authhttp"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/kryptokrates/nektar-core/hub"
	policy "github.com/kryptokrates/nektar-core/guard"
)

type proxyFFTransport struct {
	next http.RoundTripper
	ip   string
}

func (p proxyFFTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	cloned := r.Clone(r.Context())
	cloned.Header.Set("X-Forwarded-For", p.ip)
	rt := p.next
	if rt == nil {
		rt = http.DefaultTransport
	}
	return rt.RoundTrip(cloned)
}

func TestHubOperatorBRC104_MetricsAndTombstone(t *testing.T) {
	ctx := context.Background()

	opPriv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	opPubHex := hex.EncodeToString(opPriv.PubKey().Compressed())
	opWallet, err := sdkwallet.NewCompletedProtoWallet(opPriv)
	if err != nil {
		t.Fatal(err)
	}

	intruderPriv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	intruderWallet, err := sdkwallet.NewCompletedProtoWallet(intruderPriv)
	if err != nil {
		t.Fatal(err)
	}

	denyPath := t.TempDir() + "/deny.txt"
	dl := policy.NewDenyList(denyPath, "", "")
	node, err := hub.NewNode(hub.Config{
		Network:         "memory",
		OperatorPubKeys: []string{opPubHex},
		DenyList:        dl,
		Getenv: func(k string) string {
			if k == "OVERLAY_METRICS_TOKEN" {
				return "prom-static-secret"
			}
			return ""
		},
	})
	if err != nil {
		t.Fatalf("hub.NewNode: %v", err)
	}
	defer node.Close()

	ts := httptest.NewServer(node.Handler())
	defer ts.Close()

	wanClient := &http.Client{Transport: proxyFFTransport{next: ts.Client().Transport, ip: "203.0.113.55"}}
	opAF := authhttp.New(opWallet, authhttp.WithHttpClient(wanClient), authhttp.WithoutLogging())
	intruderAF := authhttp.New(intruderWallet, authhttp.WithHttpClient(wanClient), authhttp.WithoutLogging())

	// 1. Non-allowlisted remote BRC-104 caller MUST be rejected with 403 Forbidden on /metrics & /admin/tombstone.
	resBadMetrics, err := intruderAF.Fetch(ctx, ts.URL+"/metrics", &authhttp.SimplifiedFetchRequestOptions{
		Method: http.MethodGet,
	})
	if err != nil {
		t.Fatalf("intruder Fetch /metrics: %v", err)
	}
	resBadMetrics.Body.Close()
	if resBadMetrics.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for non-operator BRC-104 caller on /metrics, got %d", resBadMetrics.StatusCode)
	}

	tombBody, _ := json.Marshal(map[string]any{
		"entry":  "pubkey:02" + strings.Repeat("aa", 32),
		"reason": "test takedown",
	})
	resBadTomb, err := intruderAF.Fetch(ctx, ts.URL+"/admin/tombstone", &authhttp.SimplifiedFetchRequestOptions{
		Method:  http.MethodPost,
		Headers: map[string]string{"Content-Type": "application/json"},
		Body:    tombBody,
	})
	if err != nil {
		t.Fatalf("intruder Fetch /admin/tombstone: %v", err)
	}
	resBadTomb.Body.Close()
	if resBadTomb.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for non-operator BRC-104 caller on /admin/tombstone, got %d", resBadTomb.StatusCode)
	}

	// 2. Pinned BRC-104 operator identity succeeds remotely on BOTH /metrics and /admin/tombstone without static tokens!
	resOpMetrics, err := opAF.Fetch(ctx, ts.URL+"/metrics", &authhttp.SimplifiedFetchRequestOptions{
		Method: http.MethodGet,
	})
	if err != nil {
		t.Fatalf("operator Fetch /metrics: %v", err)
	}
	rawMetrics, _ := io.ReadAll(resOpMetrics.Body)
	resOpMetrics.Body.Close()
	if resOpMetrics.StatusCode != http.StatusOK || !strings.Contains(string(rawMetrics), "nektar_uptime_seconds") {
		t.Fatalf("expected 200 OK Prometheus payload for BRC-104 operator, got status=%d body=%s", resOpMetrics.StatusCode, string(rawMetrics))
	}

	resOpTomb, err := opAF.Fetch(ctx, ts.URL+"/admin/tombstone", &authhttp.SimplifiedFetchRequestOptions{
		Method:  http.MethodPost,
		Headers: map[string]string{"Content-Type": "application/json"},
		Body:    tombBody,
	})
	if err != nil {
		t.Fatalf("operator Fetch /admin/tombstone: %v", err)
	}
	resOpTomb.Body.Close()
	if resOpTomb.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK on BRC-104 operator /admin/tombstone, got %d", resOpTomb.StatusCode)
	}

	// 3. Stock Prometheus Bearer scraper (`OVERLAY_METRICS_TOKEN`) continues working seamlessly.
	promReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/metrics", nil)
	promReq.Header.Set("X-Forwarded-For", "203.0.113.99")
	promReq.Header.Set("Authorization", "Bearer prom-static-secret")
	promResp, err := ts.Client().Do(promReq)
	if err != nil {
		t.Fatal(err)
	}
	promResp.Body.Close()
	if promResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK for Prometheus Bearer token, got %d", promResp.StatusCode)
	}
}
