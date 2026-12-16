package hub

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHubPackPublishListAndFetch(t *testing.T) {
	n, err := NewNode(Config{
		Network: "memory",
		DataDir: t.TempDir(),
	})
	if err != nil {
		t.Fatalf("hub.New: %v", err)
	}
	defer func() { _ = n.Close() }()

	h := n.Handler()
	sampleZip := []byte("PK\x03\x04fake-signed-lawbook-zip-payload")
	body, _ := json.Marshal(map[string]any{
		"pack": HubRulebookPack{
			ID:        "wallet_spend_guard",
			Title:     "Spending Limit Guard",
			Summary:   "Hard cap for autonomous spending.",
			Category:  "Money & Payments",
			Shard:     "pack/wallet_spend_guard",
			PriceSats: 0,
		},
		"zipBase64": base64.StdEncoding.EncodeToString(sampleZip),
	})

	req := httptest.NewRequest(http.MethodPost, "/v1/packs", bytes.NewReader(body))
	req.RemoteAddr = "127.0.0.1:42424"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /v1/packs status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Non-loopback unauthenticated publish must fail closed with 403.
	remoteReq := httptest.NewRequest(http.MethodPost, "/v1/packs", bytes.NewReader(body))
	remoteReq.RemoteAddr = "203.0.113.10:42424"
	remoteRec := httptest.NewRecorder()
	h.ServeHTTP(remoteRec, remoteReq)
	if remoteRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthenticated remote POST /v1/packs, got %d", remoteRec.Code)
	}

	// GET /v1/packs lists the pack cleanly.
	listRec := httptest.NewRecorder()
	h.ServeHTTP(listRec, httptest.NewRequest(http.MethodGet, "/v1/packs", nil))
	if listRec.Code != http.StatusOK || !bytes.Contains(listRec.Body.Bytes(), []byte("wallet_spend_guard")) {
		t.Fatalf("GET /v1/packs failed: %d %s", listRec.Code, listRec.Body.String())
	}

	// GET /v1/packs/{id} returns zipBase64 for free packs.
	getRec := httptest.NewRecorder()
	h.ServeHTTP(getRec, httptest.NewRequest(http.MethodGet, "/v1/packs/wallet_spend_guard", nil))
	if getRec.Code != http.StatusOK || !bytes.Contains(getRec.Body.Bytes(), []byte("zipBase64")) {
		t.Fatalf("GET /v1/packs/wallet_spend_guard failed: %d %s", getRec.Code, getRec.Body.String())
	}
}
