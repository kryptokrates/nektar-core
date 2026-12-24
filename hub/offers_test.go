package hub

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
)

func signTestOffer(t *testing.T, priv *ec.PrivateKey, o RulebookServiceOffer) RulebookServiceOffer {
	t.Helper()
	o.ProviderPubHex = hex.EncodeToString(priv.PubKey().Compressed())
	if o.PayeePubHex == "" {
		o.PayeePubHex = o.ProviderPubHex
	}
	hHex, digest, err := ComputeOfferManifestHash(o)
	if err != nil {
		t.Fatalf("ComputeOfferManifestHash: %v", err)
	}
	sig, err := priv.Sign(digest)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	o.ManifestHash = hHex
	o.ManifestSigHex = hex.EncodeToString(sig.Serialize())
	return o
}

func TestHubOffersManifestSSRFAndRevocation(t *testing.T) {
	n, err := NewNode(Config{
		Network: "memory",
		DataDir: t.TempDir(),
	})
	if err != nil {
		t.Fatalf("hub.NewNode: %v", err)
	}
	defer func() { _ = n.Close() }()
	h := n.Handler()

	// 1. BRC-180 /manifest.json advertises metanet.nektar.offers + BRC-105.
	manRec := httptest.NewRecorder()
	h.ServeHTTP(manRec, httptest.NewRequest(http.MethodGet, "/manifest.json", nil))
	if manRec.Code != http.StatusOK || !strings.Contains(manRec.Body.String(), `"nektar-rulebook-capability/v1"`) || !strings.Contains(manRec.Body.String(), `"BRC-105"`) {
		t.Fatalf("manifest.json missing offers/BRC-105 metadata: %d %s", manRec.Code, manRec.Body.String())
	}

	// 2. SSRF guard blocks metadata IP & private/http URLs on mainnet.
	if err := ValidateOfferEndpointURL("http://169.254.169.254/latest/meta-data", "main"); err == nil {
		t.Fatal("expected SSRF rejection for AWS metadata IP on main")
	}
	if err := ValidateOfferEndpointURL("http://127.0.0.1:18420/v1/adjudicate", "main"); err == nil {
		t.Fatal("expected SSRF rejection for loopback on main")
	}
	if err := ValidateOfferEndpointURL("https://judge.example.com/v1/adjudicate", "main"); err != nil {
		t.Fatalf("expected public HTTPS URL allowed on main: %v", err)
	}

	// 3. Publish signed pay-per-use offer.
	priv, _ := ec.NewPrivateKey()
	offer := signTestOffer(t, priv, RulebookServiceOffer{
		Schema:            RulebookCapabilityManifestSchema,
		ID:                "mica_oracle",
		Title:             "MiCA Transfer Compliance Oracle",
		Summary:           "Pay-per-use MiCA travel rule & sanction checks.",
		Shard:             "mica-oracle",
		AdjudicateURL:     "http://127.0.0.1:18428/v1/adjudicate",
		MaxPublicTier:     25,
		VerdictPriceSats:  25,
		PaymentProtocol:   "BRC-105",
		RulesRoot:         strings.Repeat("a", 64),
		ABoxMode:          "anchored_tip",
		Version:           1,
		Status:            "active",
		SupportedVerdicts: []string{"PROVEN", "DENIED", "UNPROVABLE"},
		QueryCapabilities: []QueryCapability{
			{Predicate: "allow_transfer", Arity: 3, Kind: "permission", Tier: 25, PlainSummary: "ALLOW transfer(S, R, Amt)"},
		},
		HonestyBoundary: "Tier > 25 is secret; Tier <= 25 uses on-demand selective disclosure.",
		IssuedAt:        time.Now().Unix(),
		ExpiresAt:       time.Now().Add(24 * time.Hour).Unix(),
	})

	raw, _ := json.Marshal(offer)
	req := httptest.NewRequest(http.MethodPost, "/v1/offers", bytes.NewReader(raw))
	req.RemoteAddr = "127.0.0.1:41000"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /v1/offers failed: %d %s", rec.Code, rec.Body.String())
	}

	// 4. Tampered signature must fail closed (400).
	tampered := offer
	tampered.VerdictPriceSats = 1
	tampered.Version = 2
	rawTampered, _ := json.Marshal(tampered)
	tReq := httptest.NewRequest(http.MethodPost, "/v1/offers", bytes.NewReader(rawTampered))
	tReq.RemoteAddr = "127.0.0.1:41000"
	tRec := httptest.NewRecorder()
	h.ServeHTTP(tRec, tReq)
	if tRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for tampered offer manifest, got %d %s", tRec.Code, tRec.Body.String())
	}

	// 5. Duplicate version must fail with 409 Conflict.
	dupReq := httptest.NewRequest(http.MethodPost, "/v1/offers", bytes.NewReader(raw))
	dupReq.RemoteAddr = "127.0.0.1:41000"
	dupRec := httptest.NewRecorder()
	h.ServeHTTP(dupRec, dupReq)
	if dupRec.Code != http.StatusConflict {
		t.Fatalf("expected 409 on non-increasing version, got %d %s", dupRec.Code, dupRec.Body.String())
	}

	// 6. Free GET /v1/offers/{id}/manifest returns signed Capability Manifest.
	mRec := httptest.NewRecorder()
	h.ServeHTTP(mRec, httptest.NewRequest(http.MethodGet, "/v1/offers/mica_oracle/manifest", nil))
	if mRec.Code != http.StatusOK || !strings.Contains(mRec.Body.String(), `"allow_transfer"`) {
		t.Fatalf("GET /v1/offers/mica_oracle/manifest failed: %d %s", mRec.Code, mRec.Body.String())
	}

	// 7. DELETE /v1/offers/{id} revokes offer -> 410 Gone on manifest, absent from list.
	delReq := httptest.NewRequest(http.MethodDelete, "/v1/offers/mica_oracle", nil)
	delReq.RemoteAddr = "127.0.0.1:41000"
	delRec := httptest.NewRecorder()
	h.ServeHTTP(delRec, delReq)
	if delRec.Code != http.StatusOK {
		t.Fatalf("DELETE /v1/offers/mica_oracle failed: %d %s", delRec.Code, delRec.Body.String())
	}
	mGone := httptest.NewRecorder()
	h.ServeHTTP(mGone, httptest.NewRequest(http.MethodGet, "/v1/offers/mica_oracle/manifest", nil))
	if mGone.Code != http.StatusGone {
		t.Fatalf("expected 410 Gone after revocation, got %d", mGone.Code)
	}
}
