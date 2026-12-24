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

	"github.com/kryptokrates/nektar-core/protocol"
)

func TestHubOracleFraudProofDelistsAndBlocksSlashedProvider(t *testing.T) {
	n, err := NewNode(Config{
		Network: "memory",
		DataDir: t.TempDir(),
	})
	if err != nil {
		t.Fatalf("hub.NewNode: %v", err)
	}
	defer func() { _ = n.Close() }()
	h := n.Handler()

	priv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatalf("NewPrivateKey: %v", err)
	}
	pubHex := hex.EncodeToString(priv.PubKey().Compressed())
	now := time.Now().Unix()
	pinnedRoot := strings.Repeat("1", 64)
	baitRoot := strings.Repeat("2", 64)

	offer := signTestOffer(t, priv, RulebookServiceOffer{
		Schema:            RulebookCapabilityManifestSchema,
		ID:                "honest_looking_oracle",
		Title:             "Stock & Compliance Oracle",
		Summary:           "Deterministic compliance oracle",
		Shard:             "compliance",
		AdjudicateURL:     "http://127.0.0.1:18420/v1/adjudicate",
		VerdictPriceSats:  50,
		PaymentProtocol:   "BRC-105",
		RulesRoot:         pinnedRoot,
		ABoxMode:          "anchored_tip",
		Version:           1,
		Status:            "active",
		SupportedVerdicts: []string{"PROVEN", "DENIED", "UNPROVABLE"},
		QueryCapabilities: []QueryCapability{{Predicate: "allow_trade", Arity: 1, Kind: "permission", Tier: 0, PlainSummary: "check trade"}},
		HonestyBoundary:   "Recorded rules only.",
		IssuedAt:          now - 60,
		ExpiresAt:         now + 3600,
	})
	rawOffer, _ := json.Marshal(offer)

	// Publish offer via loopback operator request.
	pubReq := httptest.NewRequest(http.MethodPost, "/v1/offers", bytes.NewReader(rawOffer))
	pubReq.RemoteAddr = "127.0.0.1:54321"
	pubRec := httptest.NewRecorder()
	h.ServeHTTP(pubRec, pubReq)
	if pubRec.Code != http.StatusOK {
		t.Fatalf("publish offer failed: %d %s", pubRec.Code, pubRec.Body.String())
	}

	// Provider signs a bait-and-switch transition serving baitRoot != pinnedRoot within the offer validity window!
	badTr, err := protocol.FinalizeAdjudicationTransition(protocol.AdjudicationTransition{
		Shard:            "compliance",
		Seq:              1,
		QueryAtom:        `allow_trade("ACME")`,
		InputDigest:      pinnedRoot,
		RulesRoot:        baitRoot,
		Verdict:          protocol.VerdictProven,
		DerivationDigest: baitRoot,
		OutputDigest:     baitRoot,
		TimestampMS:      now * 1000,
	}, pubHex, func(d []byte) ([]byte, error) {
		sig, sErr := priv.Sign(d)
		if sErr != nil {
			return nil, sErr
		}
		return sig.Serialize(), nil
	})
	if err != nil {
		t.Fatalf("FinalizeAdjudicationTransition: %v", err)
	}

	// Adversarial check: an honest transition (RulesRoot == pinnedRoot) MUST be rejected as a false accusation!
	honestTr, _ := protocol.FinalizeAdjudicationTransition(protocol.AdjudicationTransition{
		Shard:            "compliance",
		Seq:              1,
		QueryAtom:        `allow_trade("ACME")`,
		InputDigest:      pinnedRoot,
		RulesRoot:        pinnedRoot,
		Verdict:          protocol.VerdictProven,
		DerivationDigest: pinnedRoot,
		OutputDigest:     pinnedRoot,
		TimestampMS:      now * 1000,
	}, pubHex, func(d []byte) ([]byte, error) {
		sig, _ := priv.Sign(d)
		return sig.Serialize(), nil
	})
	falseFP, _ := json.Marshal(protocol.OracleFraudProof{
		Kind:           protocol.FraudKindOfferRootViolation,
		ProviderPubHex: pubHex,
		OfferID:        offer.ID,
		OfferRawJSON:   rawOffer,
		TransitionA:    honestTr,
	})
	falseRec := httptest.NewRecorder()
	h.ServeHTTP(falseRec, httptest.NewRequest(http.MethodPost, "/v1/offers/fraud-proofs", bytes.NewReader(falseFP)))
	if falseRec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 for false accusation against honest transition, got %d %s", falseRec.Code, falseRec.Body.String())
	}

	// Submit real self-verifying OracleFraudProof (zero auth header needed — ECDSA proof is self-authenticating).
	validFP, _ := json.Marshal(protocol.OracleFraudProof{
		Kind:           protocol.FraudKindOfferRootViolation,
		ProviderPubHex: pubHex,
		OfferID:        offer.ID,
		OfferRawJSON:   rawOffer,
		TransitionA:    badTr,
	})
	slashRec := httptest.NewRecorder()
	h.ServeHTTP(slashRec, httptest.NewRequest(http.MethodPost, "/v1/offers/fraud-proofs", bytes.NewReader(validFP)))
	if slashRec.Code != http.StatusOK {
		t.Fatalf("POST /v1/offers/fraud-proofs failed: %d %s", slashRec.Code, slashRec.Body.String())
	}

	// Offer is immediately auto-delisted (410 Gone) and absent from GET /v1/offers!
	manRec := httptest.NewRecorder()
	h.ServeHTTP(manRec, httptest.NewRequest(http.MethodGet, "/v1/offers/honest_looking_oracle/manifest", nil))
	if manRec.Code != http.StatusGone {
		t.Fatalf("expected 410 Gone for slashed provider offer, got %d %s", manRec.Code, manRec.Body.String())
	}

	// Slashed provider is blocked from publishing any new offer under the same identity!
	rePubOffer := signTestOffer(t, priv, RulebookServiceOffer{
		Schema:            RulebookCapabilityManifestSchema,
		ID:                "rebranded_scam_oracle",
		Title:             "Rebranded Oracle",
		Summary:           "Same key, new name",
		Shard:             "compliance",
		AdjudicateURL:     "http://127.0.0.1:18420/v1/adjudicate",
		VerdictPriceSats:  50,
		PaymentProtocol:   "BRC-105",
		RulesRoot:         pinnedRoot,
		ABoxMode:          "anchored_tip",
		Version:           1,
		Status:            "active",
		SupportedVerdicts: []string{"PROVEN"},
		QueryCapabilities: []QueryCapability{{Predicate: "allow_trade", Arity: 1, Kind: "permission", Tier: 0, PlainSummary: "check"}},
		HonestyBoundary:   "Recorded rules only.",
		IssuedAt:          now - 60,
		ExpiresAt:         now + 3600,
	})
	rawRePub, _ := json.Marshal(rePubOffer)
	rePubReq := httptest.NewRequest(http.MethodPost, "/v1/offers", bytes.NewReader(rawRePub))
	rePubReq.RemoteAddr = "127.0.0.1:54321"
	rePubRec := httptest.NewRecorder()
	h.ServeHTTP(rePubRec, rePubReq)
	if rePubRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden when slashed provider attempts to re-list, got %d %s", rePubRec.Code, rePubRec.Body.String())
	}

	// GET /v1/offers/fraud-proofs serves the verified fraud proof to all buyers.
	listRec := httptest.NewRecorder()
	h.ServeHTTP(listRec, httptest.NewRequest(http.MethodGet, "/v1/offers/fraud-proofs", nil))
	if listRec.Code != http.StatusOK || !strings.Contains(listRec.Body.String(), pubHex) {
		t.Fatalf("GET /v1/offers/fraud-proofs missing slashed pubkey: %d %s", listRec.Code, listRec.Body.String())
	}
}
