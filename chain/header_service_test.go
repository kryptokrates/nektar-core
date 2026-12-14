package chain

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/lightwebinc/bcommon/headers"
)

type stubHeaderWitness struct {
	tip uint32
	hdr map[uint32]headers.Header
}

func (s *stubHeaderWitness) CurrentHeight(_ context.Context) (uint32, error) { return s.tip, nil }
func (s *stubHeaderWitness) HeaderAt(_ context.Context, h uint32) (*headers.Header, error) {
	v, ok := s.hdr[h]
	if !ok {
		return nil, headers.ErrUnknownHeight
	}
	cp := v
	return &cp, nil
}
func (s *stubHeaderWitness) IsValidRootForHeight(_ context.Context, root *chainhash.Hash, h uint32) (bool, error) {
	v, ok := s.hdr[h]
	if !ok || root == nil {
		return false, nil
	}
	return v.MerkleRoot == *root, nil
}

func TestSovereignHeaderStoreAndAnchorClient(t *testing.T) {
	ctx := context.Background()
	var root100 chainhash.Hash
	root100[0] = 0xAA
	root100[31] = 0x55

	hdrMap := make(map[uint32]headers.Header)
	var prev chainhash.Hash
	for h := uint32(94); h <= 100; h++ {
		var mr chainhash.Hash
		if h == 100 {
			mr = root100
		} else {
			mr[0] = byte(h)
		}
		hdr := mineStubHeader(h, prev, mr, 1700000000+h*600)
		hdrMap[h] = *hdr
		prev = hdr.Hash
	}
	stub := &stubHeaderWitness{
		tip: 100,
		hdr: hdrMap,
	}
	wt, err := NewWitnessedTracker("regtest", []NamedWitness{{
		Name:   "stub",
		Origin: "http://stub.local",
		Kind:   headers.BlockHeadersService,
		Source: stub,
	}})
	if err != nil {
		t.Fatalf("NewWitnessedTracker: %v", err)
	}
	if _, err := wt.HeaderAt(ctx, 100); err != nil {
		t.Fatalf("warm WitnessedTracker HeaderAt(100): %v", err)
	}

	port := &Port{witnessed: wt, tracker: wt}
	ts := httptest.NewServer(port.HeaderStoreHandler())
	defer ts.Close()

	anchor := NewHeaderAnchorClient(ts.URL, ts.Client())
	tip, err := anchor.CurrentHeight(ctx)
	if err != nil || tip != 100 {
		t.Fatalf("CurrentHeight: got (%d, %v), want (100, nil)", tip, err)
	}
	ok, err := anchor.IsValidRootForHeight(ctx, &root100, 100)
	if err != nil || !ok {
		t.Fatalf("IsValidRootForHeight(valid): got (%v, %v), want (true, nil)", ok, err)
	}
	var wrongRoot chainhash.Hash
	wrongRoot[0] = 0xFF
	ok, err = anchor.IsValidRootForHeight(ctx, &wrongRoot, 100)
	if err != nil || ok {
		t.Fatalf("IsValidRootForHeight(wrong): got (%v, %v), want (false, nil)", ok, err)
	}
	if _, err := anchor.HeaderAt(ctx, 999); !errors.Is(err, headers.ErrUnknownHeight) {
		t.Fatalf("HeaderAt(999): got %v, want ErrUnknownHeight", err)
	}
}

func TestValidateHeaderIndependenceAnchor(t *testing.T) {
	if err := ValidateHeaderIndependence("testnet", "anchor:https://nektar.run/hub,woc:test", "woc:test", "broadcaster:test"); err != nil {
		t.Fatalf("testnet anchor+woc validation failed: %v", err)
	}
	if err := ValidateHeaderIndependence("testnet", "anchor:https://nektar.run/hub", "woc:test", "broadcaster:test"); err == nil {
		t.Fatalf("expected single-witness anchor-only testnet validation to fail closed")
	}
	if err := ValidateHeaderIndependence("main", "anchor:https://nektar.run/hub,woc:main", "woc:main", "broadcaster:main"); err != nil {
		t.Fatalf("mainnet anchor+woc validation failed: %v", err)
	}
	if err := ValidateHeaderIndependence("main", "anchor:https://nektar.run/hub,anchor:https://nektar.run/hub", "woc:main", "broadcaster:main"); err == nil {
		t.Fatalf("expected duplicate anchor origin error on mainnet")
	}
	// DEV-04 & DEV-09 (Paper 008 §4): loopback BRC-135 lane:http://127.0.0.1:9178 succeeds on live networks,
	// while a single REMOTE lane:https://... still fails closed.
	if err := ValidateHeaderIndependence("testnet", "lane:http://127.0.0.1:9178", "woc:test", "broadcaster:test"); err != nil {
		t.Fatalf("expected loopback BRC-135 lane to pass on testnet, got: %v", err)
	}
	if err := ValidateHeaderIndependence("main", "lane:http://[::1]:9178", "woc:main", "broadcaster:main"); err != nil {
		t.Fatalf("expected IPv6 loopback BRC-135 lane to pass on mainnet, got: %v", err)
	}
	if err := ValidateHeaderIndependence("main", "lane:https://remote.example:9178", "woc:main", "broadcaster:main"); err == nil {
		t.Fatalf("expected single remote lane: witness to fail closed on mainnet")
	}
}

func TestDEV09_HeaderStoreDistinguishesLaneVsAnchorSource(t *testing.T) {
	ctx := context.Background()
	hdrMap := make(map[uint32]headers.Header)
	var prev chainhash.Hash
	for h := uint32(94); h <= 100; h++ {
		var mr chainhash.Hash
		mr[0] = byte(h)
		hdr := mineStubHeader(h, prev, mr, 1700000000+h*600)
		hdrMap[h] = *hdr
		prev = hdr.Hash
	}

	// Upstream sovereign lane server reporting source="lane".
	laneWT, err := NewWitnessedTracker("regtest", []NamedWitness{{
		Name:          "lane:http://127.0.0.1:9178",
		Origin:        "http://127.0.0.1:9178",
		Kind:          headers.BlockHeadersService,
		Source:        &stubHeaderWitness{tip: 100, hdr: hdrMap},
		SovereignLane: true,
	}})
	if err != nil {
		t.Fatalf("NewWitnessedTracker(lane): %v", err)
	}
	laneSrv := httptest.NewServer(NewHeaderStoreHandler(laneWT, laneWT.CurrentHeight))
	defer laneSrv.Close()

	resp, err := http.Get(laneSrv.URL + "/v1/root/100")
	if err != nil {
		t.Fatalf("GET /v1/root/100: %v", err)
	}
	var got SovereignHeaderJSON
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatalf("decode /v1/root/100: %v", err)
	}
	_ = resp.Body.Close()
	if got.Source != "lane" {
		t.Fatalf("expected source=\"lane\" from sovereign BRC-135 witness, got %q", got.Source)
	}

	// Downstream client pointing at the lane store preserves "lane" provenance!
	downCli := NewHeaderAnchorClient(laneSrv.URL, laneSrv.Client())
	downCli.IsLane = true
	_, downSrc, err := downCli.HeaderAtWithSource(ctx, 100)
	if err != nil || downSrc != "lane" {
		t.Fatalf("expected downstream HeaderAtWithSource to report \"lane\", got (%q, %v)", downSrc, err)
	}
	laneHits, _ := laneWT.SourceCounts()
	if laneHits == 0 {
		t.Fatalf("expected laneHits > 0, got %d", laneHits)
	}
}
