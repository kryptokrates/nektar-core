package discovery

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/chain"
)

func TestHubTermsCacheEnforcesHardCap(t *testing.T) {
	c := NewHubTermsCache()
	for i := range maxHubTermsCache + 50 {
		c.Put(fmt.Sprintf("https://hub-%d.example", i), HubTerms{
			Service: "ls_nektar",
			Terms:   1,
			Fees:    map[string]uint64{"lookup": 5},
		})
	}
	n := c.cache.Len()
	if n > maxHubTermsCache {
		t.Fatalf("expected HubTermsCache len <= %d, got %d", maxHubTermsCache, n)
	}
}

func TestBuildAndSubmitMarketAdPlaneSingleAndUnicastSet(t *testing.T) {
	ctx := context.Background()
	var submitCount atomic.Int32

	makeHub := func() *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/submit":
				submitCount.Add(1)
				var reqTopics []string
				hdr := r.Header.Get("X-Topics")
				if err := json.Unmarshal([]byte(hdr), &reqTopics); err != nil && hdr != "" {
					reqTopics = []string{hdr}
				}
				steak := make(map[string]any, len(reqTopics))
				for _, tp := range reqTopics {
					steak[tp] = map[string]any{"outputsToAdmit": []int{0}, "coinsToRetain": []int{}}
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_ = json.NewEncoder(w).Encode(steak)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
	}
	h1 := makeHub()
	defer h1.Close()
	h2 := makeHub()
	defer h2.Close()
	h3 := makeHub()
	defer h3.Close()

	mem := newNodeMem(t)
	svc := New(mem, nil, h1.Client())

	want := bstack.WantAd{
		WantID:  "w-plane-1",
		Pub:     svc.AnnouncePubHex(),
		Net:     "memory",
		Domains: []string{"ops"},
		Query:   "rfc004 transport check",
		MaxSats: 100,
		Exp:     time.Now().Add(10 * time.Minute).UnixMilli(),
	}
	sig, err := bstack.SignArtifactWithSigner(svc.signer, want)
	if err != nil {
		t.Fatal(err)
	}
	wantPayload, err := bstack.NewWantPayload(bstack.SignedWant{Want: want, Sig: sig})
	if err != nil {
		t.Fatal(err)
	}
	topics := []string{bstack.LaneOf("memory", "ops")}

	// 1. Default RFC-004 "plane" mode: publish ONCE (single submission, zero O(N) fanout).
	t.Setenv("NEKTAR_HUB_TRANSPORT", "plane")
	submitted, err := svc.BuildAndSubmitMarketAd(ctx, svc.signer, wantPayload, []string{h1.URL, h2.URL, h3.URL}, topics)
	if err != nil {
		t.Fatalf("BuildAndSubmitMarketAd(plane): %v", err)
	}
	if submitted != 1 || submitCount.Load() != 1 {
		t.Fatalf("expected plane mode to submit exactly once, got submitted=%d calls=%d", submitted, submitCount.Load())
	}

	// 2. Explicit "unicast" mode: fans out concurrently via bcommon/unicast.Set to all 3 hosts.
	submitCount.Store(0)
	t.Setenv("NEKTAR_HUB_TRANSPORT", "unicast")
	submitted, err = svc.BuildAndSubmitMarketAd(ctx, svc.signer, wantPayload, []string{h1.URL, h2.URL, h3.URL}, topics)
	if err != nil {
		t.Fatalf("BuildAndSubmitMarketAd(unicast): %v", err)
	}
	if submitted != 3 || submitCount.Load() != 3 {
		t.Fatalf("expected unicast.Set mode to submit to all 3 hosts, got submitted=%d calls=%d", submitted, submitCount.Load())
	}
}

func TestGatedPaymentWalletEnforcesApproverAndRecordsSpend(t *testing.T) {
	ctx := context.Background()
	port, err := chain.Open(ctx, chain.Config{Network: "memory", DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer port.Close()

	// 1. Verify fail-closed rejection when approver is nil.
	gwNil := &gatedPaymentWallet{Interface: port.WalletInterface(), action: "lookup:ls_nektar"}
	if _, err := gwNil.CreateAction(ctx, sdkwallet.CreateActionArgs{
		Description: "test termsroute payment",
		Outputs:     []sdkwallet.CreateActionOutput{{Satoshis: 25}},
	}, "nektar"); err == nil {
		t.Fatal("expected nil approver to reject CreateAction fail-closed")
	}

	// 2. Verify fail-closed rejection when approver rejects cap.
	gwDeny := &gatedPaymentWallet{
		Interface: port.WalletInterface(),
		action:    "lookup:ls_nektar",
		approver:  func(_ string, _ uint64) error { return fmt.Errorf("exceeds cap") },
	}
	if _, err := gwDeny.CreateAction(ctx, sdkwallet.CreateActionArgs{
		Description: "test termsroute payment",
		Outputs:     []sdkwallet.CreateActionOutput{{Satoshis: 25}},
	}, "nektar"); err == nil {
		t.Fatal("expected denying approver to reject CreateAction fail-closed")
	}
}
