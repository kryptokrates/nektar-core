package discovery

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/kryptokrates/nektar-core/chain"
	memory "github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/store"
)

func TestDefaultSeedHostsBareOrigins(t *testing.T) {
	seeds := DefaultSeedHosts("testnet")
	if len(seeds) != 2 || seeds[0] != "https://testnet.nektar.run" || seeds[1] != "https://testnet2.nektar.run" {
		t.Fatalf("expected bare-origin testnet seed https://testnet.nektar.run, got %v", seeds)
	}
	mainSeeds := DefaultSeedHosts("main")
	if len(mainSeeds) != 2 || mainSeeds[0] != "https://overlay.nektar.run" || mainSeeds[1] != "https://overlay2.nektar.run" {
		t.Fatalf("expected bare-origin mainnet seeds [https://overlay.nektar.run https://overlay2.nektar.run], got %v", mainSeeds)
	}
}

func TestProbeHubCatalogAndConnectAllReachable(t *testing.T) {
	// 1. Healthy matching-network priced overlay host (`termsroute` on /ls_nektar/terms)
	paidSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/readyz":
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		case "/listTopicManagers":
			_ = json.NewEncoder(w).Encode(map[string]any{"tm_nektar_reg_a": map[string]any{"name": "nektar"}})
		case "/ls_nektar/terms":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"prices": map[string]uint64{
					"history": 5,
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer paidSrv.Close()

	// 2. Healthy matching-network free overlay host
	freeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/readyz":
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		case "/listTopicManagers":
			_ = json.NewEncoder(w).Encode(map[string]any{"tm_nektar_reg_b": map[string]any{"name": "nektar"}})
		case "/ls_nektar/terms":
			_ = json.NewEncoder(w).Encode(map[string]any{"prices": map[string]uint64{}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer freeSrv.Close()

	// 3. Mismatched-network overlay host (mainnet topics on a memory/regtest node -> must NOT be auto-connected!)
	wrongNetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/readyz":
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		case "/listTopicManagers":
			_ = json.NewEncoder(w).Encode(map[string]any{"tm_nektar_main_a": map[string]any{"name": "nektar"}})
		case "/ls_nektar/terms":
			_ = json.NewEncoder(w).Encode(map[string]any{"prices": map[string]uint64{"history": 10}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer wrongNetSrv.Close()

	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer db.Close()
	port, err := chain.Open(context.Background(), chain.Config{Network: "memory", DataDir: t.TempDir()})
	if err != nil {
		t.Fatalf("chain.Open: %v", err)
	}
	defer port.Close()
	mem, err := memory.New(db, port, nil, nil, memory.Config{})
	if err != nil {
		t.Fatalf("memory.New: %v", err)
	}

	svc := New(mem, []string{paidSrv.URL}, paidSrv.Client())
	_ = db.BlockHost(freeSrv.URL)
	_ = db.BlockHost(wrongNetSrv.URL)

	catalog := svc.ProbeHubCatalog(context.Background(), true)
	if len(catalog) != 3 {
		t.Fatalf("expected 3 catalog hubs, got %d: %+v", len(catalog), catalog)
	}
	if !catalog[0].Reachable || !catalog[0].Connected {
		t.Fatalf("expected healthy connected overlay host first, got %+v", catalog[0])
	}
	if catalog[0].Fees == nil || catalog[0].Fees.Prices["history"] != 5 {
		t.Fatalf("expected parsed termsroute history price (5), got %+v", catalog[0].Fees)
	}
	if catalog[0].FeePreset != "termsroute" {
		t.Fatalf("expected inferred termsroute fee preset, got %q", catalog[0].FeePreset)
	}

	connected, skipped, updated := svc.ConnectAllReachable(context.Background())
	if len(connected) != 2 {
		t.Fatalf("expected 2 matching-network overlay hosts connected, got connected=%v skipped=%v", connected, skipped)
	}
	if len(skipped) != 1 || skipped[0] != wrongNetSrv.URL {
		t.Fatalf("expected wrong-network overlay host skipped, got %v", skipped)
	}
	mismatchFound := false
	for _, h := range updated {
		if h.URL == wrongNetSrv.URL && h.NetworkMismatch && !h.Connected {
			mismatchFound = true
		}
	}
	if !mismatchFound {
		t.Fatalf("expected wrong-network overlay host marked NetworkMismatch & disconnected, got %+v", updated)
	}
}
