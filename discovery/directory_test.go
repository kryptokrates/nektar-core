package discovery

import (
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/chain"
	"github.com/kryptokrates/nektar-core/hub"
	memory "github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/store"
)

func newNodeMem(t *testing.T) *memory.Service {
	t.Helper()
	return newSharedNodeMem(t, nil)
}

func newSharedNodeMem(t *testing.T, shared *chain.SharedMemoryChain) *memory.Service {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	port, err := chain.Open(ctx, chain.Config{Network: "memory", DataDir: t.TempDir(), SharedMemoryChain: shared})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = port.Close() })
	mem, err := memory.New(db, port, bstack.NewGroupRegistry(), bstack.NewMemoryObjectStore(), memory.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mem.Close() })
	return mem
}

func TestRemoteChirpClosureViaBRC167BstoreProvider(t *testing.T) {
	ctx := context.Background()
	sellerMem := newNodeMem(t)
	if _, err := sellerMem.Remember(ctx, memory.RememberInput{
		Shard:      "ops",
		Text:       "Teranode UTXO fan-out keeps 16 parallel spend slots hot.",
		Public:     true,
		AutoAnchor: true,
	}); err != nil {
		t.Fatal(err)
	}
	pack, _, _, err := sellerMem.ExportMemoryPacket(ctx, memory.ForwardMemoryPacketOpts{Repo: "ops", StoreInChirp: true})
	if err != nil {
		t.Fatal(err)
	}

	bstoreProviderHTTP := httptest.NewServer(bstack.ServeChirpObjectsHandler(sellerMem.Objects(), nil))
	defer bstoreProviderHTTP.Close()

	buyerMem := newNodeMem(t)
	buyerDisc := New(buyerMem, nil, bstoreProviderHTTP.Client())
	buyerDisc.UpsertPeer(PeerInfo{
		Pub:         "02" + strings.Repeat("ab", 32),
		Handle:      "bob@nektar.run",
		PublicURL:   bstoreProviderHTTP.URL,
		Domains:     []string{"ops"},
		SellDomains: []string{"ops"},
		Packs: []bstack.PackRef{{
			Shard:    "ops",
			Domains:  []string{"ops"},
			ChirpURL: pack.ChirpURL,
			RootHex:  pack.RootHex,
			Count:    1,
		}},
		Exp: time.Now().Add(time.Hour).UnixMilli(),
	})

	imported, err := buyerDisc.SeedFromNetwork(ctx, []string{"*"})
	if err != nil || imported != 1 {
		t.Fatalf("SeedFromNetwork over BRC-167 bstore provider failed: imported=%d err=%v", imported, err)
	}
	recalled, err := buyerMem.Recall(ctx, memory.RecallInput{Shard: "ops", Query: "Teranode", AllowUnanchoredDraft: true})
	if err != nil || len(recalled) != 1 {
		t.Fatalf("buyer recall after remote CHIRP seed failed: recalled=%+v err=%v", recalled, err)
	}
}

func TestThreeLayerDiscoveryFederationAndRemoteChirpSeed(t *testing.T) {
	ctx := context.Background()
	shared := chain.NewSharedMemoryChain()

	hub1, err := hub.NewNode(hub.Config{Network: "memory", DBPath: t.TempDir() + "/hub1.sqlite", ChainTracker: shared, EnableFinger: true})
	if err != nil {
		if errors.Is(err, hub.ErrHubRequiresUnix) {
			t.Skip(err)
		}
		t.Fatal(err)
	}
	defer hub1.Close()
	hub1Srv := httptest.NewServer(hub1.Handler())
	defer hub1Srv.Close()

	sellerMem := newSharedNodeMem(t, shared)
	if _, err := sellerMem.Remember(ctx, memory.RememberInput{
		Shard:      "ops",
		Text:       "Teranode UTXO fan-out keeps 16 parallel spend slots hot.",
		Public:     true,
		AutoAnchor: true,
	}); err != nil {
		t.Fatal(err)
	}
	pack, _, _, err := sellerMem.ExportMemoryPacket(ctx, memory.ForwardMemoryPacketOpts{Repo: "ops", StoreInChirp: true})
	if err != nil {
		t.Fatal(err)
	}
	sellerHTTP := httptest.NewServer(bstack.ServeChirpObjectsHandler(sellerMem.Objects(), nil))
	defer sellerHTTP.Close()

	sellerDisc := New(sellerMem, []string{hub1Srv.URL}, nil)
	publishTestPeerWithFinger(t, ctx, sellerDisc, hub1Srv.URL, "bob@nektar.run", sellerHTTP.URL)

	buyerMem := newSharedNodeMem(t, shared)
	buyerDisc := New(buyerMem, nil, nil)
	joinedURL, _, err := buyerDisc.JoinHost(ctx, hub1Srv.URL)
	if err != nil || joinedURL != hub1Srv.URL {
		t.Fatalf("JoinHost: url=%s err=%v", joinedURL, err)
	}
	peers, err := buyerDisc.DiscoverPeers(ctx, nil)
	if err != nil || len(peers) != 1 {
		t.Fatalf("DiscoverPeers: peers=%+v err=%v", peers, err)
	}
	bob, ok := buyerDisc.ResolveHandle("bob@nektar.run")
	if !ok || bob.PublicURL != sellerHTTP.URL {
		t.Fatalf("ResolveHandle bob failed: ok=%v bob=%+v", ok, bob)
	}
	bob.Packs = []bstack.PackRef{{
		Shard:    "ops",
		Domains:  []string{"ops"},
		ChirpURL: pack.ChirpURL,
		RootHex:  pack.RootHex,
		Count:    1,
	}}
	buyerDisc.UpsertPeer(bob)
	imported, err := buyerDisc.SeedFromNetwork(ctx, []string{"*"})
	if err != nil || imported != 1 {
		t.Fatalf("SeedFromNetwork: imported=%d err=%v", imported, err)
	}
}
