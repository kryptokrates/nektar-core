package discovery

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bsv-blockchain/go-sdk/overlay/lookup"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/lightwebinc/bcommon/carrier"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/chain"
	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/hub"
	memory "github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/memrepo"
)

func TestHubNewNode_MemoryPacketChirpAndAnchorHeadSPVRoundTrip(t *testing.T) {
	ctx := context.Background()
	shared := chain.NewSharedMemoryChain()

	hNode, err := hub.NewNode(hub.Config{
		Network:      "memory",
		DBPath:       t.TempDir() + "/hub.sqlite",
		DataDir:      t.TempDir(),
		ChainTracker: shared,
		EnableBstore: true,
		EnableFinger: true,
	})
	if err != nil {
		if errors.Is(err, hub.ErrHubRequiresUnix) {
			t.Skip(err)
		}
		t.Fatalf("hub.NewNode: %v", err)
	}
	defer hNode.Close()
	hubSrv := httptest.NewServer(hNode.Handler())
	defer hubSrv.Close()

	// 1. Alice creates a Public anchored note and exports a canonical MemoryPacket stored in CHIRP.
	aliceMem := newSharedNodeMem(t, shared)
	if _, err := aliceMem.Remember(ctx, memory.RememberInput{
		Shard:      "hub-ops",
		Path:       "ops/teranode.md",
		Text:       "Pin 16 hot UTXOs for parallel Hub submissions.",
		Public:     true,
		AutoAnchor: true,
	}); err != nil {
		t.Fatalf("alice Remember: %v", err)
	}
	anchors, err := aliceMem.DB().ListAnchors("hub-ops")
	if err != nil || len(anchors) != 1 {
		t.Fatalf("alice ListAnchors: len=%d err=%v", len(anchors), err)
	}
	anc := anchors[0]
	exp, _, pktRaw, err := aliceMem.ExportMemoryPacket(ctx, memory.ForwardMemoryPacketOpts{
		Repo:         "hub-ops",
		Branch:       memrepo.DefaultBranch,
		StoreInChirp: true,
	})
	if err != nil {
		t.Fatalf("alice ExportMemoryPacket: %v", err)
	}
	stageStore := bstack.NewMemoryObjectStore()
	chirpURL, rootHash, hashes, err := bstack.StoreChirpWithHashes(stageStore, pktRaw)
	if err != nil {
		t.Fatalf("StoreChirpWithHashes: %v", err)
	}
	if err := bstack.UploadChirpClosure(ctx, aliceMem.Chain().WalletInterface(), hubSrv.Client(), hubSrv.URL, rootHash, stageStore, hashes, 3600); err != nil {
		t.Fatalf("UploadChirpClosure to real hub.NewNode ChirpHost: %v", err)
	}

	// 2. Submit valid KindAnchorHead ad through real hub.NewNode MarketTopicManager.VerifyAnchorHead!
	shardTag := hex.EncodeToString(core.SHA256([]byte(anc.ShardID)))
	mintAnchorHeadCarrier := func(ad bstack.AnchorHeadAd) ([]byte, []string) {
		t.Helper()
		payload, pErr := bstack.EncodeAnchorHeadPayload(ad)
		if pErr != nil {
			t.Fatalf("EncodeAnchorHeadPayload: %v", pErr)
		}
		rawCBOR, cErr := bstack.EncodePayload(payload)
		if cErr != nil {
			t.Fatalf("EncodePayload: %v", cErr)
		}
		w := aliceMem.Chain().WalletInterface()
		fundLock, fErr := carrier.FundingLock(ctx, w, bstack.Originator, bstack.MarketCarrierParams)
		if fErr != nil {
			t.Fatalf("FundingLock: %v", fErr)
		}
		fundTx, fee, spend, bErr := aliceMem.Chain().BuildFundedTx(ctx, []*transaction.TransactionOutput{{Satoshis: 1, LockingScript: fundLock}})
		if bErr != nil {
			t.Fatalf("BuildFundedTx: %v", bErr)
		}
		if _, brErr := aliceMem.Chain().Broadcast(ctx, fundTx, fee, spend); brErr != nil {
			t.Fatalf("Broadcast fundTx: %v", brErr)
		}
		cTx, mErr := carrier.Mint(ctx, w, bstack.Originator, bstack.MarketCarrierParams, rawCBOR, fundTx, 0)
		if mErr != nil {
			t.Fatalf("carrier.Mint: %v", mErr)
		}
		cTx.Inputs[0].SourceTransaction = fundTx
		beef, beefErr := cTx.AtomicBEEF(false)
		if beefErr != nil {
			t.Fatalf("AtomicBEEF: %v", beefErr)
		}
		return beef, bstack.TopicsForMarketAd("memory", []string{shardTag}, "")
	}

	validAd := bstack.AnchorHeadAd{
		ShardTag:      shardTag,
		Net:           "memory",
		BatchN:        uint64(anc.N),
		AnchorTxID:    anc.TxID,
		StateHash:     anc.StateHash,
		MmrRoot:       anc.MmrRoot,
		BstoreHashHex: exp.RootHex,
		AnchorBEEF:    anc.Beef,
	}
	validBEEF, topics := mintAnchorHeadCarrier(validAd)
	if _, err := hNode.Submit(ctx, validBEEF, topics); err != nil {
		t.Fatalf("expected valid anchor_head ad to pass hub.NewNode VerifyAnchorHead, got %v", err)
	}

	// Tampered stateHash MUST be rejected by hub.NewNode MarketTopicManager.VerifyAnchorHead!
	badAd := validAd
	badAd.StateHash = strings.Repeat("ff", 32)
	badBEEF, badTopics := mintAnchorHeadCarrier(badAd)
	if steak, err := hNode.Submit(ctx, badBEEF, badTopics); err == nil {
		admitted := 0
		for _, ts := range steak {
			admitted += len(ts.OutputsToAdmit)
		}
		if admitted > 0 {
			t.Fatalf("SECURITY FAILURE: hub.NewNode admitted tampered anchor_head (outputs=%d)", admitted)
		}
	}

	// Verify POST /lookup returns Alice's admitted anchor_head on ls_nektar.
	qBytes, _ := json.Marshal(map[string]any{"kind": bstack.KindAnchorHead, "shardTag": shardTag})
	ans, err := hNode.Lookup(ctx, &lookup.LookupQuestion{Service: bstack.LookupService, Query: json.RawMessage(qBytes)})
	if err != nil || ans == nil {
		t.Fatalf("hNode.Lookup anchor_head: err=%v ans=%+v", err, ans)
	}
	evs, ok := ans.Result.([]bstack.MarketEvent)
	if !ok || len(evs) != 1 {
		t.Fatalf("expected 1 admitted anchor_head event on ls_nektar, got %T len=%d", ans.Result, len(evs))
	}

	// 3. Bob fetches Alice's MemoryPacket from the Hub's ChirpHost & imports via SeedFromNetwork -> ImportMemoryPacket!
	bobMem := newSharedNodeMem(t, shared)
	bobDisc := New(bobMem, []string{hubSrv.URL}, hubSrv.Client())
	bobDisc.UpsertPeer(PeerInfo{
		Pub:       aliceMem.Chain().IdentityPubHex(),
		Handle:    "alice@nektar.run",
		PublicURL: hubSrv.URL,
		Domains:   []string{"hub-ops"},
		Packs: []bstack.PackRef{{
			Shard:    "hub-ops",
			Domains:  []string{"hub-ops"},
			ChirpURL: chirpURL,
			RootHex:  hex.EncodeToString(rootHash[:]),
			Count:    1,
		}},
		Exp: time.Now().Add(time.Hour).UnixMilli(),
	})
	imported, err := bobDisc.SeedFromNetwork(ctx, []string{"*"})
	if err != nil || imported != 1 {
		t.Fatalf("bob SeedFromNetwork from real Hub ChirpHost failed: imported=%d err=%v", imported, err)
	}
	frags, err := bobMem.DB().ListFragments("hub-ops")
	if err != nil || len(frags) != 1 {
		t.Fatalf("expected 1 imported fragment on bob, got len=%d err=%v", len(frags), err)
	}
	f := frags[0]
	if !f.Tainted || strings.TrimSpace(f.OriginJSON) == "" {
		t.Fatalf("expected tainted imported fragment with immutable OriginJSON, got tainted=%v originLen=%d", f.Tainted, len(f.OriginJSON))
	}
	if !strings.Contains(f.OriginJSON, "hops") || !memory.VerifyStoredFragmentLeaf(f) {
		t.Fatalf("expected OriginJSON hops and valid OriginHash-bound Leaf, got origin=%s leafOK=%v", f.OriginJSON, memory.VerifyStoredFragmentLeaf(f))
	}
}
