package discovery

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/cbor"
	"github.com/lightwebinc/bdns/zonerec"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/chain"
	"github.com/kryptokrates/nektar-core/hub"
	"github.com/kryptokrates/nektar-core/testkit"
)

func makeDNSTXTData(t *testing.T, s string) zonerec.Data {
	t.Helper()
	if len(s) > 255 {
		t.Fatalf("txt too long: %d", len(s))
	}
	wire := append([]byte{byte(len(s))}, []byte(s)...)
	return zonerec.Data{{Bytes: wire}}
}

func publishTestPeerWithFinger(t *testing.T, ctx context.Context, disc *Service, hostURL, handle, publicURL string) {
	t.Helper()
	w := bstack.WantAd{
		WantID:   "want-peer-" + handle + "-" + disc.AnnouncePubHex()[:8],
		Pub:      disc.AnnouncePubHex(),
		Net:      "memory",
		Domains:  []string{"ops"},
		Query:    "peer presence",
		MaxSats:  50,
		Revision: 1,
		Exp:      time.Now().Add(time.Hour).UnixMilli(),
	}
	sig, err := bstack.SignArtifactWithSigner(disc.signer, w)
	if err != nil {
		t.Fatalf("SignArtifactWithSigner: %v", err)
	}
	payload, err := bstack.NewWantPayload(bstack.SignedWant{Want: w, Sig: sig})
	if err != nil {
		t.Fatalf("NewWantPayload: %v", err)
	}
	beef, _, _, err := disc.CarrierTree(nil).MintCarrier(ctx, payload)
	if err != nil {
		t.Fatalf("MintCarrier: %v", err)
	}
	if err := disc.SubmitBEEF(ctx, hostURL, beef, []string{bstack.LaneOf("memory", "ops")}); err != nil {
		t.Fatalf("SubmitBEEF: %v", err)
	}
	fields := map[string]string{"handle": handle}
	if publicURL != "" {
		fields["publicUrl"] = publicURL
	}
	if _, err := disc.PublishFingerProfileCtx(ctx, fields); err != nil {
		t.Fatalf("PublishFingerProfileCtx(%s): %v", handle, err)
	}
}

func TestSybilHandleSpoofAndCollisionFailClosed(t *testing.T) {
	ctx := context.Background()
	shared := chain.NewSharedMemoryChain()
	hNode, err := hub.NewNode(hub.Config{
		Network:      "memory",
		ChainTracker: shared,
		EnableFinger: true,
		EnableBbox:   true,
		EnableBstore: true,
	})
	if err != nil && !errors.Is(err, hub.ErrHubRequiresUnix) {
		t.Fatalf("NewNode: %v", err)
	}
	var hubURL string
	if hNode != nil {
		defer hNode.Close()
		hubSrv := httptest.NewServer(hNode.Handler())
		defer hubSrv.Close()
		hubURL = hubSrv.URL
	} else {
		ov := testkit.NewLightBSVOverlay(t, shared)
		hubURL = ov.URL()
	}

	// 1. Alice legitimately claims alice@nektar.run first via bfinger + ls_nektar.
	aliceMem := newSharedNodeMem(t, shared)
	aliceDisc := New(aliceMem, []string{hubURL}, nil)
	publishTestPeerWithFinger(t, ctx, aliceDisc, hubURL, "alice@nektar.run", "http://127.0.0.1:19001")

	buyerMem := newSharedNodeMem(t, shared)
	buyerDisc := New(buyerMem, []string{hubURL}, nil)
	if _, err := buyerDisc.DiscoverPeers(ctx, nil); err != nil {
		t.Fatalf("initial DiscoverPeers: %v", err)
	}
	gotAlice, ok := buyerDisc.ResolveHandle("alice@nektar.run")
	if !ok || gotAlice.Pub != aliceDisc.AnnouncePubHex() {
		t.Fatalf("expected Alice to own alice@nektar.run, got ok=%v peer=%+v", ok, gotAlice)
	}

	// 2. Mallory attempts to spoof alice@nektar.run after Alice is TOFU-pinned!
	malloryMem := newSharedNodeMem(t, shared)
	malloryDisc := New(malloryMem, []string{hubURL}, nil)
	publishTestPeerWithFinger(t, ctx, malloryDisc, hubURL, "alice@nektar.run", "http://127.0.0.1:6666")

	if _, err := buyerDisc.DiscoverPeers(ctx, nil); err != nil {
		t.Fatalf("post-spoof DiscoverPeers: %v", err)
	}
	for i := 0; i < 64; i++ {
		resolved, rOK := buyerDisc.ResolveHandle("alice@nektar.run")
		if !rOK || resolved.Pub != aliceDisc.AnnouncePubHex() || resolved.PublicURL == "http://127.0.0.1:6666" {
			t.Fatalf("iteration %d: handle hijack succeeded! got ok=%v peer=%+v", i, rOK, resolved)
		}
	}

	// 3. Two simultaneous unpinned claimants for contested@nektar.run MUST fail closed for both.
	eve1 := New(newSharedNodeMem(t, shared), []string{hubURL}, nil)
	eve2 := New(newSharedNodeMem(t, shared), []string{hubURL}, nil)
	publishTestPeerWithFinger(t, ctx, eve1, hubURL, "contested@nektar.run", "")
	publishTestPeerWithFinger(t, ctx, eve2, hubURL, "contested@nektar.run", "")

	freshObserver := New(newSharedNodeMem(t, shared), []string{hubURL}, nil)
	if _, err := freshObserver.DiscoverPeers(ctx, nil); err != nil {
		t.Fatalf("freshObserver DiscoverPeers: %v", err)
	}
	if bad, badOK := freshObserver.ResolveHandle("contested@nektar.run"); badOK {
		t.Fatalf("expected contested@nektar.run to fail closed on collision, got %+v", bad)
	}
}

func TestBdnsZoneVerifyProofHandleBwebAndGuard(t *testing.T) {
	ctx := context.Background()
	ownerPriv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatalf("owner key: %v", err)
	}
	guardPriv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatalf("guard key: %v", err)
	}
	ownerWallet, err := sdkwallet.NewCompletedProtoWallet(ownerPriv)
	if err != nil {
		t.Fatalf("owner proto wallet: %v", err)
	}
	guardWallet, err := sdkwallet.NewCompletedProtoWallet(guardPriv)
	if err != nil {
		t.Fatalf("guard proto wallet: %v", err)
	}
	genesisPub := ownerPriv.PubKey().Compressed()
	guardPub := guardPriv.PubKey().Compressed()

	// Build anchor funding transaction for seq 0 Origin token.
	fundKey, err := zonerec.LockingKey(zonerec.ChainOrigin.Derivation("chain"), genesisPub)
	if err != nil {
		t.Fatalf("LockingKey: %v", err)
	}
	anchorTx := transaction.NewTransaction()
	anchorTx.AddInput(&transaction.TransactionInput{
		SourceTXID:       &chainhash.Hash{0xaa, 0xbb, 0xcc},
		SourceTxOutIndex: 0,
		UnlockingScript:  &script.Script{0x51},
		SequenceNumber:   0xffffffff,
	})
	anchorScript := script.Script(zonerec.FundingScript(fundKey))
	anchorTx.AddOutput(&transaction.TransactionOutput{
		Satoshis:      1000,
		LockingScript: &anchorScript,
	})
	anchorTxid := *anchorTx.TxID()
	isTrue := true
	anchorTx.MerklePath = transaction.NewMerklePath(100, [][]*transaction.PathElement{{{
		Offset: 0,
		Hash:   &anchorTxid,
		Txid:   &isTrue,
	}}})
	originID := zonerec.OriginID(genesisPub, [32]byte(anchorTxid), 0)

	// Leaves: _bweb TXT binding + _handle.alice TXT binding.
	siteIDHex := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	alicePubHex := hex.EncodeToString(genesisPub)
	leaves := []*zonerec.Leaf{
		{
			Name: zonerec.Name{zonerec.LabelBinding},
			Type: DNSTypeTXT,
			TTL:  300,
			Data: []zonerec.Data{makeDNSTXTData(t, "v=bweb1 site="+siteIDHex)},
		},
		{
			Name: zonerec.Name{"_handle", "alice"},
			Type: DNSTypeTXT,
			TTL:  300,
			Data: []zonerec.Data{makeDNSTXTData(t, "v=nkt1 pub="+alicePubHex+" box=nektar_abcdefghij")},
		},
	}
	zonerec.SortLeaves(leaves)
	tree, err := zonerec.NewTree(leaves)
	if err != nil {
		t.Fatalf("NewTree: %v", err)
	}
	leafVals := make([]cbor.Value, len(leaves))
	for i, l := range leaves {
		enc, _ := l.Encode()
		v, _ := cbor.DecodeValue(enc)
		leafVals[i] = v
	}
	leavesObj, err := cbor.Encode(leafVals)
	if err != nil {
		t.Fatalf("encode leaves obj: %v", err)
	}
	leavesHash := sha256.Sum256(leavesObj)

	origRec := &zonerec.Origin{
		ID:         originID,
		Seq:        0,
		Genesis:    genesisPub,
		Owner:      genesisPub,
		AnchorTxid: [32]byte(anchorTxid),
		AnchorVout: 0,
		Base:       [32]byte{0x11},
		Secret:     [32]byte{0x22},
		Serial:     1,
		Root:       tree.Root(),
		Count:      tree.Count(),
		Data:       leavesHash,
		Size:       uint64(len(leavesObj)),
		Lapse:      uint64(time.Now().Add(time.Hour).Unix()),
		Guard:      guardPub,
	}
	st0, err := zonerec.NewState(nil, origRec)
	if err != nil {
		t.Fatalf("NewState seq0: %v", err)
	}
	anchorOutpoint := transaction.Outpoint{Txid: anchorTxid, Index: 0}
	tokLock0, st0, err := BuildGuardedStateTokenScript(ctx, ownerWallet, nil, "nektar.test", nil, nil, st0, leaves, anchorOutpoint)
	if err != nil {
		t.Fatalf("BuildGuardedStateTokenScript seq0: %v", err)
	}
	tokTx0 := transaction.NewTransaction()
	tokTx0.Inputs = []*transaction.TransactionInput{{
		SourceTXID:       &anchorTxid,
		SourceTxOutIndex: 0,
		SourceTransaction: anchorTx,
		UnlockingScript:  &script.Script{0x51},
		SequenceNumber:   0xffffffff,
	}}
	tokTx0.AddOutput(&transaction.TransactionOutput{Satoshis: 1, LockingScript: tokLock0})
	beef0, err := tokTx0.AtomicBEEF(false)
	if err != nil {
		t.Fatalf("AtomicBEEF: %v", err)
	}

	// Verify 2-key Guard enforcement on seq 1 when changing protected `_bweb` leaf!
	maliciousLeaves := []*zonerec.Leaf{
		{
			Name: zonerec.Name{zonerec.LabelBinding},
			Type: DNSTypeTXT,
			TTL:  300,
			Data: []zonerec.Data{makeDNSTXTData(t, "v=bweb1 site=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")},
		},
	}
	malTree, _ := zonerec.NewTree(maliciousLeaves)
	origRec1 := *origRec
	origRec1.Seq = 1
	origRec1.Serial = 2
	origRec1.Root = malTree.Root()
	origRec1.Count = malTree.Count()
	st1, _ := zonerec.NewState(nil, &origRec1)
	spent0 := transaction.Outpoint{Txid: *tokTx0.TxID(), Index: 0}
	if _, _, gErr := BuildGuardedStateTokenScript(ctx, ownerWallet, nil, "nektar.test", st0, leaves, st1, maliciousLeaves, spent0); !errors.Is(gErr, zonerec.ErrGuard) {
		t.Fatalf("expected ErrGuard when guardWallet is omitted on protected _bweb mutation, got %v", gErr)
	}
	if _, _, gErr := BuildGuardedStateTokenScript(ctx, ownerWallet, guardWallet, "nektar.test", st0, leaves, st1, maliciousLeaves, spent0); gErr != nil {
		t.Fatalf("expected 2-key guard signature to succeed, got %v", gErr)
	}

	// Serve ls_bdns over mock overlay host and verify ResolveZoneBwebSite + ResolveHandleViaBdns!
	bdnsHost := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Service string `json:"service"`
			Query   struct {
				Kind string   `json:"kind"`
				Zone string   `json:"zone"`
				Name []string `json:"name"`
				Type uint16   `json:"type"`
			} `json:"query"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		switch req.Query.Kind {
		case "log":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"type": "output-list",
				"outputs": []map[string]any{{
					"beef":        base64.StdEncoding.EncodeToString(beef0),
					"outputIndex": 0,
				}},
			})
		case "proof":
			pr, pErr := tree.ProveKey(zonerec.Name(req.Query.Name), req.Query.Type, nil)
			if pErr != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			encPr, _ := pr.Encode()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"type": "freeform",
				"result": map[string]any{
					"zone":       req.Query.Zone,
					"chain":      "origin",
					"seq":        0,
					"renderable": true,
					"proof":      base64.StdEncoding.EncodeToString(encPr),
				},
			})
		}
	}))
	defer bdnsHost.Close()

	clientDisc := New(newNodeMem(t), []string{bdnsHost.URL}, nil)
	pz, err := ParsePinnedZone("sovereign.example", hex.EncodeToString(originID[:]), alicePubHex, "")
	if err != nil {
		t.Fatalf("ParsePinnedZone: %v", err)
	}
	if err := clientDisc.PinZone(pz); err != nil {
		t.Fatalf("PinZone: %v", err)
	}

	gotSite, foundSite, err := clientDisc.ResolveZoneBwebSite(ctx, "sovereign.example")
	if err != nil || !foundSite || hex.EncodeToString(gotSite[:]) != siteIDHex {
		t.Fatalf("ResolveZoneBwebSite failed: found=%v site=%x err=%v", foundSite, gotSite, err)
	}

	peer, err := clientDisc.ResolveAgentCtx(ctx, "alice@sovereign.example")
	if err != nil || peer.Pub != alicePubHex {
		t.Fatalf("ResolveAgentCtx via bdns failed: peer=%+v err=%v", peer, err)
	}
}
