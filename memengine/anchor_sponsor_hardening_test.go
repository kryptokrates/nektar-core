package memengine

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	dsecp "github.com/decred/dcrd/dcrec/secp256k1/v4"

	verifycore "github.com/kryptokrates/nektar-core/archive"
	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/chain"
	"github.com/kryptokrates/nektar-core/contracts"
	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/memrepo"
	"github.com/kryptokrates/nektar-core/store"

	"github.com/kryptokrates/nektar-core/merkle"
	"github.com/kryptokrates/nektar-core/protocol"
)

func newZeroBalanceMemoryService(t *testing.T) (*Service, *chain.Port) {
	t.Helper()
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	port, err := chain.Open(context.Background(), chain.Config{
		Network:            "memory",
		DataDir:            dir,
		ZeroInitialBalance: true,
	})
	if err != nil {
		t.Fatalf("chain.Open(zero balance): %v", err)
	}
	t.Cleanup(func() { _ = port.Close() })
	svc, err := New(db, port, bstack.NewGroupRegistry(), bstack.NewMemoryObjectStore(), Config{
		VerifyBaseURL: "http://localhost:8080/v1/verify",
	})
	if err != nil {
		t.Fatalf("memengine.New: %v", err)
	}
	t.Cleanup(func() { _ = svc.Close() })
	return svc, port
}

type staticRootTracker struct {
	height uint32
	roots  map[uint32]string
}

func (s *staticRootTracker) IsValidRootForHeight(_ context.Context, root *chainhash.Hash, height uint32) (bool, error) {
	if root == nil {
		return false, nil
	}
	want, ok := s.roots[height]
	return ok && strings.EqualFold(root.String(), want), nil
}

func (s *staticRootTracker) CurrentHeight(_ context.Context) (uint32, error) {
	return s.height, nil
}

func buildMockHubAnchorResponse(t *testing.T, spaceRootHex, submitterPub string, minedHeight uint32) (sponsorNotarizeRespWire, *transaction.Transaction, *chainhash.Hash) {
	t.Helper()
	hubPriv, err := dsecp.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	hubPubBytes := hubPriv.PubKey().SerializeCompressed()
	hubPubHex := hex.EncodeToString(hubPubBytes)
	pkh := core.Hash160(hubPubBytes)
	shardID := core.ShardIDFromPubkey(hubPubBytes)

	hubLeaf, err := protocol.ComputeHubNotarizeLeaf(spaceRootHex, submitterPub)
	if err != nil {
		t.Fatal(err)
	}
	leaves := [][]byte{hubLeaf}
	tree, err := merkle.BuildTree(leaves)
	if err != nil {
		t.Fatal(err)
	}
	rp := core.ChainRp(core.Zero32Bytes(), tree.Root, 1)
	mmr, _ := merkle.NewMMR(nil)
	_, _ = mmr.Append(tree.Root)
	mmrRoot := mmr.Root()
	stateQ := core.ChainStateQ(core.Zero32Bytes(), tree.Root, core.Zero32Bytes(), mmrRoot)

	lock, err := contracts.EncodeAnchorLockingScript(contracts.AnchorState{
		Shard:     shardID,
		OwnerPub:  hubPubHex,
		OwnerPKH:  pkh,
		N:         0,
		Size:      1,
		R:         tree.Root,
		Rp:        rp,
		StateHash: stateQ,
		MmrRoot:   mmrRoot,
		Tag:       core.TagRPrime,
		Metanet:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	tx := transaction.NewTransaction()
	prevHash, _ := chainhash.NewHashFromHex("1111111111111111111111111111111111111111111111111111111111111111")
	tx.AddInput(&transaction.TransactionInput{
		SourceTXID:       prevHash,
		SourceTxOutIndex: 0,
		UnlockingScript:  &script.Script{0x51},
		SequenceNumber:   0xffffffff,
	})
	tx.AddOutput(&transaction.TransactionOutput{
		Satoshis:      1,
		LockingScript: lock,
	})
	var rootHash *chainhash.Hash
	if minedHeight > 0 {
		txHash := tx.TxID()
		isTxID := true
		tx.MerklePath = &transaction.MerklePath{
			BlockHeight: minedHeight,
			Path: [][]*transaction.PathElement{
				{{Offset: 0, Hash: txHash, Txid: &isTxID}},
			},
		}
		rootHash, err = tx.MerklePath.ComputeRoot(txHash)
		if err != nil {
			t.Fatal(err)
		}
	}
	beef, err := tx.AtomicBEEF(true)
	if err != nil {
		t.Fatal(err)
	}
	txid := tx.TxID().String()
	auth, err := contracts.SignBatchAuthorship(contracts.BatchAuthorshipSpec{
		TxID:          txid,
		Method:        "genesis",
		Shard:         shardID,
		N:             0,
		TimestampUnix: time.Now().Unix(),
		RHex:          core.ToHex(tree.Root),
		RpHex:         core.ToHex(rp),
		StateHashHex:  core.ToHex(stateQ),
	}, hubPubHex, func(d []byte) ([]byte, error) {
		return core.FastSignWithPriv(hubPriv, d)
	})
	if err != nil {
		t.Fatal(err)
	}
	link := contracts.AnchorLink{
		TxID:        txid,
		OutputIndex: 0,
		N:           0,
		Size:        1,
		R:           core.ToHex(tree.Root),
		Rp:          core.ToHex(rp),
		StateHash:   core.ToHex(stateQ),
		MmrRoot:     core.ToHex(mmrRoot),
		AnchorBEEF:  beef,
	}
	resp := sponsorNotarizeRespWire{
		OK:      true,
		HubLeaf: core.ToHex(hubLeaf),
		TxID:    txid,
		HubProof: contracts.ProofBundle{
			Version:    1,
			Shard:      shardID,
			N:          0,
			Size:       1,
			Leaf:       core.ToHex(hubLeaf),
			LeafIndex:  0,
			Path:       []string{},
			Anchor:     link,
			ChainTail:  []contracts.AnchorLink{link},
			AnchorBEEF: beef,
		},
		HubAuthorship: auth,
	}
	return resp, tx, rootHash
}

func TestSponsorRelayAutomaticFailoverAndFailFast(t *testing.T) {
	ctx := context.Background()
	svc, _ := newZeroBalanceMemoryService(t)

	var hub1Hits, hub2Hits atomic.Int32
	hub1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/auth" {
			http.NotFound(w, r)
			return
		}
		hub1Hits.Add(1)
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(`{"error":"wallet: insufficient spendable funds"}`))
	}))
	defer hub1.Close()

	var capturedTx *transaction.Transaction
	hub2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/auth" {
			http.NotFound(w, r)
			return
		}
		hub2Hits.Add(1)
		body, _ := io.ReadAll(r.Body)
		var req sponsorNotarizeReqWire
		if err := json.Unmarshal(body, &req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		resp, tx, _ := buildMockHubAnchorResponse(t, req.SpaceMerkleRoot, req.SubmitterPub, 0)
		capturedTx = tx
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer hub2.Close()

	svc.SetSponsorNotarizeRelays([]string{hub1.URL, hub2.URL}, hub2.Client())
	if _, err := svc.Remember(ctx, RememberInput{
		Shard: "failover-test",
		Path:  "notes/failover.md",
		Text:  "Verify automatic failover from empty Hub 1 to healthy Hub 2.",
		Level: DefaultPrivateNoteLevel,
	}); err != nil {
		t.Fatalf("Remember: %v", err)
	}

	batch, err := svc.AnchorShard(ctx, "failover-test")
	if err != nil {
		t.Fatalf("AnchorShard with Hub 1=502 -> Hub 2=200 should succeed via failover, got: %v", err)
	}
	if hub1Hits.Load() < 1 || hub2Hits.Load() != 1 {
		t.Fatalf("expected Hub 1 attempted (>=1) and Hub 2 succeeded (1), got hub1=%d hub2=%d", hub1Hits.Load(), hub2Hits.Load())
	}
	if capturedTx == nil || batch.TxID != capturedTx.TxID().String() {
		t.Fatalf("unexpected batch TxID %q", batch.TxID)
	}

	// Verify HTTP 400 fails fast without uselessly hitting Hub 2.
	var badReqHub2Hits atomic.Int32
	hub400 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/auth" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid notarize payload"}`))
	}))
	defer hub400.Close()
	hubNever := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		badReqHub2Hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer hubNever.Close()

	svc.SetSponsorNotarizeRelays([]string{hub400.URL, hubNever.URL}, hub400.Client())
	if _, err := svc.Remember(ctx, RememberInput{
		Shard: "failover-400",
		Path:  "notes/bad.md",
		Text:  "Bad request fail-fast check.",
		Level: DefaultPrivateNoteLevel,
	}); err != nil {
		t.Fatalf("Remember: %v", err)
	}
	if _, err := svc.AnchorShard(ctx, "failover-400"); err == nil {
		t.Fatal("expected HTTP 400 to fail")
	} else {
		t.Logf("hub400 error: %v", err)
	}
	if badReqHub2Hits.Load() != 0 {
		t.Fatalf("expected HTTP 400 fail-fast without hitting Hub 2, got %d hits", badReqHub2Hits.Load())
	}
}

func TestSponsoredAnchorUpgradeUnsettledToMined(t *testing.T) {
	ctx := context.Background()
	svc, _ := newZeroBalanceMemoryService(t)

	var hubTx *transaction.Transaction
	hubSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/auth" {
			http.NotFound(w, r)
			return
		}
		body, _ := io.ReadAll(r.Body)
		var req sponsorNotarizeReqWire
		if err := json.Unmarshal(body, &req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		// Return 0-conf (unmined) BEEF at broadcast time, matching live BSV Mainnet.
		resp, tx, _ := buildMockHubAnchorResponse(t, req.SpaceMerkleRoot, req.SubmitterPub, 0)
		hubTx = tx
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer hubSrv.Close()

	svc.SetSponsorNotarizeRelay(hubSrv.URL, hubSrv.Client())
	rem, err := svc.Remember(ctx, RememberInput{
		Shard: "bump-upgrade",
		Path:  "notes/mined.md",
		Text:  "Sponsored anchor starts unsettled and upgrades to mined via RefreshAnchorProofs.",
		Level: DefaultPrivateNoteLevel,
	})
	if err != nil {
		t.Fatalf("Remember: %v", err)
	}
	batch, err := svc.AnchorShard(ctx, "bump-upgrade")
	if err != nil {
		t.Fatalf("AnchorShard: %v", err)
	}

	// Simulate mining hubTx in BSV block #979842 and upgrading anchors.beef via DB.UpdateAnchorProof.
	const minedHeight uint32 = 979842
	txHash := hubTx.TxID()
	isTxID := true
	hubTx.MerklePath = &transaction.MerklePath{
		BlockHeight: minedHeight,
		Path: [][]*transaction.PathElement{
			{{Offset: 0, Hash: txHash, Txid: &isTxID}},
		},
	}
	rootHash, err := hubTx.MerklePath.ComputeRoot(txHash)
	if err != nil {
		t.Fatalf("ComputeRoot: %v", err)
	}
	minedBeef, err := hubTx.AtomicBEEF(true)
	if err != nil {
		t.Fatalf("AtomicBEEF: %v", err)
	}
	if err := svc.DB().UpdateAnchorProof(batch.Shard, batch.N, minedBeef, int64(minedHeight)); err != nil {
		t.Fatalf("UpdateAnchorProof: %v", err)
	}

	// 1. Verify Archive VerifySponsoredBatchAnchor against live-like ChainTracker upgrades to "mined" + BlockHeight 979842!
	anchors, err := svc.DB().ListAnchors("bump-upgrade")
	if err != nil || len(anchors) != 1 {
		t.Fatalf("ListAnchors: len=%d err=%v", len(anchors), err)
	}
	tracker := &staticRootTracker{
		height: minedHeight,
		roots:  map[uint32]string{minedHeight: rootHash.String()},
	}
	isSp, state, bh, err := verifycore.VerifySponsoredBatchAnchor(ctx, anchors[0].RootHex, anchors[0].TxID, anchors[0].Size, anchors[0].BatchMetaJSON, anchors[0].Beef, verifycore.CompositeVerifyOptions{
		Tracker:        tracker,
		AllowUnsettled: true,
	})
	if err != nil || !isSp || state != "mined" || bh != minedHeight {
		t.Fatalf("expected upgraded sponsored anchor to verify as mined at %d, got isSp=%v state=%q bh=%d err=%v", minedHeight, isSp, state, bh, err)
	}

	// 2. Verify CompositeNotarizationProof built from target carries the upgraded mined BEEF.
	rec, err := svc.DB().GetFragment("bump-upgrade", rem.Seq)
	if err != nil {
		t.Fatalf("GetFragment: err=%v", err)
	}
	cnp, ok := svc.BuildSponsoredCompositeProofForFragment(rec)
	if !ok || cnp == nil {
		t.Fatal("expected BuildSponsoredCompositeProofForFragment to succeed")
	}
	cnpState, err := verifycore.VerifyCompositeNotarizationProof(ctx, cnp, verifycore.CompositeVerifyOptions{
		Tracker:        tracker,
		AllowUnsettled: true,
	})
	if err != nil || cnpState != "mined" {
		t.Fatalf("expected CompositeNotarizationProof to verify as mined after BUMP upgrade, got state=%q err=%v", cnpState, err)
	}

	// 3. Verify exported standard JSON bundle verifies as SettledAnchors == 1 against tracker!
	_, _, bundleBytes, err := svc.ExportMemoryPacket(ctx, ForwardMemoryPacketOpts{Repo: "bump-upgrade", Branch: "main", OwnerSync: true})
	if err != nil {
		t.Fatalf("ExportMemoryPacket: %v", err)
	}
	_, rep, err := memrepo.VerifyMemoryPacketStream(ctx, bytes.NewReader(bundleBytes), memrepo.PacketVerifyOpts{
		Tracker: tracker,
	})
	if err != nil || rep == nil || !rep.OK || rep.AnchorsVerified != 1 || rep.SettledAnchors != 1 {
		t.Fatalf("expected JSON bundle to verify with SettledAnchors=1 after BUMP upgrade, got rep=%+v err=%v", rep, err)
	}
}
