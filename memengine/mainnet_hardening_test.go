package memengine

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/chain"
	"github.com/kryptokrates/nektar-core/contracts"
	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/memrepo"
	"github.com/kryptokrates/nektar-core/store"

	"github.com/kryptokrates/nektar-core/merkle"
	"github.com/kryptokrates/nektar-core/protocol"
)

func TestAnchorShard_SponsoredToDirectTransition_FullVerification(t *testing.T) {
	ctx := context.Background()
	svc, port := newZeroBalanceMemoryService(t)

	// Mock 0-sat Sponsored Notarization Hub serving valid Hub NektarAnchor proofs.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/notarize/root" {
			http.NotFound(w, r)
			return
		}
		var req sponsorNotarizeReqWire
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		resp, _, _ := buildMockHubAnchorResponse(t, req.SpaceMerkleRoot, req.SubmitterPub, 100)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	t.Cleanup(srv.Close)
	svc.SetSponsorNotarizeRelay(srv.URL, srv.Client())

	// Batches 0 and 1: 0-sat Sponsored Hub Notarization.
	if _, err := svc.Remember(ctx, RememberInput{Shard: "upgrade-test", Path: "notes/a.md", Text: "first free note"}); err != nil {
		t.Fatalf("Remember 0: %v", err)
	}
	b0, err := svc.AnchorShard(ctx, "upgrade-test")
	if err != nil {
		t.Fatalf("AnchorShard n=0 (sponsored): %v", err)
	}
	if b0.N != 0 {
		t.Fatalf("expected sponsored n=0, got %d", b0.N)
	}

	if _, err := svc.Remember(ctx, RememberInput{Shard: "upgrade-test", Path: "notes/b.md", Text: "second free note"}); err != nil {
		t.Fatalf("Remember 1: %v", err)
	}
	b1, err := svc.AnchorShard(ctx, "upgrade-test")
	if err != nil {
		t.Fatalf("AnchorShard n=1 (sponsored): %v", err)
	}
	if b1.N != 1 {
		t.Fatalf("expected sponsored n=1, got %d", b1.N)
	}

	// Now fund the wallet! Next anchor (n=2) MUST transition seamlessly to direct v4 NektarAnchor with N=2 (NOT N=0!).
	if err := port.FundTestChainCoins(ctx); err != nil {
		t.Fatalf("FundTestChainCoins: %v", err)
	}

	f2, err := svc.Remember(ctx, RememberInput{Shard: "upgrade-test", Path: "notes/c.md", Text: "first funded direct note"})
	if err != nil {
		t.Fatalf("Remember 2: %v", err)
	}
	b2, err := svc.AnchorShard(ctx, "upgrade-test")
	if err != nil {
		t.Fatalf("AnchorShard n=2 (sponsored -> direct): %v", err)
	}
	if b2.N != 2 {
		t.Fatalf("expected direct n=2, got %d", b2.N)
	}
	var meta2 protocol.BatchAnchorMeta
	if err := json.Unmarshal(b2.BatchMetaJSON, &meta2); err != nil {
		t.Fatalf("unmarshal meta2: %v", err)
	}
	if meta2.ReanchorReason != protocol.ReanchorSponsoredUpgrade || meta2.ReanchorFromTxID != b1.TxID {
		t.Fatalf("expected reanchorReason=%s fromTxid=%s, got %q / %q", protocol.ReanchorSponsoredUpgrade, b1.TxID, meta2.ReanchorReason, meta2.ReanchorFromTxID)
	}
	// Verify on-chain locking script carries N=2 and user's repo shard (NOT the Hub's shard!).
	_, tx2, err := bstack.ParseCarrierBEEF(b2.Beef)
	if err != nil || tx2 == nil {
		t.Fatalf("parse b2 BEEF: %v", err)
	}
	st2, err := contracts.DecodeNektarAnchor(*tx2.Outputs[0].LockingScript)
	if err != nil {
		t.Fatalf("DecodeNektarAnchor b2: %v", err)
	}
	if st2.N != 2 {
		t.Fatalf("on-chain NektarAnchor N=%d, want 2 (N=0 bug regressed!)", st2.N)
	}
	if st2.Shard != b0.ShardID {
		t.Fatalf("on-chain NektarAnchor stole wrong shardID %s != user repo shardID %s", st2.Shard, b0.ShardID)
	}

	// Batch 3: MUST append via strict singleton NektarAnchor.Append (spending b2:0 -> b3:0)!
	f3, err := svc.Remember(ctx, RememberInput{Shard: "upgrade-test", Path: "notes/d.md", Text: "second funded direct note"})
	if err != nil {
		t.Fatalf("Remember 3: %v", err)
	}
	b3, err := svc.AnchorShard(ctx, "upgrade-test")
	if err != nil {
		t.Fatalf("AnchorShard n=3 (strict Append after transition): %v", err)
	}
	if b3.N != 3 {
		t.Fatalf("expected direct n=3, got %d", b3.N)
	}
	var meta3 protocol.BatchAnchorMeta
	_ = json.Unmarshal(b3.BatchMetaJSON, &meta3)
	if meta3.ReanchorReason != "" {
		t.Fatalf("expected normal Append at n=3 with empty ReanchorReason, got %q", meta3.ReanchorReason)
	}

	// 1. VerifyShardChain MUST pass across Sponsored (0..1) -> Direct (2) -> Append (3).
	rep, err := svc.VerifyShardChain("upgrade-test")
	if err != nil || !rep.OK || !rep.AnchorsOK {
		t.Fatalf("VerifyShardChain failed: ok=%v anchorsOk=%v reason=%q err=%v", rep.OK, rep.AnchorsOK, rep.Reason, err)
	}

	// 2. Prove + VerifyFragment MUST pass for both batch 2 and batch 3!
	pb2, vr2, err := svc.Prove(ctx, "upgrade-test", f2.Seq)
	if err != nil || pb2 == nil || vr2 == nil || !vr2.OK {
		t.Fatalf("Prove(batch 2) failed: vr=%+v err=%v", vr2, err)
	}
	pb3, vr3, err := svc.Prove(ctx, "upgrade-test", f3.Seq)
	if err != nil || pb3 == nil || vr3 == nil || !vr3.OK {
		t.Fatalf("Prove(batch 3) failed: vr=%+v err=%v", vr3, err)
	}
	if len(pb3.ChainTail) != 4 || !pb3.ChainTail[0].Sponsored || !pb3.ChainTail[1].Sponsored || pb3.ChainTail[2].Sponsored || pb3.ChainTail[3].Sponsored {
		t.Fatalf("unexpected ChainTail sponsored flags: %+v", pb3.ChainTail)
	}

	// 3. Adversarial check: spoofing custody_handoff on normal v4->v4 (same OwnerPKH) MUST fail closed!
	tampered := *pb3
	tampered.ChainTail = append([]contracts.AnchorLink(nil), pb3.ChainTail...)
	tampered.ChainTail[3].ReanchorReason = protocol.ReanchorCustodyHandoff
	if svr := contracts.VerifyFragmentStructural(tampered); svr.OK {
		t.Fatal("expected spoofed custody_handoff with unchanged OwnerPKH to fail closed")
	}

	// 4. ExportMemoryPacket + VerifyMemoryPacketStream MUST pass offline across Sponsored -> Direct -> Append!
	_, _, bundleBytes, err := svc.ExportMemoryPacket(ctx, ForwardMemoryPacketOpts{Repo: "upgrade-test", Branch: "main", OwnerSync: true})
	if err != nil {
		t.Fatalf("ExportMemoryPacket: %v", err)
	}
	_, archRep, err := memrepo.VerifyMemoryPacketStream(ctx, bytes.NewReader(bundleBytes), memrepo.PacketVerifyOpts{MemoryMode: true})
	if err != nil || archRep == nil || !archRep.OK || archRep.AnchorsVerified != 4 {
		t.Fatalf("VerifyMemoryPacketStream failed: rep=%+v err=%v", archRep, err)
	}
}

func TestAnchorShard_LegacyScriptUpgrade_ReseedsV4Anchor(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	port, err := chain.Open(ctx, chain.Config{Network: "memory", DataDir: dir})
	if err != nil {
		t.Fatalf("chain.Open: %v", err)
	}
	t.Cleanup(func() { _ = port.Close() })
	svc, err := New(db, port, bstack.NewGroupRegistry(), bstack.NewMemoryObjectStore(), Config{})
	if err != nil {
		t.Fatalf("memengine.New: %v", err)
	}
	t.Cleanup(func() { _ = svc.Close() })

	// Commit fragment 1 and record a legacy non-v4 OP_RETURN anchor at n=0 (reproducing __receipts__ prior output!).
	f1, err := svc.Remember(ctx, RememberInput{Shard: "legacy-shard", Path: "notes/old.md", Text: "legacy fragment"})
	if err != nil {
		t.Fatalf("Remember 1: %v", err)
	}
	legacyTx := transaction.NewTransaction()
	prevH, _ := chainhash.NewHashFromHex("2222222222222222222222222222222222222222222222222222222222222222")
	legacyTx.AddInput(&transaction.TransactionInput{
		SourceTXID:       prevH,
		SourceTxOutIndex: 0,
		UnlockingScript:  &script.Script{0x51},
		SequenceNumber:   0xffffffff,
	})
	opRet := script.Script{0x00, 0x6a, 0x04, 'N', 'K', 'T', '0'}
	legacyTx.AddOutput(&transaction.TransactionOutput{Satoshis: 0, LockingScript: &opRet})
	legacyBeef, err := legacyTx.AtomicBEEF(true)
	if err != nil {
		t.Fatalf("legacy AtomicBEEF: %v", err)
	}
	leaf1, _ := hex.DecodeString(f1.Leaf)
	root0, _ := merkle.MerkleRoot([][]byte{leaf1})
	rp0 := core.ChainRp(core.Zero32Bytes(), root0, 1)
	mmr0, _ := merkle.NewMMR(nil)
	_, _ = mmr0.Append(root0)
	q0 := core.ChainStateQ(core.Zero32Bytes(), root0, core.Zero32Bytes(), mmr0.Root())
	_, sid, err := svc.resolveRepoGenesis(ctx, "legacy-shard", nil)
	if err != nil {
		t.Fatalf("resolveRepoGenesis: %v", err)
	}
	if err := db.RecordBatchAnchor(store.BatchAnchor{
		Shard:       "legacy-shard",
		ShardID:     sid,
		N:           0,
		Size:        1,
		RootHex:     core.ToHex(root0),
		ChainedHex:  core.ToHex(rp0),
		StateHash:   core.ToHex(q0),
		MmrRoot:     core.ToHex(mmr0.Root()),
		TxID:        legacyTx.TxID().String(),
		Beef:        legacyBeef,
		Settled:     true,
		BlockHeight: 1,
		CreatedAt:   time.Now().Unix(),
	}, []int64{f1.Seq}); err != nil {
		t.Fatalf("RecordBatchAnchor legacy: %v", err)
	}

	// Commit fragment 2 -> AnchorShard MUST upgrade cleanly from legacy n=0 to spendable v4 NektarAnchor at n=1!
	if _, err := svc.Remember(ctx, RememberInput{Shard: "legacy-shard", Path: "notes/new.md", Text: "post-upgrade fragment"}); err != nil {
		t.Fatalf("Remember 2: %v", err)
	}
	b1, err := svc.AnchorShard(ctx, "legacy-shard")
	if err != nil {
		t.Fatalf("AnchorShard n=1 (legacy upgrade): %v", err)
	}
	if b1.N != 1 {
		t.Fatalf("expected upgraded n=1, got %d", b1.N)
	}
	var meta1 protocol.BatchAnchorMeta
	_ = json.Unmarshal(b1.BatchMetaJSON, &meta1)
	if meta1.ReanchorReason != protocol.ReanchorLegacyScriptUpgrade {
		t.Fatalf("expected legacy_script_upgrade, got %q", meta1.ReanchorReason)
	}

	// Commit fragment 3 -> AnchorShard MUST strictly Append spending b1:0 -> b2:0!
	f3, err := svc.Remember(ctx, RememberInput{Shard: "legacy-shard", Path: "notes/third.md", Text: "strict append after upgrade"})
	if err != nil {
		t.Fatalf("Remember 3: %v", err)
	}
	b2, err := svc.AnchorShard(ctx, "legacy-shard")
	if err != nil {
		t.Fatalf("AnchorShard n=2 (strict Append): %v", err)
	}
	if b2.N != 2 {
		t.Fatalf("expected n=2, got %d", b2.N)
	}

	rep, err := svc.VerifyShardChain("legacy-shard")
	if err != nil || !rep.OK || !rep.AnchorsOK {
		t.Fatalf("VerifyShardChain failed after legacy upgrade: ok=%v anchorsOk=%v reason=%q err=%v", rep.OK, rep.AnchorsOK, rep.Reason, err)
	}
	if _, vr, pErr := svc.Prove(ctx, "legacy-shard", f3.Seq); pErr != nil || vr == nil || !vr.OK {
		t.Fatalf("Prove(f3) after legacy upgrade failed: vr=%+v err=%v", vr, pErr)
	}
}

func TestVerifyShardChain_And_Archive_AdjudicationCheckpointTrace(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	port, err := chain.Open(ctx, chain.Config{Network: "memory", DataDir: dir})
	if err != nil {
		t.Fatalf("chain.Open: %v", err)
	}
	t.Cleanup(func() { _ = port.Close() })
	svc, err := New(db, port, bstack.NewGroupRegistry(), bstack.NewMemoryObjectStore(), Config{})
	if err != nil {
		t.Fatalf("memengine.New: %v", err)
	}
	t.Cleanup(func() { _ = svc.Close() })

	// Persist one normal note and one signed v2 AdjudicationTransition, then anchor via AnchorShard
	// (which runs ensureAdjudicationCheckpointFragmentLocked -> RecordClass='trace', Class='adjudication_checkpoint').
	if _, err := svc.Remember(ctx, RememberInput{Shard: "bought/mainnet-v1", Path: "facts/base.md", Text: "agent_role(\"agent-1\", \"trader\")."}); err != nil {
		t.Fatalf("Remember: %v", err)
	}
	if _, err := svc.AnchorShard(ctx, "bought/mainnet-v1"); err != nil {
		t.Fatalf("AnchorShard 0: %v", err)
	}

	inDigest, err := protocol.ComputeAdjudicationInputDigest(`can_spend("agent-1","eur",4500)`, -1, nil)
	if err != nil {
		t.Fatalf("ComputeAdjudicationInputDigest: %v", err)
	}
	pubHex := port.IdentityPubHex()
	if sp, spErr := port.SigningPubKey(ctx); spErr == nil && sp != nil {
		pubHex = hex.EncodeToString(sp.Compressed())
	}
	_, err = db.AppendAdjudicationTransition("bought/mainnet-v1", func(nextSeq uint64, prevPost string) (store.AdjudicationTransitionRow, error) {
		cand := protocol.AdjudicationTransition{
			Shard:            "bought/mainnet-v1",
			Seq:              nextSeq,
			QueryAtom:        `can_spend("agent-1","eur",4500)`,
			AtAnchor:         -1,
			PreStateRoot:     prevPost,
			InputDigest:      inDigest,
			Verdict:          protocol.VerdictProven,
			DerivationDigest: strings.Repeat("a", 64),
			OutputDigest:     strings.Repeat("b", 64),
			TimestampMS:      time.Now().UnixMilli(),
		}
		fin, fErr := protocol.FinalizeAdjudicationTransition(cand, pubHex, func(dig []byte) ([]byte, error) {
			return port.SignDigest(ctx, dig)
		})
		if fErr != nil {
			return store.AdjudicationTransitionRow{}, fErr
		}
		raw, _ := json.Marshal(fin)
		return store.AdjudicationTransitionRow{
			Shard:         fin.Shard,
			Seq:           fin.Seq,
			ID:            fin.ID,
			PostStateRoot: fin.PostStateRoot,
			AnchorBatchN:  -1,
			BodyJSON:      raw,
			CreatedAt:     time.Now().Unix(),
		}, nil
	})
	if err != nil {
		t.Fatalf("AppendAdjudicationTransition: %v", err)
	}

	// AnchorShard creates the adjudication_checkpoint trace fragment at seq=2 and anchors it!
	if _, err := svc.AnchorShard(ctx, "bought/mainnet-v1"); err != nil {
		t.Fatalf("AnchorShard 1 (adjudication checkpoint): %v", err)
	}

	// 1. VerifyShardChain MUST report green (closing the bought/mainnet-v1 seq 2 RED bug!).
	rep, err := svc.VerifyShardChain("bought/mainnet-v1")
	if err != nil || !rep.OK || !rep.AnchorsOK {
		t.Fatalf("VerifyShardChain failed on adjudication checkpoint trace: ok=%v brokenSeq=%d reason=%q err=%v", rep.OK, rep.BrokenSeq, rep.Reason, err)
	}

	// 2. VerifyMemoryPacketStream MUST also verify the adjudication_checkpoint trace leaf offline!
	_, _, bundleBytes, err := svc.ExportMemoryPacket(ctx, ForwardMemoryPacketOpts{Repo: "bought/mainnet-v1", Branch: "main", OwnerSync: true})
	if err != nil {
		t.Fatalf("ExportMemoryPacket: %v", err)
	}
	_, archRep, err := memrepo.VerifyMemoryPacketStream(ctx, bytes.NewReader(bundleBytes), memrepo.PacketVerifyOpts{MemoryMode: true})
	if err != nil || archRep == nil || !archRep.OK {
		t.Fatalf("VerifyMemoryPacketStream failed on adjudication checkpoint trace: rep=%+v err=%v", archRep, err)
	}

	// 3. Adversarial check: 1-byte tamper inside the AdjudicationTransition JSON MUST fail closed!
	frags, err := db.ListFragments("bought/mainnet-v1")
	if err != nil || len(frags) < 2 {
		t.Fatalf("ListFragments: len=%d err=%v", len(frags), err)
	}
	traceFrag := frags[1]
	tampered := append([]byte(nil), traceFrag.Data...)
	tampered = []byte(strings.Replace(string(tampered), "4500", "9500", 1))
	transBytes, _ := hex.DecodeString(traceFrag.TransitionHash)
	if vErr := protocol.VerifyTraceRecordPayload(tampered, traceFrag.Class, transBytes); vErr == nil {
		t.Fatal("expected 1-byte tampered AdjudicationTransition trace payload to fail closed")
	}
}

func TestAnchorShard_CustodyHandoff_ForeignOwnerPKHToEmbedded_FullVerification(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	port, err := chain.Open(ctx, chain.Config{Network: "memory", DataDir: dir})
	if err != nil {
		t.Fatalf("chain.Open: %v", err)
	}
	t.Cleanup(func() { _ = port.Close() })
	svc, err := New(db, port, bstack.NewGroupRegistry(), bstack.NewMemoryObjectStore(), Config{})
	if err != nil {
		t.Fatalf("memengine.New: %v", err)
	}
	t.Cleanup(func() { _ = svc.Close() })

	// Commit fragment 1 and seed batch n=0 with a spendable v4 NektarAnchor UTXO whose OwnerPKH
	// belongs to a separate wallet identity that the current embedded wallet cannot sign.
	f1, err := svc.Remember(ctx, RememberInput{Shard: "handoff-shard", Path: "policy/0.mg", Text: "forbid(P, A, R) :- false."})
	if err != nil {
		t.Fatalf("Remember 1: %v", err)
	}
	genesisPub, shardID, err := svc.resolveRepoGenesis(ctx, "handoff-shard", nil)
	if err != nil {
		t.Fatalf("resolveRepoGenesis: %v", err)
	}
	leafBytes, _ := hex.DecodeString(f1.Leaf)
	root0, _ := merkle.MerkleRoot([][]byte{leafBytes})
	rp0 := core.ChainRp(core.Zero32Bytes(), root0, 1)
	mmr0, _ := merkle.NewMMR(nil)
	_, _ = mmr0.Append(root0)
	mmrRoot0 := mmr0.Root()
	metaHash0, meta0 := svc.buildAnchorBatchMetaStruct("handoff-shard", core.Zero32Bytes(), mmrRoot0)
	q0 := core.ChainStateQ(core.Zero32Bytes(), root0, metaHash0, mmrRoot0)
	metaJSON0, _ := svc.finalizeSignedBatchMetaJSON(ctx, meta0, batchAuthSignInput{
		shard:      "handoff-shard",
		shardID:    shardID,
		nextN:      0,
		nowUnix:    time.Now().Unix(),
		batchSize:  1,
		root:       root0,
		rp:         rp0,
		nextStateQ: q0,
	})
	foreignOwnerPKH := make([]byte, 20)
	for i := range foreignOwnerPKH {
		foreignOwnerPKH[i] = 0x33
	}
	lock0, err := contracts.EncodeAnchorLockingScript(contracts.AnchorState{
		Shard:     shardID,
		OwnerPub:  genesisPub,
		OwnerPKH:  foreignOwnerPKH,
		N:         0,
		Size:      1,
		R:         root0,
		Rp:        rp0,
		StateHash: q0,
		MmrRoot:   mmrRoot0,
		Tag:       core.TagRPrime,
		Metanet:   true,
	})
	if err != nil {
		t.Fatalf("EncodeAnchorLockingScript n=0: %v", err)
	}
	tx0 := transaction.NewTransaction()
	fakePrev, _ := chainhash.NewHashFromHex(strings.Repeat("22", 32))
	tx0.AddInput(&transaction.TransactionInput{
		SourceTXID:       fakePrev,
		SourceTxOutIndex: 0,
		UnlockingScript:  &script.Script{0x51},
		SequenceNumber:   0xffffffff,
	})
	tx0.AddOutput(&transaction.TransactionOutput{Satoshis: 1, LockingScript: lock0})
	beef0, err := tx0.AtomicBEEF(true)
	if err != nil {
		t.Fatalf("AtomicBEEF n=0: %v", err)
	}
	if err := db.RecordBatchAnchor(store.BatchAnchor{
		Shard:         "handoff-shard",
		N:             0,
		Size:          1,
		RootHex:       core.ToHex(root0),
		ChainedHex:    core.ToHex(rp0),
		StateHash:     core.ToHex(q0),
		MmrRoot:       core.ToHex(mmrRoot0),
		BatchMetaJSON: metaJSON0,
		ShardID:       shardID,
		TxID:          tx0.TxID().String(),
		Settled:       false,
		Beef:          beef0,
		CreatedAt:     time.Now().Unix(),
	}, []int64{f1.Seq}); err != nil {
		t.Fatalf("RecordBatchAnchor n=0: %v", err)
	}

	// Commit fragment 2 while running on embedded wallet -> AnchorShard MUST perform custody_handoff cleanly!
	f2, err := svc.Remember(ctx, RememberInput{Shard: "handoff-shard", Path: "policy/1.mg", Text: "policy rule v2 after custody switch"})
	if err != nil {
		t.Fatalf("Remember 2: %v", err)
	}
	b1, err := svc.AnchorShard(ctx, "handoff-shard")
	if err != nil || b1 == nil {
		t.Fatalf("AnchorShard n=1 (client->embedded custody_handoff): b1=%v err=%v", b1, err)
	}
	if b1.N != 1 {
		t.Fatalf("expected n=1, got %d", b1.N)
	}
	var meta1 protocol.BatchAnchorMeta
	_ = json.Unmarshal(b1.BatchMetaJSON, &meta1)
	if meta1.ReanchorReason != protocol.ReanchorCustodyHandoff || meta1.ReanchorFromTxID != tx0.TxID().String() {
		t.Fatalf("expected custody_handoff from %s, got reason=%q from=%q", tx0.TxID().String(), meta1.ReanchorReason, meta1.ReanchorFromTxID)
	}

	// Subsequent batch n=2 under same embedded wallet MUST resume strict UTXO Append!
	f3, err := svc.Remember(ctx, RememberInput{Shard: "handoff-shard", Path: "policy/2.mg", Text: "policy rule v3 strict append"})
	if err != nil {
		t.Fatalf("Remember 3: %v", err)
	}
	b2, err := svc.AnchorShard(ctx, "handoff-shard")
	if err != nil || b2 == nil || b2.N != 2 {
		t.Fatalf("AnchorShard n=2 (strict Append): b2=%+v err=%v", b2, err)
	}
	rep, err := svc.VerifyShardChain("handoff-shard")
	if err != nil || !rep.OK || !rep.AnchorsOK {
		t.Fatalf("VerifyShardChain failed after client->embedded custody_handoff: ok=%v anchorsOk=%v reason=%q err=%v", rep.OK, rep.AnchorsOK, rep.Reason, err)
	}
	if _, vr, pErr := svc.Prove(ctx, "handoff-shard", f2.Seq); pErr != nil || vr == nil || !vr.OK {
		t.Fatalf("Prove(f2) failed across custody_handoff: vr=%+v err=%v", vr, pErr)
	}
	if _, vr, pErr := svc.Prove(ctx, "handoff-shard", f3.Seq); pErr != nil || vr == nil || !vr.OK {
		t.Fatalf("Prove(f3) failed after custody_handoff: vr=%+v err=%v", vr, pErr)
	}
}
