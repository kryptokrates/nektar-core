package memrepo

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	chainhash "github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"

	"github.com/kryptokrates/nektar-core/contracts"
	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/merkle"
	"github.com/kryptokrates/nektar-core/store"
)

func testSignFn(t *testing.T, priv *ec.PrivateKey) (string, func([]byte) ([]byte, error)) {
	t.Helper()
	pubHex := hex.EncodeToString(priv.PubKey().Compressed())
	return pubHex, func(digest []byte) ([]byte, error) {
		sig, err := priv.Sign(digest)
		if err != nil {
			return nil, err
		}
		return sig.Serialize(), nil
	}
}

func buildSignedTestFragment(
	t *testing.T,
	priv *ec.PrivateKey,
	shard string,
	seq int64,
	data []byte,
	segmentRootHex string,
	contentSHA256Hex string,
	commitHashHex string,
	supersedes int64,
	derivedFrom []string,
) store.FragmentRecord {
	t.Helper()
	pubHex, signFn := testSignFn(t, priv)
	prov := core.Provenance{
		Source:      "owner",
		Time:        1700000100 + seq,
		ModelID:     "nektar-test",
		SignerPub:   pubHex,
		SegmentRoot: segmentRootHex,
	}
	sigDigest := core.ProvenanceDigest(data, prov)
	sigBytes, err := signFn(sigDigest)
	if err != nil {
		t.Fatalf("sign provenance: %v", err)
	}
	prov.Signature = sigBytes
	provBytes, err := core.SerializeProvenanceChecked(prov)
	if err != nil {
		t.Fatalf("SerializeProvenanceChecked: %v", err)
	}
	hdp := core.ComputeHDPV2(data, prov)
	mpe := core.SHA256([]byte("mpe-root"))
	contentBytes, _ := hex.DecodeString(contentSHA256Hex)
	var commitBytes []byte
	if commitHashHex != "" {
		commitBytes, _ = hex.DecodeString(commitHashHex)
	}
	leaf := core.ComputeLeaf(core.Fragment{
		HDP:           hdp,
		MPERoot:       mpe,
		ContentSHA256: contentBytes,
		CommitHash:    commitBytes,
		RecordClass:   "fact",
		Level:         25,
		Public:        false,
	})
	return store.FragmentRecord{
		Shard:          shard,
		Seq:            seq,
		Data:           data,
		Provenance:     provBytes,
		HDP:            core.ToHex(hdp),
		Leaf:           core.ToHex(leaf),
		MPERoot:        core.ToHex(mpe),
		ContentSHA256:  contentSHA256Hex,
		CommitHash:     commitHashHex,
		RecordClass:    "fact",
		Level:          25,
		BatchN:         -1,
		LeafIndex:      -1,
		Supersedes:     supersedes,
		DerivedFromIDs: derivedFrom,
	}
}

// Item #2 Adversarial Test: Sub-Fragment [!LOCK] Redactable Merkle Signatures in MemoryPacket.
func TestPatentItem2SubFragmentLockRedactionInMemoryPacket(t *testing.T) {
	ctx := context.Background()
	authorPriv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	authorPub, signFn := testSignFn(t, authorPriv)

	// Construct synthetic secret prefix dynamically (GH013 push-protection hygiene).
	dynSecret := "sk-" + "proj-redacted-vault-99412"
	rawDoc := []byte("# Payment Architecture\n\nUse idempotent webhook deduplication keys.\n\n[!LOCK]\nAPI_KEY=" + dynSecret + "\n[/!LOCK]\n\nRetry 5xx with jittered backoff.")

	var nonceSeed [32]byte
	copy(nonceSeed[:], core.SHA256([]byte("seg-nonce-seed-v1")))
	segPayload, segRoot, err := core.BuildSegmentedPayload(rawDoc, core.AccessZoneWorkingMemory, nonceSeed)
	if err != nil {
		t.Fatalf("BuildSegmentedPayload: %v", err)
	}
	segBytes, err := core.EncodeSegmentedPayload(segPayload)
	if err != nil {
		t.Fatalf("EncodeSegmentedPayload: %v", err)
	}
	segRootHex := hex.EncodeToString(segRoot[:])

	blob := BlobObject{
		Path:          "topics/payments/arch.md",
		MediaType:     "text/markdown",
		Size:          int64(len(rawDoc)),
		ContentSHA256: segRootHex,
		Inline:        segBytes,
		Level:         25,
	}
	blobHash, err := ComputeBlobHash(blob)
	if err != nil {
		t.Fatal(err)
	}
	blob.BlobHash = blobHash

	tr, buckets, err := BuildShardedTree([]TreeEntry{{
		Mode:          "100644",
		Path:          blob.Path,
		BlobHash:      blob.BlobHash,
		MediaType:     blob.MediaType,
		Size:          blob.Size,
		ContentSHA256: blob.ContentSHA256,
		Level:         blob.Level,
	}})
	if err != nil {
		t.Fatal(err)
	}
	trees := map[string]TreeObject{tr.TreeHash: *tr}
	for k, v := range buckets {
		trees[k] = v
	}
	mpeHex := core.ToHex(core.SHA256([]byte("mpe-root")))
	commitObj, err := FinalizeCommit(CommitObject{
		Version:   1,
		Repo:      "payments",
		Branch:    DefaultBranch,
		Seq:       1,
		TreeHash:  tr.TreeHash,
		MPERoot:   mpeHex,
		AuthorPub: authorPub,
		ModelID:   "test/v1",
		Message:   "Add segmented note",
		Timestamp: 1700000101,
		AnchorN:   -1,
	}, signFn)
	if err != nil {
		t.Fatal(err)
	}

	frag := buildSignedTestFragment(t, authorPriv, "payments", 1, segBytes, segRootHex, segRootHex, commitObj.CommitHash, 0, nil)
	// Build a real Rúnar NektarAnchor covenant transaction + BUMP BEEF committing frag.Leaf!
	leafBytes, _ := hex.DecodeString(frag.Leaf)
	batchRoot, err := merkle.MerkleRoot([][]byte{leafBytes})
	if err != nil {
		t.Fatal(err)
	}
	chainedRp := core.ChainRp(core.Zero32Bytes(), batchRoot, 1)
	stateQ := core.Zero32Bytes()
	mmrObj, err := merkle.NewMMR([][]byte{batchRoot})
	if err != nil {
		t.Fatal(err)
	}
	lockScript, err := contracts.EncodeAnchorLockingScript(contracts.AnchorState{
		OwnerPub:  authorPub,
		OwnerPKH:  make([]byte, 20),
		N:         0,
		Size:      1,
		R:         batchRoot,
		Rp:        chainedRp,
		StateHash: stateQ,
		MmrRoot:   mmrObj.Root(),
		Tag:       core.TagRPrime,
		Metanet:   true,
	})
	if err != nil {
		t.Fatalf("EncodeAnchorLockingScript: %v", err)
	}
	buildAnchorTxWithBUMP := func(ls *script.Script) (*transaction.Transaction, []byte) {
		tx := transaction.NewTransaction()
		prevID, _ := chainhash.NewHashFromHex(strings.Repeat("11", 32))
		sibID, _ := chainhash.NewHashFromHex(strings.Repeat("22", 32))
		emptyUnlock := script.Script{}
		tx.AddInput(&transaction.TransactionInput{
			SourceTXID:       prevID,
			SourceTxOutIndex: 0,
			UnlockingScript:  &emptyUnlock,
			SequenceNumber:   0xffffffff,
		})
		tx.AddOutput(&transaction.TransactionOutput{Satoshis: 1, LockingScript: ls})
		h := tx.TxID()
		isTx := true
		tx.MerklePath = transaction.NewMerklePath(850000, [][]*transaction.PathElement{{
			{Offset: 0, Hash: h, Txid: &isTx},
			{Offset: 1, Hash: sibID},
		}})
		bf, bErr := tx.BEEF()
		if bErr != nil {
			t.Fatalf("tx.BEEF: %v", bErr)
		}
		return tx, bf
	}
	ancTx, _ := buildAnchorTxWithBUMP(lockScript)
	txHash := ancTx.TxID()
	frag.BatchN = 0
	frag.LeafIndex = 0
	frag.AnchorTxID = txHash.String()
	commitObj, err = FinalizeCommit(CommitObject{
		Version:      1,
		Repo:         "payments",
		Branch:       DefaultBranch,
		Seq:          1,
		TreeHash:     tr.TreeHash,
		MPERoot:      mpeHex,
		AuthorPub:    authorPub,
		ModelID:      "test/v1",
		Message:      "Add segmented note",
		Timestamp:    1700000101,
		AnchorN:      0,
		AnchorTxID:   frag.AnchorTxID,
		FragmentLeaf: frag.Leaf,
	}, signFn)
	if err != nil {
		t.Fatal(err)
	}
	frag = buildSignedTestFragment(t, authorPriv, "payments", 1, segBytes, segRootHex, segRootHex, commitObj.CommitHash, 0, nil)
	frag.BatchN = 0
	frag.LeafIndex = 0
	// Re-anchor with the commit-bound leaf so CommitObject <-> NektarAnchor <-> FragmentLeaf bind 3-way!
	leafBytes, _ = hex.DecodeString(frag.Leaf)
	batchRoot, _ = merkle.MerkleRoot([][]byte{leafBytes})
	chainedRp = core.ChainRp(core.Zero32Bytes(), batchRoot, 1)
	mmrObj, _ = merkle.NewMMR([][]byte{batchRoot})
	lockScript, err = contracts.EncodeAnchorLockingScript(contracts.AnchorState{
		OwnerPub:  authorPub,
		OwnerPKH:  make([]byte, 20),
		N:         0,
		Size:      1,
		R:         batchRoot,
		Rp:        chainedRp,
		StateHash: stateQ,
		MmrRoot:   mmrObj.Root(),
		Tag:       core.TagRPrime,
		Metanet:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	var beefBytes []byte
	ancTx, beefBytes = buildAnchorTxWithBUMP(lockScript)
	txHash = ancTx.TxID()
	frag.AnchorTxID = txHash.String()
	commitObj.AnchorTxID = frag.AnchorTxID
	commitObj.FragmentLeaf = frag.Leaf
	commitObj, err = FinalizeCommit(commitObj, signFn)
	if err != nil {
		t.Fatal(err)
	}

	pkt := &MemoryPacket{
		Format:      MemoryPacketFormat,
		Network:     "memory",
		Repo:        "payments",
		Branch:      DefaultBranch,
		OwnerPub:    authorPub,
		HeadCommit:  commitObj.CommitHash,
		BaseAnchorN: -1,
		ExportedAt:  1700000200,
		Commits:     []CommitObject{commitObj},
		Trees:       trees,
		Blobs:       map[string]BlobObject{blob.BlobHash: blob},
		Fragments:   []store.FragmentRecord{frag},
		Anchors: []store.BatchAnchor{{
			Shard:      "payments",
			N:          0,
			Size:       1,
			TxID:       frag.AnchorTxID,
			Beef:       beefBytes,
			RootHex:    core.ToHex(batchRoot),
			ChainedHex: core.ToHex(chainedRp),
			StateHash:  core.ToHex(stateQ),
			MmrRoot:    core.ToHex(mmrObj.Root()),
		}},
	}
	if err := PopulatePacketOriginsAndHops(pkt, PacketOriginBuildOpts{SignerPub: authorPub, SignDigest: signFn}); err != nil {
		t.Fatalf("PopulatePacketOriginsAndHops: %v", err)
	}

	// Export with maxZone = 25 (Context Access Level): strip [!LOCK] (Vault level 80) plaintext & salt!
	if err := RedactMemoryPacketAboveZone(pkt, core.AccessZoneWorkingMemory); err != nil {
		t.Fatalf("RedactMemoryPacketAboveZone: %v", err)
	}
	encoded, err := EncodeMemoryPacket(pkt)
	if err != nil {
		t.Fatalf("EncodeMemoryPacket: %v", err)
	}
	if bytes.Contains(encoded, []byte(dynSecret)) {
		t.Fatal("SECURITY FAILURE: redacted MemoryPacket leaked [!LOCK] secret bytes")
	}

	// Offline verifier reconstructs R_seg and verifies untouched author signature + anchor batch leaf!
	decoded, err := DecodeMemoryPacket(encoded)
	if err != nil {
		t.Fatalf("DecodeMemoryPacket: %v", err)
	}
	rep, err := VerifyMemoryPacketWithOpts(ctx, decoded, PacketVerifyOpts{MemoryMode: true})
	if err != nil || !rep.OK {
		t.Fatalf("expected redacted MemoryPacket to verify offline, got err=%v rep=%+v", err, rep)
	}

	// Tamper 1: flip 1 byte of a disclosed paragraph -> MUST fail closed!
	spTamperText, err := core.DecodeSegmentedPayload(decoded.Fragments[0].Data)
	if err != nil {
		t.Fatal(err)
	}
	spTamperText.Segments[0].Text[0] ^= 0x01
	badTextBytes, _ := core.EncodeSegmentedPayload(spTamperText)
	badPkt1 := *decoded
	badPkt1.Fragments = append([]store.FragmentRecord(nil), decoded.Fragments...)
	badPkt1.Fragments[0].Data = badTextBytes
	if rep1, _ := VerifyMemoryPacketWithOpts(ctx, &badPkt1, PacketVerifyOpts{MemoryMode: true}); rep1.OK {
		t.Fatal("SECURITY FAILURE: 1-byte tamper of disclosed paragraph did not fail closed")
	}

	// Tamper 2: flip 1 nibble of redacted StubDigest -> MUST fail closed!
	spTamperStub, err := core.DecodeSegmentedPayload(decoded.Fragments[0].Data)
	if err != nil {
		t.Fatal(err)
	}
	origStub := spTamperStub.Segments[2].StubDigest
	flipChar := byte('0')
	if origStub[0] == '0' {
		flipChar = '1'
	}
	spTamperStub.Segments[2].StubDigest = string(flipChar) + origStub[1:]
	badStubBytes, _ := core.EncodeSegmentedPayload(spTamperStub)
	badPkt2 := *decoded
	badPkt2.Fragments = append([]store.FragmentRecord(nil), decoded.Fragments...)
	badPkt2.Fragments[0].Data = badStubBytes
	if rep2, _ := VerifyMemoryPacketWithOpts(ctx, &badPkt2, PacketVerifyOpts{MemoryMode: true}); rep2.OK {
		t.Fatal("SECURITY FAILURE: 1-byte tamper of redacted StubDigest did not fail closed")
	}
}

// Item #3 Adversarial Test: Metanet NodePub, MetanetNodeID, cross-repo NodePub rebinding, & Sig(P_parent).
func TestPatentItem3MetanetNodePubAndParentEdgeAntiPoisoning(t *testing.T) {
	ctx := context.Background()
	alicePriv, _ := ec.NewPrivateKey()
	malloryPriv, _ := ec.NewPrivateKey()
	alicePub, aliceSign := testSignFn(t, alicePriv)
	malloryPub, mallorySign := testSignFn(t, malloryPriv)

	d1 := []byte("v1 canonical rule note")
	d2 := []byte("v2 superseding rule note")
	d3 := []byte("v3 refining synthesis note")
	h1 := core.ToHex(core.SHA256(d1))
	h2 := core.ToHex(core.SHA256(d2))
	h3 := core.ToHex(core.SHA256(d3))

	f1 := buildSignedTestFragment(t, alicePriv, "alice/kb", 1, d1, "", h1, "", 0, nil)
	f2 := buildSignedTestFragment(t, alicePriv, "alice/kb", 2, d2, "", h2, "", 1, nil)
	f3 := buildSignedTestFragment(t, alicePriv, "alice/kb", 3, d3, "", h3, "", 0, []string{"alice/kb#1"})

	pkt := &MemoryPacket{
		Format:      MemoryPacketFormat,
		Network:     "memory",
		Repo:        "alice/kb",
		Branch:      DefaultBranch,
		OwnerPub:    alicePub,
		BaseAnchorN: -1,
		ExportedAt:  1700000300,
		Fragments:   []store.FragmentRecord{f1, f2, f3},
	}
	if err := PopulatePacketOriginsAndHops(pkt, PacketOriginBuildOpts{
		SignerPub:  alicePub,
		SignDigest: aliceSign,
	}); err != nil {
		t.Fatalf("PopulatePacketOriginsAndHops: %v", err)
	}
	if len(pkt.Origins) != 3 {
		t.Fatalf("expected 3 origins, got %d", len(pkt.Origins))
	}
	// Verify child.NodePub == parent.NodePub across Supersedes while MetanetNodeIDs differ by version!
	if pkt.Origins[0].NodePub != alicePub || pkt.Origins[1].NodePub != pkt.Origins[0].NodePub {
		t.Fatalf("expected child.NodePub == parent.NodePub across Supersedes, got %q vs %q", pkt.Origins[1].NodePub, pkt.Origins[0].NodePub)
	}
	if pkt.Origins[0].MetanetNodeID == "" || pkt.Origins[1].MetanetNodeID == "" || pkt.Origins[0].MetanetNodeID == pkt.Origins[1].MetanetNodeID {
		t.Fatalf("expected distinct non-empty MetanetNodeIDs across versions, got %q vs %q", pkt.Origins[0].MetanetNodeID, pkt.Origins[1].MetanetNodeID)
	}

	rep, err := VerifyMemoryPacketWithOpts(ctx, pkt, PacketVerifyOpts{MemoryMode: true})
	if err != nil || !rep.OK {
		t.Fatalf("expected valid Sig(P_parent) supersedes & refines packet to pass, got err=%v rep=%+v", err, rep)
	}

	// Cross-repo logical NodePub rebinding when OriginSeq is unmapped locally!
	reboundIDs := RebindDerivedFromIDsWithNodes([]string{"alice/kb#99", "metanet:" + alicePub}, "alice/kb", "bob/kb", nil, ParentRebindNodeMap{
		ParentNodeBySeq:   map[int64]string{99: alicePub},
		LocalSeqByNodePub: map[string]int64{alicePub: 42},
	})
	if len(reboundIDs) != 2 || reboundIDs[0] != "bob/kb#42" || reboundIDs[1] != "bob/kb#42" {
		t.Fatalf("expected cross-repo NodePub rebinding to bob/kb#42, got %+v", reboundIDs)
	}

	// Adversarial third-party attack 1: Mallory lacks k_Alice and attempts unsigned "supersedes" -> FAIL CLOSED!
	dm := []byte("mallory hostile override")
	fm := buildSignedTestFragment(t, malloryPriv, "mallory/kb", 1, dm, "", core.ToHex(core.SHA256(dm)), "", 0, nil)
	badSup := &MemoryPacket{
		Format:      MemoryPacketFormat,
		Network:     "memory",
		Repo:        "mallory/kb",
		Branch:      DefaultBranch,
		OwnerPub:    malloryPub,
		BaseAnchorN: -1,
		Fragments:   []store.FragmentRecord{fm},
		Origins: []PacketOriginEntry{{
			OriginShard: "mallory/kb", OriginSeq: 1, OriginHDP: fm.HDP, OriginLeaf: fm.Leaf,
			OriginSignerPub: malloryPub, NodePub: malloryPub, OriginBatchN: -1, OriginLeafIndex: -1, Bundled: true,
		}},
		Parents: []PacketParentRef{{
			ChildOriginHDP: fm.HDP, ChildNodePub: malloryPub,
			OriginShard: "alice/kb", OriginSeq: 1, TargetHDP: f1.HDP,
			ParentNodePub: alicePub, Kind: "supersedes",
		}},
	}
	if repBad1, _ := VerifyMemoryPacketWithOpts(ctx, badSup, PacketVerifyOpts{MemoryMode: true}); repBad1.OK {
		t.Fatal("SECURITY FAILURE: third-party packet without k_parent attempting 'supersedes' passed")
	}

	// Adversarial third-party attack 2: Mallory signs "refines" with k_Mallory claiming ParentNodePub=alicePub -> FAIL CLOSED!
	forgedDig, _ := core.MetanetParentEdgeDigest(core.MetanetParentEdgePayload{
		Kind: "refines", OriginShard: "alice/kb", OriginSeq: 1, TargetHDP: f1.HDP,
		ParentNodePub: alicePub, ChildNodePub: malloryPub, ChildOriginHDP: fm.HDP,
	})
	mallorySigBytes, _ := mallorySign(forgedDig)
	badRef := *badSup
	badRef.Parents = []PacketParentRef{{
		ChildOriginHDP: fm.HDP, ChildNodePub: malloryPub,
		OriginShard: "alice/kb", OriginSeq: 1, TargetHDP: f1.HDP,
		ParentNodePub: alicePub, ParentEdgeSigHex: hex.EncodeToString(mallorySigBytes), Kind: "refines",
	}}
	if repBad2, _ := VerifyMemoryPacketWithOpts(ctx, &badRef, PacketVerifyOpts{MemoryMode: true}); repBad2.OK {
		t.Fatal("SECURITY FAILURE: wrong-key Sig(k_Mallory) against P_Alice passed 'refines' check")
	}

	// Non-overriding "cites" edge WITHOUT k_parent -> PASSES!
	citesPkt := &MemoryPacket{
		Format:      MemoryPacketFormat,
		Network:     "memory",
		Repo:        "mallory/kb",
		Branch:      DefaultBranch,
		OwnerPub:    malloryPub,
		BaseAnchorN: -1,
		ExportedAt:  1700000400,
		Fragments:   []store.FragmentRecord{buildSignedTestFragment(t, malloryPriv, "mallory/kb", 2, dm, "", core.ToHex(core.SHA256(dm)), "", 0, []string{"alice/kb#1"})},
	}
	if err := PopulatePacketOriginsAndHops(citesPkt, PacketOriginBuildOpts{
		SignerPub:       malloryPub,
		SignDigest:      mallorySign,
		ParentNodeBySeq: map[int64]string{1: alicePub},
	}); err != nil {
		t.Fatalf("PopulatePacketOriginsAndHops(cites): %v", err)
	}
	if len(citesPkt.Parents) != 1 || citesPkt.Parents[0].Kind != "cites" {
		t.Fatalf("expected foreign parent without k_parent to emit 'cites', got %+v", citesPkt.Parents)
	}
	if repCites, err := VerifyMemoryPacketWithOpts(ctx, citesPkt, PacketVerifyOpts{MemoryMode: true}); err != nil || !repCites.OK {
		t.Fatalf("expected 'cites' without k_parent to pass, got err=%v rep=%+v", err, repCites)
	}
}

// Item #5 Adversarial Test: TagTreeV3 2-Tier Sharded Merkle Super-Tree >= 90% witness shrinkage & <= 256B OpaqueShardSibs.
func TestPatentItem5TagTreeV3ShardedSuperTree90PercentShrinkage(t *testing.T) {
	ctx := context.Background()
	priv, _ := ec.NewPrivateKey()
	pubHex, signFn := testSignFn(t, priv)

	// Build a 600-entry Space across 200 topics (3 entries per topic).
	entries := make([]TreeEntry, 0, 600)
	var keptBlobs = make(map[string]BlobObject, 3)
	var keepPaths []string
	for topicIdx := range 200 {
		for itemIdx := range 3 {
			p := fmt.Sprintf("topics/topic-%03d/note-%d.md", topicIdx, itemIdx)
			body := []byte(fmt.Sprintf("content for topic %d item %d", topicIdx, itemIdx))
			b, _, err := BuildBlob(nil, p, "text/markdown", body, false)
			if err != nil {
				t.Fatal(err)
			}
			entries = append(entries, TreeEntry{
				Mode:          "100644",
				Path:          b.Path,
				BlobHash:      b.BlobHash,
				MediaType:     b.MediaType,
				Size:          b.Size,
				ContentSHA256: b.ContentSHA256,
			})
			if topicIdx == 42 {
				keptBlobs[b.BlobHash] = *b
				keepPaths = append(keepPaths, b.Path)
			}
		}
	}

	fullRoot, fullBuckets, err := BuildShardedTree(entries)
	if err != nil {
		t.Fatalf("BuildShardedTree: %v", err)
	}
	if fullRoot.TreeVersion != TreeVersionV3 {
		t.Fatalf("expected BuildShardedTree to emit TreeVersion=%d, got %d", TreeVersionV3, fullRoot.TreeVersion)
	}
	allTrees := map[string]TreeObject{fullRoot.TreeHash: *fullRoot}
	for k, v := range fullBuckets {
		allTrees[k] = v
	}
	fullTreesJSON, err := json.Marshal(allTrees)
	if err != nil {
		t.Fatal(err)
	}

	commitObj, err := FinalizeCommit(CommitObject{
		Version:   1,
		Repo:      "large-space",
		Branch:    DefaultBranch,
		Seq:       600,
		TreeHash:  fullRoot.TreeHash,
		MPERoot:   core.ToHex(core.SHA256([]byte("mpe-large"))),
		AuthorPub: pubHex,
		ModelID:   "test/v1",
		Message:   "600-fragment space",
		Timestamp: 1700000500,
		AnchorN:   -1,
	}, signFn)
	if err != nil {
		t.Fatal(err)
	}

	pkt := &MemoryPacket{
		Format:      MemoryPacketFormat,
		Network:     "memory",
		Repo:        "large-space",
		Branch:      DefaultBranch,
		OwnerPub:    pubHex,
		HeadCommit:  commitObj.CommitHash,
		BaseAnchorN: -1,
		Commits:     []CommitObject{commitObj},
		Trees:       allTrees,
		Blobs:       keptBlobs,
	}
	if err := PrunePacketTreesForPaths(pkt, keepPaths); err != nil {
		t.Fatalf("PrunePacketTreesForPaths: %v", err)
	}
	prunedRoot := pkt.Trees[fullRoot.TreeHash]
	if len(prunedRoot.OpaqueShardSibs) == 0 || len(prunedRoot.OpaqueShardSibs) > merkle.MaxSingleShardCoPathBytes {
		t.Fatalf("expected 0 < len(OpaqueShardSibs) <= 256, got %d", len(prunedRoot.OpaqueShardSibs))
	}
	prunedTreesJSON, err := json.Marshal(pkt.Trees)
	if err != nil {
		t.Fatal(err)
	}
	reduction := 1.0 - (float64(len(prunedTreesJSON)) / float64(len(fullTreesJSON)))
	if reduction < 0.90 {
		t.Fatalf("expected >= 90%% tree witness reduction, got %.2f%% (full=%dB pruned=%dB)", reduction*100, len(fullTreesJSON), len(prunedTreesJSON))
	}

	// Verify pruned 3-fragment packet offline against untouched CommitObject.TreeHash!
	rep, err := VerifyMemoryPacketWithOpts(ctx, pkt, PacketVerifyOpts{MemoryMode: true})
	if err != nil || !rep.OK {
		t.Fatalf("expected pruned TagTreeV3 MemoryPacket to verify offline, got err=%v rep=%+v", err, rep)
	}

	// Adversarial tamper: flip 1 byte in OpaqueShardSibs -> MUST fail closed!
	badRoot := prunedRoot
	badRoot.OpaqueShardSibs = append([]byte(nil), prunedRoot.OpaqueShardSibs...)
	badRoot.OpaqueShardSibs[0] ^= 0xff
	pkt.Trees[fullRoot.TreeHash] = badRoot
	if repBad, _ := VerifyMemoryPacketWithOpts(ctx, pkt, PacketVerifyOpts{MemoryMode: true}); repBad.OK {
		t.Fatal("SECURITY FAILURE: tampered OpaqueShardSibs passed VerifyMemoryPacketWithOpts")
	}

	// Legacy read-only compatibility: TagTreeV1 & TagTreeV2 MUST still verify cleanly.
	v1Tree, err := BuildTree(entries[:2])
	if err != nil || VerifyTreeObject(*v1Tree) != nil {
		t.Fatalf("legacy TagTreeV1 verification broke: %v", err)
	}
	v2Tree, err := BuildShardedRootTreeV2(map[string]string{"0a": v1Tree.TreeHash})
	if err != nil || VerifyTreeObject(*v2Tree) != nil {
		t.Fatalf("legacy TagTreeV2 verification broke: %v", err)
	}
}

// Item #6 Adversarial Test: Compiled <= 256B DFA Anti-Resurrection in VerifyMemoryPacketWithOpts.
func TestPatentItem6CompiledDFAAntiResurrectionInMemoryPacket(t *testing.T) {
	ctx := context.Background()
	priv, _ := ec.NewPrivateKey()
	pubHex, signFn := testSignFn(t, priv)

	// 1. Transition out of absorbing forgotten/halted BasePhase -> MUST fail closed!
	step, rawStep, err := core.BuildSignedTransition(core.BuildTransitionSpec{
		Shard:        "dfa-space",
		Seq:          1,
		PrevStateQ:   core.Zero32Bytes(),
		FromPhase:    core.AutomatonPhaseIngested,
		Symbol:       core.AutomatonSymTombstone,
		InputDigest:  core.DSHA256([]byte("forget-1")),
		CommitHash:   strings.Repeat("11", 32),
		TreeHash:     strings.Repeat("22", 32),
		PolicyHash:   strings.Repeat("33", 32),
		OntologyHash: strings.Repeat("44", 32),
		Timestamp:    1700000600,
		SignerPub:    pubHex,
		SignFn:       signFn,
	})
	if err != nil || step.ToPhase != string(core.AutomatonPhaseForgotten) {
		t.Fatalf("expected tombstone transition to reach forgotten sink, got phase=%q err=%v", step.ToPhase, err)
	}
	decStep, err := core.DecodeTransitionCBOR(rawStep)
	if err != nil {
		t.Fatal(err)
	}
	resurrectPhasePkt := &MemoryPacket{
		Format:      MemoryPacketFormat,
		Network:     "memory",
		Repo:        "dfa-space",
		Branch:      DefaultBranch,
		OwnerPub:    pubHex,
		BaseAnchorN: -1,
		BasePhase:   string(core.AutomatonPhaseForgotten),
		Transitions: []core.TransitionRecord{decStep},
	}
	if rep, _ := VerifyMemoryPacketWithOpts(ctx, resurrectPhasePkt, PacketVerifyOpts{MemoryMode: true}); rep.OK {
		t.Fatal("SECURITY FAILURE: packet transitioning out of absorbing forgotten BasePhase passed")
	}

	// 2. Resurrecting a Forgotten fragment seq/HDP in the same packet -> MUST fail closed!
	body := []byte("sensitive note to erase")
	activeFrag := buildSignedTestFragment(t, priv, "dfa-space", 7, body, "", core.ToHex(core.SHA256(body)), "", 0, nil)
	tombFrag := store.FragmentRecord{
		Shard:     "dfa-space",
		Seq:       7,
		HDP:       activeFrag.HDP,
		Leaf:      activeFrag.Leaf,
		BatchN:    -1,
		LeafIndex: -1,
		Forgotten: true,
	}
	resurrectFragPkt := &MemoryPacket{
		Format:      MemoryPacketFormat,
		Network:     "memory",
		Repo:        "dfa-space",
		Branch:      DefaultBranch,
		OwnerPub:    pubHex,
		BaseAnchorN: -1,
		Fragments:   []store.FragmentRecord{tombFrag, activeFrag},
	}
	if rep2, _ := VerifyMemoryPacketWithOpts(ctx, resurrectFragPkt, PacketVerifyOpts{MemoryMode: true}); rep2.OK {
		t.Fatal("SECURITY FAILURE: packet resurrecting a Forgotten fragment passed VerifyMemoryPacketWithOpts")
	}
}
