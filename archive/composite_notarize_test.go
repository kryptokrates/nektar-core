package archive

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	dsecp "github.com/decred/dcrd/dcrec/secp256k1/v4"

	"github.com/kryptokrates/nektar-core/contracts"
	"github.com/kryptokrates/nektar-core/core"

	"github.com/kryptokrates/nektar-core/merkle"
	"github.com/kryptokrates/nektar-core/protocol"
)

func buildTestHubProofBundle(t *testing.T, hubLeaves [][]byte, leafIdx int) (contracts.ProofBundle, *contracts.AnchorAuthorship) {
	t.Helper()
	priv, err := dsecp.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	pubHex := hex.EncodeToString(priv.PubKey().SerializeCompressed())
	pkh := core.Hash160(priv.PubKey().SerializeCompressed())
	shardID := hex.EncodeToString(pkh)

	tree, err := merkle.BuildTree(hubLeaves)
	if err != nil {
		t.Fatal(err)
	}
	mp, err := merkle.ComputeMerkleProof(hubLeaves, leafIdx)
	if err != nil {
		t.Fatal(err)
	}
	rp := core.ChainRp(core.Zero32Bytes(), tree.Root, uint64(len(hubLeaves)))
	mmr, _ := merkle.NewMMR(nil)
	_, _ = mmr.Append(tree.Root)
	mmrRoot := mmr.Root()
	stateQ := core.ChainStateQ(core.Zero32Bytes(), tree.Root, core.Zero32Bytes(), mmrRoot)

	st := contracts.AnchorState{
		Shard:     shardID,
		OwnerPub:  pubHex,
		OwnerPKH:  pkh,
		N:         0,
		Size:      uint64(len(hubLeaves)),
		R:         tree.Root,
		Rp:        rp,
		StateHash: stateQ,
		MmrRoot:   mmrRoot,
		Metanet:   true,
	}
	lockScript, err := contracts.EncodeAnchorLockingScript(st)
	if err != nil {
		t.Fatal(err)
	}
	tx := transaction.NewTransaction()
	_ = tx.AddInputFrom("1111111111111111111111111111111111111111111111111111111111111111", 0, "76a914000000000000000000000000000000000000000088ac", 1000, nil)
	tx.Inputs[0].UnlockingScript = &script.Script{}
	tx.AddOutput(&transaction.TransactionOutput{Satoshis: 1, LockingScript: lockScript})
	txHash := tx.TxID()
	isTxid := true
	siblingHash := *txHash
	tx.MerklePath = &transaction.MerklePath{
		BlockHeight: 900000,
		Path: [][]*transaction.PathElement{{{
			Offset: 0,
			Hash:   txHash,
			Txid:   &isTxid,
		}, {
			Offset: 1,
			Hash:   &siblingHash,
		}}},
	}
	beefBytes, err := tx.AtomicBEEF(false)
	if err != nil {
		t.Fatal(err)
	}
	txid := txHash.String()
	pathHex := make([]string, len(mp.Siblings))
	for i, s := range mp.Siblings {
		pathHex[i] = core.ToHex(s)
	}
	link := contracts.AnchorLink{
		TxID:        txid,
		OutputIndex: 0,
		N:           0,
		Size:        uint64(len(hubLeaves)),
		R:           core.ToHex(tree.Root),
		Rp:          core.ToHex(rp),
		StateHash:   core.ToHex(stateQ),
		MmrRoot:     core.ToHex(mmrRoot),
		AnchorBEEF:  beefBytes,
	}
	auth, err := contracts.SignBatchAuthorship(contracts.BatchAuthorshipSpec{
		TxID:          txid,
		Method:        "genesis",
		Shard:         shardID,
		N:             0,
		TimestampUnix: 1700000000,
		RHex:          core.ToHex(tree.Root),
		RpHex:         core.ToHex(rp),
		StateHashHex:  core.ToHex(stateQ),
	}, pubHex, func(digest []byte) ([]byte, error) {
		return core.FastSignWithPriv(priv, digest)
	})
	if err != nil {
		t.Fatal(err)
	}
	return contracts.ProofBundle{
		Version:    1,
		Shard:      shardID,
		N:          0,
		Size:       uint64(len(hubLeaves)),
		Leaf:       core.ToHex(hubLeaves[leafIdx]),
		LeafIndex:  leafIdx,
		Path:       pathHex,
		Anchor:     link,
		ChainTail:  []contracts.AnchorLink{link},
		AnchorBEEF: beefBytes,
	}, auth
}

func TestCompositeNotarizationProofAndOddLeafDuplicationDefense(t *testing.T) {
	submitterPriv, err := dsecp.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	submitterPub := hex.EncodeToString(submitterPriv.PubKey().SerializeCompressed())

	// Odd 3-leaf Space Merkle tree (classic CVE-2012-2459 target if SpaceBatchSize were unpinned!).
	spaceLeaves := [][]byte{
		core.DSHA256([]byte("note-leaf-0")),
		core.DSHA256([]byte("trace-leaf-1")),
		core.DSHA256([]byte("note-leaf-2")),
	}
	spaceTree, err := merkle.BuildTree(spaceLeaves)
	if err != nil {
		t.Fatal(err)
	}
	spaceRootHex := core.ToHex(spaceTree.Root)
	spaceMP, err := merkle.ComputeMerkleProof(spaceLeaves, 2)
	if err != nil {
		t.Fatal(err)
	}
	spacePathHex := make([]string, len(spaceMP.Siblings))
	for i, s := range spaceMP.Siblings {
		spacePathHex[i] = core.ToHex(s)
	}

	batchDigest, err := protocol.SponsoredSpaceBatchDigest(spaceRootHex, uint64(len(spaceLeaves)))
	if err != nil {
		t.Fatal(err)
	}
	sigBytes, err := core.FastSignWithPriv(submitterPriv, batchDigest)
	if err != nil {
		t.Fatal(err)
	}

	hubLeaf0, err := protocol.ComputeHubNotarizeLeaf(spaceRootHex, submitterPub)
	if err != nil {
		t.Fatal(err)
	}
	otherLeaf := core.DSHA256([]byte("other-user-hub-leaf"))
	hubPB, hubAuth := buildTestHubProofBundle(t, [][]byte{otherLeaf, hubLeaf0}, 1)

	cnp := &CompositeNotarizationProof{
		Version:         1,
		SpaceLeaf:       core.ToHex(spaceLeaves[2]),
		SpaceLeafIndex:  2,
		SpaceBatchSize:  3,
		SpacePath:       spacePathHex,
		SpaceMerkleRoot: spaceRootHex,
		SpaceBatchSig:   hex.EncodeToString(sigBytes),
		SubmitterPub:    submitterPub,
		HubProof:        hubPB,
		HubAuthorship:   hubAuth,
	}

	state, err := VerifyCompositeNotarizationProof(context.Background(), cnp, CompositeVerifyOptions{OfflineStructural: true})
	if err != nil || state != "mined" {
		t.Fatalf("VerifyCompositeNotarizationProof valid proof failed: state=%q err=%v", state, err)
	}

	// Attack 1 (CVE-2012-2459 odd-leaf duplication): claim SpaceBatchSize=4, SpaceLeafIndex=3 under the
	// exact same SpaceMerkleRoot! SpaceBatchSig pins SpaceBatchSize=3 so this MUST fail closed.
	dupAttack := *cnp
	dupAttack.SpaceBatchSize = 4
	dupAttack.SpaceLeafIndex = 3
	if _, err := VerifyCompositeNotarizationProof(context.Background(), &dupAttack, CompositeVerifyOptions{OfflineStructural: true}); err == nil {
		t.Fatal("expected CVE-2012-2459 odd-leaf duplication attack to fail closed")
	}

	// Attack 2 (0x03 domain confusion): substitute raw SpaceMerkleRoot directly into HubProof.Leaf without 0x03 tag.
	rawRootHubPB, rawRootHubAuth := buildTestHubProofBundle(t, [][]byte{otherLeaf, spaceTree.Root}, 1)
	confuseAttack := *cnp
	confuseAttack.HubProof = rawRootHubPB
	confuseAttack.HubAuthorship = rawRootHubAuth
	if _, err := VerifyCompositeNotarizationProof(context.Background(), &confuseAttack, CompositeVerifyOptions{OfflineStructural: true}); err == nil || !strings.Contains(err.Error(), "0x03") {
		t.Fatalf("expected 0x03 Hub leaf domain-separation check to reject raw root substitution, got %v", err)
	}

	// Attack 3 (crypto-audit catch): omitting HubAuthorship MUST fail closed.
	noAuthAttack := *cnp
	noAuthAttack.HubAuthorship = nil
	if _, err := VerifyCompositeNotarizationProof(context.Background(), &noAuthAttack, CompositeVerifyOptions{OfflineStructural: true}); err == nil || !strings.Contains(err.Error(), "hubAuthorship") {
		t.Fatalf("expected missing HubAuthorship to fail closed, got %v", err)
	}

	// VerifySponsoredBatchAnchor: valid envelope passes offline structural verification,
	// non-sponsored metadata returns isSponsored=false, and tampered batchSize / HubAuthorship fails closed.
	if isSp, _, _, err := VerifySponsoredBatchAnchor(context.Background(), spaceRootHex, hubPB.Anchor.TxID, 3, []byte(`{"v":3}`), nil, CompositeVerifyOptions{OfflineStructural: true}); isSp || err != nil {
		t.Fatalf("expected non-sponsored meta passthrough, got isSp=%v err=%v", isSp, err)
	}
	metaRaw, err := json.Marshal(map[string]any{
		"v": 3,
		"sponsoredEnvelope": map[string]any{
			"batchN":         0,
			"spaceBatchSize": 3,
			"spaceBatchSig":  hex.EncodeToString(sigBytes),
			"submitterPub":   submitterPub,
			"hubLeaf":        core.ToHex(hubLeaf0),
			"hubProof":       hubPB,
			"hubAuthorship":  hubAuth,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	isSp, st, _, err := VerifySponsoredBatchAnchor(context.Background(), spaceRootHex, hubPB.Anchor.TxID, 3, metaRaw, nil, CompositeVerifyOptions{OfflineStructural: true})
	if err != nil || !isSp || st != "mined" {
		t.Fatalf("VerifySponsoredBatchAnchor valid failed: isSp=%v st=%q err=%v", isSp, st, err)
	}
	if isSp, _, _, err := VerifySponsoredBatchAnchor(context.Background(), spaceRootHex, hubPB.Anchor.TxID, 4, metaRaw, nil, CompositeVerifyOptions{OfflineStructural: true}); !isSp || err == nil {
		t.Fatalf("expected tampered batchSize to fail closed, got isSp=%v err=%v", isSp, err)
	}
	// Attack 4: passing an upgraded BEEF belonging to a different TxID MUST fail closed.
	if isSp, _, _, err := VerifySponsoredBatchAnchor(context.Background(), spaceRootHex, hubPB.Anchor.TxID, 3, metaRaw, rawRootHubPB.AnchorBEEF, CompositeVerifyOptions{OfflineStructural: true}); !isSp || err == nil || !strings.Contains(err.Error(), "mismatches") {
		t.Fatalf("expected mismatched upgraded BEEF txid to fail closed, got isSp=%v err=%v", isSp, err)
	}
}
