package memrepo_test

import (
	"encoding/hex"
	"strings"
	"testing"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/memrepo"
	"github.com/kryptokrates/nektar-core/store"
)

func TestCrossUserProvenanceAndVaultRelease(t *testing.T) {
	alicePriv, _ := ec.NewPrivateKey()
	bobPriv, _ := ec.NewPrivateKey()
	alicePub := hex.EncodeToString(alicePriv.PubKey().Compressed())
	bobPub := hex.EncodeToString(bobPriv.PubKey().Compressed())

	leafHex := strings.Repeat("a1", 32)
	hdpHex := strings.Repeat("b2", 32)
	hop := memrepo.TransferHop{
		FromPub:           alicePub,
		ToPub:             bobPub,
		FromHandle:        "@alice@nektar.run",
		ToHandle:          "@bob@nektar.run",
		ViaHub:            "https://overlay.nektar.run",
		OfferID:           "off-12345678",
		PaymentCommitment: memrepo.EncodePaymentCommitment(strings.Repeat("c3", 32), []byte("salt")),
		Time:              1766000000,
	}
	if err := memrepo.SignTransferHop(leafHex, hdpHex, &hop, func(d []byte) ([]byte, error) {
		sig, err := alicePriv.Sign(d)
		if err != nil {
			return nil, err
		}
		return sig.Serialize(), nil
	}); err != nil {
		t.Fatalf("SignTransferHop: %v", err)
	}

	origEntry := memrepo.PacketOriginEntry{
		OriginShard:     "alice-billing",
		OriginSeq:       42,
		OriginHDP:       hdpHex,
		OriginLeaf:      leafHex,
		OriginSignerPub: alicePub,
		Bundled:         true,
		Hops:            []memrepo.TransferHop{hop},
	}
	if err := memrepo.VerifyTransferHopChain(origEntry, bobPub, true); err != nil {
		t.Fatalf("VerifyTransferHopChain: %v", err)
	}

	origJSON, err := memrepo.CanonicalOriginJSON(origEntry, nil)
	if err != nil {
		t.Fatal(err)
	}
	adoptedFrag := store.FragmentRecord{
		Shard:      "market/alice",
		Seq:        1,
		HDP:        hdpHex,
		Tainted:    true,
		OriginJSON: origJSON,
	}
	trace := memrepo.BuildCrossUserProvenance(adoptedFrag, nil, nil)
	if trace == nil || !trace.IsCrossUser || trace.OriginRef != "alice-billing#42" || trace.OriginHandle != "@alice@nektar.run" {
		t.Fatalf("unexpected direct provenance trace: %+v", trace)
	}
	if !strings.Contains(trace.Summary, "alice-billing#42") || !strings.Contains(trace.Summary, "overlay.nektar.run") {
		t.Fatalf("expected origin ref and hub in summary, got %q", trace.Summary)
	}

	// Local refinement in Bob's workspace referencing `market/alice#1` preserves Alice's unbroken cross-user trace!
	localRefined := store.FragmentRecord{
		Shard:          "project-checkout",
		Seq:            7,
		DerivedFromIDs: []string{"market/alice#1"},
	}
	refinedTrace := memrepo.BuildCrossUserProvenance(localRefined, []core.RefinementEdge{{
		Kind:        "refines",
		TargetShard: "market/alice",
		TargetSeq:   1,
		TargetHDP:   hdpHex,
	}}, func(shard string, seq int64, _ string) (store.FragmentRecord, bool) {
		if shard == "market/alice" && seq == 1 {
			return adoptedFrag, true
		}
		return store.FragmentRecord{}, false
	})
	if refinedTrace == nil || refinedTrace.Relation != "refined_from_adopted" || refinedTrace.DerivedFromLocalRef != "market/alice#1" || refinedTrace.OriginRef != "alice-billing#42" {
		t.Fatalf("expected unbroken cross-user trace on local refinement, got %+v", refinedTrace)
	}

	// OwnerVaultRelease permits recipient-bound E2E Vault transfer for Bob, while rejecting Eve fail-closed.
	pkt := &memrepo.MemoryPacket{
		OwnerPub:  alicePub,
		Origins:   []memrepo.PacketOriginEntry{origEntry},
		Fragments: []store.FragmentRecord{{Shard: "alice-vault", Seq: 9, Level: 80}},
	}
	if err := memrepo.ValidateForeignPacketSafety(pkt, bobPub, 80); err == nil {
		t.Fatal("expected un-attested Vault packet to fail closed")
	}
	rel, err := memrepo.SignOwnerVaultRelease(alicePub, bobPub, "alice-vault#9", "off-12345678", 1766000000, func(d []byte) ([]byte, error) {
		sig, sErr := alicePriv.Sign(d)
		if sErr != nil {
			return nil, sErr
		}
		return sig.Serialize(), nil
	})
	if err != nil {
		t.Fatalf("SignOwnerVaultRelease: %v", err)
	}
	pkt.VaultRelease = rel
	if err := memrepo.ValidateForeignPacketSafety(pkt, bobPub, 80); err != nil {
		t.Fatalf("expected OwnerVaultRelease packet to pass for Bob: %v", err)
	}
	evePriv, _ := ec.NewPrivateKey()
	evePub := hex.EncodeToString(evePriv.PubKey().Compressed())
	if err := memrepo.ValidateForeignPacketSafety(pkt, evePub, 80); err == nil {
		t.Fatal("expected OwnerVaultRelease packet to fail closed for wrong recipient Eve")
	}
}
