package memrepo_test

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/memrepo"
	"github.com/lightwebinc/bcommon/keyed"
)

func TestBstoreChirpManifestBRC369KeyedFraudProofAndAttributionSplit(t *testing.T) {
	// 1. BRC-369 keyed segment seal -> valid open + deterministic offline fraud detection on wrong key!
	plain := []byte("verified-subgraph-closure-segment-v1")
	k, commitHex, sealed, err := bstack.SealKeyedSegmentBRC369(plain)
	if err != nil {
		t.Fatalf("SealKeyedSegmentBRC369: %v", err)
	}
	opened, err := bstack.OpenAndVerifyKeyedSegmentBRC369(k[:], commitHex, sealed)
	if err != nil || !bytes.Equal(opened, plain) {
		t.Fatalf("OpenAndVerifyKeyedSegmentBRC369 failed: got %q err=%v", string(opened), err)
	}
	wrongKey, _, _, err := bstack.SealKeyedSegmentBRC369([]byte("other"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bstack.OpenAndVerifyKeyedSegmentBRC369(wrongKey[:], commitHex, sealed); !errors.Is(err, keyed.ErrCommitment) {
		t.Fatalf("expected keyed.ErrCommitment fraud detection on wrong scalar, got %v", err)
	}

	// 2. ExternalizePacketToChirp externalizes >threshold blobs to bstore ChirpManifest and re-hydrates on read!
	objs := bstack.NewMemoryObjectStore()
	bigBlob := bytes.Repeat([]byte("M"), 80<<10)
	pkt := &memrepo.MemoryPacket{
		Format:            memrepo.MemoryPacketFormat,
		Repo:              "market-space",
		Branch:            "main",
		OwnerPub:          "02" + string(bytes.Repeat([]byte("1"), 64)),
		BaseAnchorN:       -1,
		KeyCommitments:    map[string]string{"seg0": commitHex},
		Blobs: map[string]memrepo.BlobObject{
			"b1": {BlobHash: "b1", Inline: bigBlob, Size: int64(len(bigBlob))},
		},
	}
	moved, err := memrepo.ExternalizePacketToChirp(pkt, objs, 64<<10)
	if err != nil || moved != 1 || pkt.ChirpManifest["b1"] == "" || len(pkt.Blobs["b1"].Inline) != 0 {
		t.Fatalf("ExternalizePacketToChirp: moved=%d manifest=%+v err=%v", moved, pkt.ChirpManifest, err)
	}
	var wireBuf bytes.Buffer
	if err := memrepo.WriteMemoryPacket(&wireBuf, pkt, memrepo.PacketEncodeOpts{}); err != nil {
		t.Fatalf("WriteMemoryPacket: %v", err)
	}
	decoded, err := memrepo.ReadMemoryPacket(&wireBuf, memrepo.PacketVerifyOpts{Objects: objs})
	if err != nil {
		t.Fatalf("ReadMemoryPacket: %v", err)
	}
	if !bytes.Equal(decoded.Blobs["b1"].Inline, bigBlob) || decoded.KeyCommitments["seg0"] != commitHex {
		t.Fatalf("expected hydrated 80 KiB blob and KeyCommitments round-trip")
	}

	// 3. §16 Delegation Map 80/20 multi-output attribution split between Curator B and Origin Author A!
	authorPriv, _ := ec.NewPrivateKey()
	curatorPriv, _ := ec.NewPrivateKey()
	authorPub := hex.EncodeToString(authorPriv.PubKey().Compressed())
	curatorPub := hex.EncodeToString(curatorPriv.PubKey().Compressed())

	shares, err := memrepo.ComputeAttributionSplitOutputs(1_000, curatorPub, []memrepo.PacketOriginEntry{
		{OriginSignerPub: authorPub},
		{OriginSignerPub: curatorPub},
	}, 2_000) // 20% origin attribution split
	if err != nil || len(shares) != 2 {
		t.Fatalf("ComputeAttributionSplitOutputs: %+v err=%v", shares, err)
	}
	if shares[0].RecipientPubHex != curatorPub || shares[0].Satoshis != 800 || shares[1].RecipientPubHex != authorPub || shares[1].Satoshis != 200 {
		t.Fatalf("expected 800/200 split, got %+v", shares)
	}
}
