package bstack

import (
	"encoding/hex"
	"testing"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
)

func testPubHex(t *testing.T) string {
	t.Helper()
	k, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(k.PubKey().Compressed())
}

func TestSyncGroupPairingSealOpenAndRevocation(t *testing.T) {
	pubA := testPubHex(t)
	pubB := testPubHex(t)
	now := time.Now()

	grpA, err := NewPersonalSyncGroup(pubA, "win-laptop", []string{"https://overlay.nektar.run"}, SyncTransportRing)
	if err != nil {
		t.Fatalf("NewPersonalSyncGroup: %v", err)
	}
	if len(grpA.GroupTag) != 64 || grpA.Epoch != 1 {
		t.Fatalf("unexpected group init: %+v", grpA)
	}

	tok, _, err := grpA.EncodePairingToken(pubA, 10*time.Minute, now)
	if err != nil {
		t.Fatalf("EncodePairingToken: %v", err)
	}
	if _, err := DecodePairingToken(tok, now.Add(11*time.Minute)); err == nil {
		t.Fatal("expected expired pairing token to fail")
	}
	payload, err := DecodePairingToken(tok, now.Add(1*time.Minute))
	if err != nil {
		t.Fatalf("DecodePairingToken: %v", err)
	}

	grpB, err := JoinPersonalSyncGroup(payload, pubB, "ubuntu-laptop")
	if err != nil {
		t.Fatalf("JoinPersonalSyncGroup: %v", err)
	}
	if grpB.GroupTag != grpA.GroupTag {
		t.Fatalf("groupTag mismatch: %s vs %s", grpB.GroupTag, grpA.GroupTag)
	}
	grpA.UpsertDevice(grpB.LocalDeviceID, "ubuntu-laptop", pubB, now.Unix())

	// Seal on Laptop A -> Open on Laptop B.
	wire, err := grpA.SealSyncEnvelope(SyncDeltaEnvelope{
		Kind:       "shard_delta",
		WriterPub:  pubA,
		DeviceID:   grpA.LocalDeviceID,
		Shard:      "semir-trail",
		Branch:     "main",
		HeadCommit: "deadbeef",
		SentAt:     now.Unix(),
	})
	if err != nil {
		t.Fatalf("SealSyncEnvelope: %v", err)
	}
	opened, err := grpB.OpenSyncEnvelope(wire, pubA)
	if err != nil {
		t.Fatalf("OpenSyncEnvelope: %v", err)
	}
	if opened.Shard != "semir-trail" || opened.HeadCommit != "deadbeef" {
		t.Fatalf("unexpected opened envelope: %+v", opened)
	}
	// Wrong writerPub AAD must fail closed!
	if _, err := grpB.OpenSyncEnvelope(wire, pubB); err == nil {
		t.Fatal("expected AAD mismatch to fail closed")
	}

	// Revoke Laptop B from Laptop A: rotates epoch to 2; Laptop B cannot decrypt new frames,
	// and Laptop A rejects any future frames from Laptop B!
	rot, err := grpA.RevokeDevice(grpB.LocalDeviceID, now.Add(2*time.Minute))
	if err != nil {
		t.Fatalf("RevokeDevice: %v", err)
	}
	if rot.NewEpoch != 2 || grpA.Epoch != 2 {
		t.Fatalf("expected epoch=2, got %+v", rot)
	}
	wireEpoch2, err := grpA.SealSyncEnvelope(SyncDeltaEnvelope{
		Kind:      "shard_delta",
		WriterPub: pubA,
		DeviceID:  grpA.LocalDeviceID,
		Shard:     "semir-trail",
		SentAt:    now.Unix(),
	})
	if err != nil {
		t.Fatalf("SealSyncEnvelope epoch 2: %v", err)
	}
	if _, err := grpB.OpenSyncEnvelope(wireEpoch2, pubA); err == nil {
		t.Fatal("revoked device B must NOT be able to decrypt epoch 2 frame")
	}
	staleWireFromB, err := grpB.SealSyncEnvelope(SyncDeltaEnvelope{
		Kind:      "shard_delta",
		WriterPub: pubB,
		DeviceID:  grpB.LocalDeviceID,
		Shard:     "semir-trail",
		SentAt:    now.Unix(),
	})
	if err != nil {
		t.Fatalf("SealSyncEnvelope from B: %v", err)
	}
	if _, err := grpA.OpenSyncEnvelope(staleWireFromB, pubB); err == nil {
		t.Fatal("grpA must reject frames from revoked device B")
	}
}
