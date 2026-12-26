package bstack

import (
	"encoding/hex"
	"testing"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
)

func TestDeriveSyncGroupTagAtEpochAndRevokeNextGroupTag(t *testing.T) {
	tagE1 := DeriveSyncGroupTagAtEpoch("grp-alpha", 1)
	if tagE1 != DeriveSyncGroupTag("grp-alpha") {
		t.Fatalf("epoch 1 tag %s must stay backward-compatible with v1 %s", tagE1, DeriveSyncGroupTag("grp-alpha"))
	}
	tagE2 := DeriveSyncGroupTagAtEpoch("grp-alpha", 2)
	if len(tagE2) != 64 || tagE2 == tagE1 || tagE2 == DeriveSyncGroupTagAtEpoch("grp-beta", 2) {
		t.Fatalf("expected distinct epoch-rotated 64-hex tag, got %s vs %s", tagE2, tagE1)
	}

	k1, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	k2, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	pub1 := hex.EncodeToString(k1.PubKey().Compressed())
	pub2 := hex.EncodeToString(k2.PubKey().Compressed())

	g, err := NewPersonalSyncGroup(pub1, "laptop", nil, "auto")
	if err != nil {
		t.Fatal(err)
	}
	g.UpsertDevice("dev-tablet", "tablet", pub2, time.Now().Unix())
	rot, err := g.RevokeDevice(pub2, time.Now())
	if err != nil {
		t.Fatalf("RevokeDevice: %v", err)
	}
	if rot.NextGroupTag == "" || rot.NextGroupTag != DeriveSyncGroupTagAtEpoch(g.GroupID, rot.NewEpoch) || rot.NextGroupTag == g.GroupTag {
		t.Fatalf("expected fresh epoch-rotated NextGroupTag, got %+v", rot)
	}
}
