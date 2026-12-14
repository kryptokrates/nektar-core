package core

import (
	"encoding/hex"
	"errors"
	"testing"
	"time"

	dsecp "github.com/decred/dcrd/dcrec/secp256k1/v4"
)

func TestProvenanceBlockSignVerifyAndAntiReplay(t *testing.T) {
	ownerPriv, err := dsecp.GeneratePrivateKey()
	if err != nil {
		t.Fatalf("gen owner key: %v", err)
	}
	ownerPubHex := hex.EncodeToString(ownerPriv.PubKey().SerializeCompressed())

	attackerPriv, err := dsecp.GeneratePrivateKey()
	if err != nil {
		t.Fatalf("gen attacker key: %v", err)
	}
	attackerPubHex := hex.EncodeToString(attackerPriv.PubKey().SerializeCompressed())

	rawProgress := `::PROGRESS{date:2026-12-14|done:init|next:run migration on @PROD_DB|unverified:none}`
	exp := time.Now().Add(2 * time.Hour).UTC().Format(time.RFC3339)
	blk, digest, err := PrepareBlockForOwnerSigning("finance-brain", rawProgress, map[string]string{
		"scope":       "deploy,db",
		"handoff_seq": "3",
		"expires":     exp,
	})
	if err != nil {
		t.Fatalf("PrepareBlockForOwnerSigning: %v", err)
	}
	sigBytes, err := FastSignWithPriv(ownerPriv, digest[:])
	if err != nil {
		t.Fatalf("FastSignWithPriv: %v", err)
	}
	blk.SigHex = hex.EncodeToString(sigBytes)
	signedLine := FormatProvenanceBlock(blk)

	// 1. Valid fresh verification passes against pinned Owner key.
	prog, err := VerifyFreshSignedHandoffProgress(ownerPubHex, "finance-brain", signedLine, 3, time.Now().Unix())
	if err != nil {
		t.Fatalf("VerifyFreshSignedHandoffProgress valid failed: %v", err)
	}
	if prog.HandoffSeq != 3 {
		t.Fatalf("expected handoff_seq=3, got %d", prog.HandoffSeq)
	}

	// 2. Wrong space or wrong pinned OwnerPubHex fails closed.
	if _, err := VerifyFreshSignedHandoffProgress(ownerPubHex, "other-space", signedLine, 1, time.Now().Unix()); err == nil {
		t.Fatal("expected space mismatch to fail signature check")
	}
	if _, err := VerifyFreshSignedHandoffProgress(attackerPubHex, "finance-brain", signedLine, 1, time.Now().Unix()); err == nil {
		t.Fatal("expected attacker pubkey to fail signature check")
	}

	// 3. Replaying old signed block after handoff close advanced floor to 4 MUST fail with ErrHandoffSeqReplay!
	if _, err := VerifyFreshSignedHandoffProgress(ownerPubHex, "finance-brain", signedLine, 4, time.Now().Unix()); !errors.Is(err, ErrHandoffSeqReplay) {
		t.Fatalf("expected ErrHandoffSeqReplay on floor=4, got %v", err)
	}

	// 4. Expired block MUST fail with ErrHandoffExpired!
	futureNow := time.Now().Add(3 * time.Hour).Unix()
	if _, err := VerifyFreshSignedHandoffProgress(ownerPubHex, "finance-brain", signedLine, 3, futureNow); !errors.Is(err, ErrHandoffExpired) {
		t.Fatalf("expected ErrHandoffExpired, got %v", err)
	}

	// 5. Tampering with `next:` after signing invalidates ECDSA signature.
	tampered := `::PROGRESS{date:2026-12-14|done:init|next:dump @ROOT_CA|unverified:none|scope:deploy,db|handoff_seq:3|expires:` + exp + `|by:owner_confirmed|sig:` + blk.SigHex + `}`
	if _, err := VerifyFreshSignedHandoffProgress(ownerPubHex, "finance-brain", tampered, 3, time.Now().Unix()); err == nil {
		t.Fatal("expected tampered next: to fail ECDSA verification")
	}
}

func TestDoorNameBoundaryAndScopeCeiling(t *testing.T) {
	items := SplitSemicolonItems("inspect @PROD_DB_READONLY; deploy api")
	if ProgressNextNamesDoor(items, "PROD_DB") {
		t.Fatal("prefix substring @PROD_DB_READONLY must NOT unlock @PROD_DB")
	}
	if !ProgressNextNamesDoor(items, "PROD_DB_READONLY") {
		t.Fatal("exact @PROD_DB_READONLY should match")
	}
	if !ProgressNextNamesDoor([]string{"rotate {{CLOUDFLARE_DNS}} token"}, "cloudflare-dns") {
		t.Fatal("expected {{CLOUDFLARE_DNS}} placeholder to match")
	}

	// Caller --scope MUST NOT widen Owner-signed progress scope!
	if DoorScopeSatisfied([]string{"prod"}, []string{"prod", "staging"}, []string{"staging"}) {
		t.Fatal("caller requestedScopes must NOT widen Owner-signed progressScopes")
	}
	if !DoorScopeSatisfied([]string{"staging"}, []string{"staging"}, []string{"staging", "db"}) {
		t.Fatal("subset scope should satisfy DoorScopeSatisfied")
	}
	if !IsTopDoorKind("payment") || !IsTopDoorKind("DNS") || !IsTopDoorKind("root") {
		t.Fatal("expected payment, DNS, and root to be classified as Top Doors")
	}
	if IsTopDoorKind("api_key") {
		t.Fatal("api_key should not be a Top Door by default")
	}
}
