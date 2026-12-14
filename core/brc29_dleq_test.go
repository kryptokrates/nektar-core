package core

import (
	"bytes"
	"encoding/hex"
	"testing"

	dsecp "github.com/decred/dcrd/dcrec/secp256k1/v4"
)

func TestBRC29DLEQProofAndTamperRejection(t *testing.T) {
	buyerPriv, err := dsecp.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	sellerPriv, err := dsecp.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	otherPriv, err := dsecp.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}

	buyerPubHex := hex.EncodeToString(buyerPriv.PubKey().SerializeCompressed())
	sellerPubHex := hex.EncodeToString(sellerPriv.PubKey().SerializeCompressed())
	otherPubHex := hex.EncodeToString(otherPriv.PubKey().SerializeCompressed())
	prefix := "nektar-prefix-01"
	suffix := "nektar-suffix-99"

	proof, err := ProveBRC29DLEQ(buyerPriv, sellerPubHex, prefix, suffix)
	if err != nil {
		t.Fatalf("ProveBRC29DLEQ: %v", err)
	}

	wantScript, err := FastDeriveBRC29LockingScript(buyerPriv, sellerPubHex, prefix, suffix)
	if err != nil {
		t.Fatalf("FastDeriveBRC29LockingScript: %v", err)
	}

	gotScript, derivedPub, err := VerifyBRC29DLEQAndScript(buyerPubHex, sellerPubHex, prefix, suffix, proof.SharedPointHex, proof.ProofHex)
	if err != nil {
		t.Fatalf("VerifyBRC29DLEQAndScript: %v", err)
	}
	if !bytes.Equal(gotScript, wantScript) {
		t.Fatalf("locking script mismatch: got %x want %x", gotScript, wantScript)
	}
	if derivedPub != proof.DerivedPayeePubHex {
		t.Fatalf("derived pub mismatch: got %s want %s", derivedPub, proof.DerivedPayeePubHex)
	}

	// Seller's derived private key MUST match derivedPub!
	childPriv, err := FastDeriveBRC29PrivKey(sellerPriv, buyerPubHex, prefix, suffix)
	if err != nil {
		t.Fatalf("FastDeriveBRC29PrivKey: %v", err)
	}
	if hex.EncodeToString(childPriv.PubKey().SerializeCompressed()) != derivedPub {
		t.Fatal("seller derived child pubkey does not match DLEQ-verified payee pubkey")
	}

	// Tamper 1: Wrong seller pubkey (attacker trying to attribute self-payment to victim seller)
	if _, _, err := VerifyBRC29DLEQAndScript(buyerPubHex, otherPubHex, prefix, suffix, proof.SharedPointHex, proof.ProofHex); err == nil {
		t.Fatal("expected DLEQ failure with wrong recipient pubkey")
	}

	// Tamper 2: Wrong sender pubkey
	if _, _, err := VerifyBRC29DLEQAndScript(otherPubHex, sellerPubHex, prefix, suffix, proof.SharedPointHex, proof.ProofHex); err == nil {
		t.Fatal("expected DLEQ failure with wrong sender pubkey")
	}

	// Tamper 3: Bit flip in proof
	badProof, _ := hex.DecodeString(proof.ProofHex)
	badProof[0] ^= 0x01
	if _, _, err := VerifyBRC29DLEQAndScript(buyerPubHex, sellerPubHex, prefix, suffix, proof.SharedPointHex, hex.EncodeToString(badProof)); err == nil {
		t.Fatal("expected DLEQ failure on tampered proof")
	}

	// Tamper 4: Self-payment S = b*B presented as payment to seller A
	selfProof, err := ProveBRC29DLEQ(buyerPriv, buyerPubHex, prefix, suffix)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := VerifyBRC29DLEQAndScript(buyerPubHex, sellerPubHex, prefix, suffix, selfProof.SharedPointHex, selfProof.ProofHex); err == nil {
		t.Fatal("expected DLEQ failure when buyer submits self-payment shared point for seller")
	}
}
