package contracts

import (
	"encoding/hex"
	"testing"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
)

func TestRotationCertChainDualSignatureVerification(t *testing.T) {
	k0, _ := ec.NewPrivateKey()
	k1, _ := ec.NewPrivateKey()
	k2, _ := ec.NewPrivateKey()

	c1, err := SignRotationCertKeys(1, k0, k1, 1700001000)
	if err != nil {
		t.Fatalf("SignRotationCertKeys(1): %v", err)
	}
	c2, err := SignRotationCertKeys(2, k1, k2, 1700002000)
	if err != nil {
		t.Fatalf("SignRotationCertKeys(2): %v", err)
	}
	genHex := hex.EncodeToString(k0.PubKey().Compressed())
	wantTip := hex.EncodeToString(k2.PubKey().Compressed())

	active, err := VerifyRotationCertChain(genHex, []RotationCert{*c1, *c2})
	if err != nil || active != wantTip {
		t.Fatalf("VerifyRotationCertChain: active=%s want=%s err=%v", active, wantTip, err)
	}

	// Tamper incoming signature -> MUST fail!
	bad := *c2
	bad.NewSigHex = c1.NewSigHex
	if _, err := VerifyRotationCertChain(genHex, []RotationCert{*c1, bad}); err == nil {
		t.Fatal("accepted RotationCert with forged incoming signature")
	}
}
