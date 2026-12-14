package guard

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/lightwebinc/bcommon/record"

	"github.com/kryptokrates/nektar-core/core"
)

var (
	authzMagicReceipt   = []byte{'a', 'z', 'r', 0x01}
	authzInvoiceReceipt = "1-authz decision-receipt"
)

const (
	authzMaxReceipt = 4096
	authzRKBy       = 1
	authzRKAllow    = 6
	authzRKPolicies = 10
	authzRKLast     = 12
)

// VerifyDecisionReceipt cryptographically verifies an embedded LightBSV `bcommon/authz.Signed`
// receipt (`azr\x01` CBOR + BRC-43 `[1, "authz decision"]` key `"receipt"` ECDSA signature)
// across CLI, server, AND `verifycore.wasm` (`-tags nektar_lite`) with zero `go-sdk/wallet` dependency.
func VerifyDecisionReceipt(dr DecisionReceipt) error {
	if dr.IssuerPub == "" || dr.Signature == "" || dr.AuthzRecordHex == "" {
		return errors.New("policy: unsigned authz decision receipt")
	}
	_, wantBy, err := core.ParseFastStrictPubKey(dr.IssuerPub)
	if err != nil {
		return fmt.Errorf("policy: invalid issuerPub: %w", err)
	}
	recBytes, err := hex.DecodeString(dr.AuthzRecordHex)
	if err != nil {
		return fmt.Errorf("policy: invalid authzRecordHex: %w", err)
	}
	sigBytes, err := hex.DecodeString(dr.Signature)
	if err != nil {
		return fmt.Errorf("policy: invalid signature hex: %w", err)
	}
	fields, err := record.Decode(recBytes, authzMaxReceipt, authzRKLast, authzMagicReceipt)
	if err != nil {
		return fmt.Errorf("policy: authz receipt CBOR decode failed: %w", err)
	}
	gotBy, err := fields.BytesN(authzRKBy, 33)
	if err != nil || !bytes.Equal(gotBy, wantBy[:]) {
		return errors.New("policy: authz receipt signer mismatch")
	}
	gotAllow, err := fields.Bool(authzRKAllow)
	if err != nil || gotAllow != (dr.Decision == "Allow") {
		return errors.New("policy: authz receipt allow mismatch")
	}
	policies, err := fields.List32(authzRKPolicies, 64)
	if err != nil {
		return fmt.Errorf("policy: authz receipt policies decode failed: %w", err)
	}
	wantCommit := sha256.Sum256(DecisionReceiptDigest(dr))
	if len(policies) != 1 || policies[0] != wantCommit {
		return errors.New("policy: authz receipt commitment mismatch")
	}
	derivedPubHex, err := core.DeriveBRC42AnyoneChildPubKeyHex(dr.IssuerPub, authzInvoiceReceipt)
	if err != nil {
		return fmt.Errorf("policy: derive BRC-43 authz verification key: %w", err)
	}
	digest := sha256.Sum256(recBytes)
	if err := core.FastVerifyStrictBytes(derivedPubHex, sigBytes, digest[:]); err != nil {
		return fmt.Errorf("policy: authz receipt ECDSA verification failed: %w", err)
	}
	return nil
}
