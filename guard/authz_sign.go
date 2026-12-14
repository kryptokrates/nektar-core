//go:build !nektar_lite

package guard

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"

	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/authz"

	"github.com/kryptokrates/nektar-core/core"
)

// SignDecisionReceipt encodes and signs a canonical LightBSV `bcommon/authz.Signed` (`azr\x01`)
// decision receipt via BRC-100 `sdkwallet.Interface` (`[1, "authz decision"]` key `"receipt"`),
// binding the exact structured DecisionReceiptDigest into `Policies[0]`.
func SignDecisionReceipt(ctx context.Context, w sdkwallet.Interface, originator string, dr *DecisionReceipt) error {
	if w == nil || dr == nil {
		return errors.New("policy: wallet and decision receipt are required")
	}
	if originator == "" {
		originator = "nektar"
	}
	idRes, err := w.GetPublicKey(ctx, sdkwallet.GetPublicKeyArgs{IdentityKey: true}, originator)
	if err != nil || idRes == nil || idRes.PublicKey == nil {
		return fmt.Errorf("policy: resolve wallet identity key: %w", err)
	}
	byBytes := idRes.PublicKey.Compressed()
	subjBytes := byBytes
	if _, parsedSubj, pErr := core.ParseStrictCompressedPubKey(dr.PrincipalID); pErr == nil {
		subjBytes = parsedSubj
	}
	hall := dr.ResourceShard
	if hall == "" || len(hall) > authz.MaxHall {
		hall = "nektar"
	}
	perm := dr.Action
	if perm == "" {
		perm = "read"
	}
	if len(perm) > authz.MaxPermission {
		perm = perm[:authz.MaxPermission]
	}
	allow := dr.Decision == "Allow"
	reason := ""
	if !allow {
		reason = "policydag-deny"
	}
	ts := uint64(max(dr.Time, 1))
	commitDigest := sha256.Sum256(DecisionReceiptDigest(*dr))
	var polToken [32]byte
	if b, dErr := hex.DecodeString(dr.PolicySetHash); dErr == nil && len(b) == 32 {
		copy(polToken[:], b)
	}
	signed, err := authz.Sign(ctx, w, originator, &authz.Receipt{
		By:         byBytes,
		Org:        byBytes,
		Hall:       hall,
		Subject:    subjBytes,
		Permission: perm,
		Allow:      allow,
		Seq:        0,
		Token:      polToken,
		Policies:   [][32]byte{commitDigest},
		Time:       ts,
		Reason:     reason,
	})
	if err != nil {
		return err
	}
	dr.IssuerPub = hex.EncodeToString(byBytes)
	dr.AuthzRecordHex = hex.EncodeToString(signed.Record)
	dr.Signature = hex.EncodeToString(signed.Signature)
	return nil
}
