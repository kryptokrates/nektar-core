//go:build !nektar_lite

package lattice

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/core"
)

const latticeClearanceOffice = "nektar_clearances"

// SealClearanceForRecipient seals a Clearance bundle end-to-end to recipientPubHex using
// LightBSV's canonical BRC-169 + BRC-78 `boxrec.SealEnvelope` (via `bstack.SealNativeBboxEnvelope`).
func SealClearanceForRecipient(
	ctx context.Context,
	senderWallet sdkwallet.Interface,
	senderPubHex, recipientPubHex string,
	clr *Clearance,
) (json.RawMessage, error) {
	if clr == nil {
		return nil, errors.New("lattice: nil clearance")
	}
	raw, err := json.Marshal(clr)
	if err != nil {
		return nil, err
	}
	defer core.ZeroBytes(raw)
	aad := core.Concat([]byte("nektar:lattice:clearance:v2"), core.Field([]byte(clr.Shard)), core.U64LE(clr.Epoch), core.Field([]byte(recipientPubHex)))
	env, _, err := bstack.SealNativeBboxEnvelope(ctx, senderWallet, latticeClearanceOffice, "clearance", senderPubHex, recipientPubHex, aad, raw, 1, 0)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(env.Content), nil
}

// OpenSealedClearance verifies and decrypts a BRC-169 + BRC-78 sealed Clearance bundle via `boxrec.Open`.
func OpenSealedClearance(
	ctx context.Context,
	recipientWallet sdkwallet.Interface,
	senderPubHex, recipientPubHex string,
	shard string,
	epoch uint64,
	sealed json.RawMessage,
) (*Clearance, error) {
	aad := core.Concat([]byte("nektar:lattice:clearance:v2"), core.Field([]byte(shard)), core.U64LE(epoch), core.Field([]byte(recipientPubHex)))
	pt, err := bstack.OpenNativeBboxContent(ctx, recipientWallet, latticeClearanceOffice, "clearance", senderPubHex, recipientPubHex, 1, 0, aad, sealed)
	if err != nil {
		return nil, err
	}
	defer core.ZeroBytes(pt)
	var clr Clearance
	if err := json.Unmarshal(pt, &clr); err != nil {
		return nil, err
	}
	return &clr, nil
}

// SealClearanceBsecret seals a Clearance bundle into a frozen LightBSV `ses\x01` `bsecret` record
// bound to a `borg` group epoch so revoking a member in `borg` forces clearance rotation.
func SealClearanceBsecret(
	ctx context.Context,
	ownerWallet sdkwallet.Interface,
	orgPub []byte,
	groupID string,
	groupEpoch uint64,
	epochSymKey [32]byte,
	clr *Clearance,
) (*bstack.BsecretRecord, error) {
	if clr == nil {
		return nil, errors.New("lattice: nil clearance")
	}
	raw, err := json.Marshal(clr)
	if err != nil {
		return nil, err
	}
	defer core.ZeroBytes(raw)
	vaultID := sha256.Sum256([]byte(bstack.DomainBsecretVaultID + ":lattice:" + clr.Shard))
	var gid16 [16]byte
	gh := sha256.Sum256([]byte(groupID))
	copy(gid16[:], gh[:16])
	epochID := sha256.Sum256(fmt.Appendf(nil, "lattice:epoch:%s:%d", groupID, groupEpoch))
	rec, _, err := bstack.SealBsecretRecord(ctx, ownerWallet, bstack.SealBsecretInput{
		Crypt:       bstack.NormalizeBsecretCrypt("nektar"),
		OrgPub:      orgPub,
		VaultID:     vaultID,
		GroupID:     gid16,
		Epoch:       groupEpoch,
		EpochID:     epochID,
		EpochSymKey: epochSymKey,
		Version:     max(clr.Epoch, 1),
		Label:       "clearance",
		Name:        fmt.Sprintf("clearance/%s/%d", clr.Shard, clr.MaxLevel),
		Value:       raw,
		MediaType:   "application/json",
	})
	return rec, err
}

// OpenClearanceBsecret opens a `ses\x01` `bsecret`-wrapped Clearance bundle under the group's epoch key.
func OpenClearanceBsecret(rec *bstack.BsecretRecord, epochSymKey [32]byte) (*Clearance, error) {
	pl, err := bstack.OpenBsecretAsMember(rec, nil, epochSymKey)
	if err != nil {
		return nil, err
	}
	defer core.ZeroBytes(pl.Value)
	var clr Clearance
	if err := json.Unmarshal(pl.Value, &clr); err != nil {
		return nil, err
	}
	return &clr, nil
}

// SealKeyRingForRecipient seals a multi-shard GGM KeyRing end-to-end to recipientPubHex using
// LightBSV's canonical BRC-169 + BRC-78 `boxrec.SealEnvelope` (`bbox`).
func SealKeyRingForRecipient(
	ctx context.Context,
	senderWallet sdkwallet.Interface,
	senderPubHex, recipientPubHex string,
	kr *KeyRing,
) (json.RawMessage, error) {
	if kr == nil {
		return nil, errors.New("lattice: nil KeyRing")
	}
	raw, err := json.Marshal(kr)
	if err != nil {
		return nil, err
	}
	defer core.ZeroBytes(raw)
	aad := core.Concat([]byte("nektar:lattice:keyring:v1"), core.Field([]byte(strings.ToLower(strings.TrimSpace(recipientPubHex)))))
	env, _, err := bstack.SealNativeBboxEnvelope(ctx, senderWallet, latticeClearanceOffice, "keyring", senderPubHex, recipientPubHex, aad, raw, 1, 0)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(env.Content), nil
}

// OpenSealedKeyRing verifies and decrypts a BRC-169 + BRC-78 `bbox`-sealed GGM KeyRing via `boxrec.Open`.
func OpenSealedKeyRing(
	ctx context.Context,
	recipientWallet sdkwallet.Interface,
	senderPubHex, recipientPubHex string,
	sealed json.RawMessage,
) (*KeyRing, error) {
	aad := core.Concat([]byte("nektar:lattice:keyring:v1"), core.Field([]byte(strings.ToLower(strings.TrimSpace(recipientPubHex)))))
	pt, err := bstack.OpenNativeBboxContent(ctx, recipientWallet, latticeClearanceOffice, "keyring", senderPubHex, recipientPubHex, 1, 0, aad, sealed)
	if err != nil {
		return nil, err
	}
	defer core.ZeroBytes(pt)
	var kr KeyRing
	if err := json.Unmarshal(pt, &kr); err != nil {
		return nil, err
	}
	if err := VerifyKeyRingSignatureAt(&kr, "", time.Now().Unix()); err != nil {
		return nil, err
	}
	return &kr, nil
}

// SealKeyRingBsecret vaults a GGM KeyRing inside a frozen LightBSV `ses\x01` `bsecret` record
// bound to a `borg` group epoch.
func SealKeyRingBsecret(
	ctx context.Context,
	ownerWallet sdkwallet.Interface,
	orgPub []byte,
	groupID string,
	groupEpoch uint64,
	epochSymKey [32]byte,
	kr *KeyRing,
) (*bstack.BsecretRecord, error) {
	if kr == nil {
		return nil, errors.New("lattice: nil KeyRing")
	}
	raw, err := json.Marshal(kr)
	if err != nil {
		return nil, err
	}
	defer core.ZeroBytes(raw)
	vaultID := sha256.Sum256([]byte(bstack.DomainBsecretVaultID + ":keyring:" + kr.ClearanceRoot))
	var gid16 [16]byte
	gh := sha256.Sum256([]byte(groupID))
	copy(gid16[:], gh[:16])
	epochID := sha256.Sum256(fmt.Appendf(nil, "lattice:keyring-epoch:%s:%d", groupID, groupEpoch))
	rootPrefix := kr.ClearanceRoot
	if len(rootPrefix) > 16 {
		rootPrefix = rootPrefix[:16]
	}
	rec, _, err := bstack.SealBsecretRecord(ctx, ownerWallet, bstack.SealBsecretInput{
		Crypt:       bstack.NormalizeBsecretCrypt("nektar"),
		OrgPub:      orgPub,
		VaultID:     vaultID,
		GroupID:     gid16,
		Epoch:       groupEpoch,
		EpochID:     epochID,
		EpochSymKey: epochSymKey,
		Version:     max(groupEpoch, 1),
		Label:       "keyring",
		Name:        "keyring/" + rootPrefix,
		Value:       raw,
		MediaType:   "application/json",
	})
	return rec, err
}

// OpenKeyRingBsecret opens a `ses\x01` `bsecret`-vaulted GGM KeyRing under the group's epoch key.
func OpenKeyRingBsecret(rec *bstack.BsecretRecord, epochSymKey [32]byte) (*KeyRing, error) {
	pl, err := bstack.OpenBsecretAsMember(rec, nil, epochSymKey)
	if err != nil {
		return nil, err
	}
	defer core.ZeroBytes(pl.Value)
	var kr KeyRing
	if err := json.Unmarshal(pl.Value, &kr); err != nil {
		return nil, err
	}
	if err := VerifyKeyRingSignatureAt(&kr, "", time.Now().Unix()); err != nil {
		return nil, err
	}
	return &kr, nil
}

// OpenKeyRingBsecretAsOwner opens a `ses\x01` `bsecret`-vaulted GGM KeyRing via the owner's BRC-100 `[2, "bsecret self"]` wrap.
func OpenKeyRingBsecretAsOwner(ctx context.Context, ownerWallet sdkwallet.Interface, rec *bstack.BsecretRecord) (*KeyRing, error) {
	pl, err := bstack.OpenBsecretAsOwner(ctx, ownerWallet, rec, nil)
	if err != nil {
		return nil, err
	}
	defer core.ZeroBytes(pl.Value)
	var kr KeyRing
	if err := json.Unmarshal(pl.Value, &kr); err != nil {
		return nil, err
	}
	if err := VerifyKeyRingSignatureAt(&kr, "", time.Now().Unix()); err != nil {
		return nil, err
	}
	return &kr, nil
}
