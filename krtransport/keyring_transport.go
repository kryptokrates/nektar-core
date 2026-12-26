package krtransport

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/lattice"
)

const latticeClearanceOffice = "nektar_clearances"

// ErrHolderMismatch indicates that a sealed KeyRing was addressed or granted to a different principal.
var ErrHolderMismatch = errors.New("krtransport: KeyRing principal/recipient mismatch")

type bboxKeyRingWireEnvelope struct {
	SenderPubHex    string          `json:"senderPubHex"`
	RecipientPubHex string          `json:"recipientPubHex"`
	IssuerAckSigHex string          `json:"issuerAckSigHex,omitempty"`
	Sealed          json.RawMessage `json:"sealed"`
}

// IssuerAckDigest computes the 32-byte domain-separated digest that a node's provenance signing key
// (`kr.IssuerPubHex`) signs to authorize delivery of `kr` over `bbox` from `senderPubHex` to `recipientPubHex`.
func IssuerAckDigest(senderPubHex, recipientPubHex, clearanceRoot string) []byte {
	msg := "nektar:krtransport:issuer-ack:v1|" +
		strings.ToLower(strings.TrimSpace(senderPubHex)) + "|" +
		strings.ToLower(strings.TrimSpace(recipientPubHex)) + "|" +
		strings.ToLower(strings.TrimSpace(clearanceRoot))
	return core.SHA256([]byte(msg))
}

// SealKeyRingWireEnvelope seals a KeyRing inside a `bbox` wire envelope and optionally embeds
// `issuerAckSigHex` when `kr.IssuerPubHex` is the node's BRC-43 provenance signing key.
func SealKeyRingWireEnvelope(
	ctx context.Context,
	senderWallet sdkwallet.Interface,
	senderPubHex, recipientPubHex, issuerAckSigHex string,
	kr *lattice.KeyRing,
) ([]byte, error) {
	sender := strings.ToLower(strings.TrimSpace(senderPubHex))
	recip := strings.ToLower(strings.TrimSpace(recipientPubHex))
	sealed, err := SealKeyRingBbox(ctx, senderWallet, sender, recip, kr)
	if err != nil {
		return nil, err
	}
	return json.Marshal(bboxKeyRingWireEnvelope{
		SenderPubHex:    sender,
		RecipientPubHex: recip,
		IssuerAckSigHex: issuerAckSigHex,
		Sealed:          sealed,
	})
}

// OpenKeyRingWireEnvelope opens either a `SealKeyRingWireEnvelope` JSON wrapper or a bare `boxrec`
// payload while enforcing sender, issuer-ack, and recipient/holder binding.
func OpenKeyRingWireEnvelope(
	ctx context.Context,
	recipientWallet sdkwallet.Interface,
	recipientPubHex, expectedSenderPubHex string,
	boxEnv []byte,
) (*lattice.KeyRing, error) {
	if recipientWallet == nil {
		return nil, errors.New("memory: BRC-100 wallet required to unseal KeyRing")
	}
	recip := strings.ToLower(strings.TrimSpace(recipientPubHex))
	wantSender := strings.ToLower(strings.TrimSpace(expectedSenderPubHex))
	var wire bboxKeyRingWireEnvelope
	if json.Unmarshal(boxEnv, &wire) == nil && len(wire.Sealed) > 0 && strings.TrimSpace(wire.SenderPubHex) != "" {
		wireSender := strings.ToLower(strings.TrimSpace(wire.SenderPubHex))
		if wire.RecipientPubHex != "" && recip != "" && !strings.EqualFold(wire.RecipientPubHex, recip) {
			return nil, fmt.Errorf("%w: sealed envelope recipient %s != wallet %s", ErrHolderMismatch, wire.RecipientPubHex, recip)
		}
		if recip == "" {
			recip = strings.ToLower(strings.TrimSpace(wire.RecipientPubHex))
		}
		kr, oErr := OpenKeyRingBboxWithIssuerAck(ctx, recipientWallet, wireSender, recip, wire.IssuerAckSigHex, wire.Sealed)
		if oErr != nil {
			return nil, oErr
		}
		if wantSender != "" && !strings.EqualFold(wireSender, wantSender) && !strings.EqualFold(strings.TrimSpace(kr.IssuerPubHex), wantSender) {
			return nil, fmt.Errorf("memory: sealed envelope sender %s (issuer %s) != expected issuer %s", wireSender, kr.IssuerPubHex, wantSender)
		}
		return kr, nil
	}
	if wantSender == "" {
		return nil, errors.New("memory: sealed KeyRing missing senderPubHex")
	}
	return OpenKeyRingBbox(ctx, recipientWallet, wantSender, recip, json.RawMessage(boxEnv))
}

// SealKeyRingBbox seals a multi-shard GGM KeyRing end-to-end to recipientPubHex using
// LightBSV's canonical BRC-169 + BRC-78 `boxrec.SealEnvelope` (`bbox`).
func SealKeyRingBbox(
	ctx context.Context,
	senderWallet sdkwallet.Interface,
	senderPubHex, recipientPubHex string,
	kr *lattice.KeyRing,
) (json.RawMessage, error) {
	if kr == nil {
		return nil, errors.New("krtransport: nil KeyRing")
	}
	sender := strings.ToLower(strings.TrimSpace(senderPubHex))
	recip := strings.ToLower(strings.TrimSpace(recipientPubHex))
	if sender == "" || recip == "" {
		return nil, errors.New("krtransport: senderPubHex and recipientPubHex are required")
	}
	raw, err := json.Marshal(kr)
	if err != nil {
		return nil, err
	}
	defer core.ZeroBytes(raw)
	aad := core.Concat([]byte("nektar:lattice:keyring"), core.Field([]byte(recip)))
	env, _, err := bstack.SealNativeBboxEnvelope(ctx, senderWallet, latticeClearanceOffice, "keyring", sender, recip, aad, raw, 1, 0)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(env.Content), nil
}

// OpenKeyRingBbox verifies and decrypts a BRC-169 + BRC-78 `bbox`-sealed GGM KeyRing via `boxrec.Open`,
// strictly binding the inner KeyRing ECDSA issuer signature to the authenticated `senderPubHex`.
func OpenKeyRingBbox(
	ctx context.Context,
	recipientWallet sdkwallet.Interface,
	senderPubHex, recipientPubHex string,
	sealed json.RawMessage,
) (*lattice.KeyRing, error) {
	return OpenKeyRingBboxWithIssuerAck(ctx, recipientWallet, senderPubHex, recipientPubHex, "", sealed)
}

// OpenKeyRingBboxWithIssuerAck decrypts a `bbox`-sealed KeyRing and verifies either:
//  1. `kr.IssuerPubHex == senderPubHex` directly, OR
//  2. `issuerAckSigHex` is a valid ECDSA signature by `kr.IssuerPubHex` over `IssuerAckDigest(senderPubHex, recipientPubHex, kr.ClearanceRoot)`
//     (allowing a node whose BRC-43 provenance signing key differs from its BRC-100 identity key to deliver its own KeyRings without permitting third-party forwarding or rogue key substitution).
func OpenKeyRingBboxWithIssuerAck(
	ctx context.Context,
	recipientWallet sdkwallet.Interface,
	senderPubHex, recipientPubHex, issuerAckSigHex string,
	sealed json.RawMessage,
) (*lattice.KeyRing, error) {
	sender := strings.ToLower(strings.TrimSpace(senderPubHex))
	recip := strings.ToLower(strings.TrimSpace(recipientPubHex))
	if sender == "" {
		return nil, errors.New("krtransport: sealed KeyRing senderPubHex is required")
	}
	aad := core.Concat([]byte("nektar:lattice:keyring"), core.Field([]byte(recip)))
	pt, err := bstack.OpenNativeBboxContent(ctx, recipientWallet, latticeClearanceOffice, "keyring", sender, recip, 1, 0, aad, sealed)
	if err != nil {
		return nil, err
	}
	defer core.ZeroBytes(pt)
	var kr lattice.KeyRing
	if err := json.Unmarshal(pt, &kr); err != nil {
		return nil, err
	}
	expectedIssuer := sender
	if ackHex := strings.ToLower(strings.TrimSpace(issuerAckSigHex)); ackHex != "" && !strings.EqualFold(strings.TrimSpace(kr.IssuerPubHex), sender) {
		ackDER, dErr := hex.DecodeString(ackHex)
		issuerLow := strings.ToLower(strings.TrimSpace(kr.IssuerPubHex))
		if dErr != nil || core.FastVerifyStrictBytes(issuerLow, ackDER, IssuerAckDigest(sender, recip, kr.ClearanceRoot)) != nil {
			return nil, errors.New("lattice: KeyRing issuer pubkey mismatch (invalid issuer-to-sender binding signature)")
		}
		expectedIssuer = issuerLow
	}
	if err := lattice.VerifyKeyRingSignatureAt(&kr, expectedIssuer, time.Now().Unix()); err != nil {
		return nil, err
	}
	if recip != "" && strings.TrimSpace(kr.Scope.PrincipalPubHex) != "" && !strings.EqualFold(strings.TrimSpace(kr.Scope.PrincipalPubHex), recip) {
		return nil, fmt.Errorf("%w: KeyRing principal %s != recipient %s", ErrHolderMismatch, kr.Scope.PrincipalPubHex, recip)
	}
	return &kr, nil
}

// SealKeyRingBsecretInput parameterizes vaulting a GGM KeyRing inside a frozen `ses\x01` `bsecret` record.
type SealKeyRingBsecretInput struct {
	OwnerWallet sdkwallet.Interface
	OrgPub      []byte
	GroupID     string
	GroupEpoch  uint64
	EpochSymKey [32]byte
	KeyRing     *lattice.KeyRing
}

// SealKeyRingBsecret vaults a GGM KeyRing inside a frozen LightBSV `ses\x01` `bsecret` record
// bound to a `borg` group epoch.
func SealKeyRingBsecret(ctx context.Context, in SealKeyRingBsecretInput) (*bstack.BsecretRecord, error) {
	if in.KeyRing == nil {
		return nil, errors.New("krtransport: nil KeyRing")
	}
	raw, err := json.Marshal(in.KeyRing)
	if err != nil {
		return nil, err
	}
	defer core.ZeroBytes(raw)
	vaultID := sha256.Sum256([]byte(bstack.DomainBsecretVaultID + ":keyring:" + in.KeyRing.ClearanceRoot))
	var gid16 [16]byte
	gh := sha256.Sum256([]byte(in.GroupID))
	copy(gid16[:], gh[:16])
	epochID := sha256.Sum256(fmt.Appendf(nil, "lattice:keyring-epoch:%s:%d", in.GroupID, in.GroupEpoch))
	rootPrefix := in.KeyRing.ClearanceRoot
	if len(rootPrefix) > 16 {
		rootPrefix = rootPrefix[:16]
	}
	rec, _, err := bstack.SealBsecretRecord(ctx, in.OwnerWallet, bstack.SealBsecretInput{
		Crypt:       bstack.NormalizeBsecretCrypt("nektar"),
		OrgPub:      in.OrgPub,
		VaultID:     vaultID,
		GroupID:     gid16,
		Epoch:       in.GroupEpoch,
		EpochID:     epochID,
		EpochSymKey: in.EpochSymKey,
		Version:     max(in.GroupEpoch, 1),
		Label:       "keyring",
		Name:        "keyring/" + rootPrefix,
		Value:       raw,
		MediaType:   "application/json",
	})
	return rec, err
}

// OpenKeyRingBsecretAsOwner opens a `ses\x01` `bsecret`-vaulted GGM KeyRing via the owner's
// BRC-100 `[2, "bsecret self"]` wrap and binds the inner KeyRing to `ownerPubHex` (or any
// additional allowlisted node signing pubkeys owned by the same wallet).
func OpenKeyRingBsecretAsOwner(
	ctx context.Context,
	ownerWallet sdkwallet.Interface,
	ownerPubHex string,
	rec *bstack.BsecretRecord,
	extraOwnerPubs ...string,
) (*lattice.KeyRing, error) {
	pl, err := bstack.OpenBsecretAsOwner(ctx, ownerWallet, rec, nil)
	if err != nil {
		return nil, err
	}
	defer core.ZeroBytes(pl.Value)
	var kr lattice.KeyRing
	if err := json.Unmarshal(pl.Value, &kr); err != nil {
		return nil, err
	}
	if err := lattice.VerifyKeyRingSignatureAt(&kr, "", time.Now().Unix()); err != nil {
		return nil, err
	}
	allowed := make([]string, 0, 1+len(extraOwnerPubs))
	if o := strings.ToLower(strings.TrimSpace(ownerPubHex)); o != "" {
		allowed = append(allowed, o)
	}
	for _, p := range extraOwnerPubs {
		if clean := strings.ToLower(strings.TrimSpace(p)); clean != "" {
			allowed = append(allowed, clean)
		}
	}
	if len(allowed) > 0 {
		matched := false
		for _, cand := range allowed {
			if strings.EqualFold(strings.TrimSpace(kr.IssuerPubHex), cand) ||
				strings.EqualFold(strings.TrimSpace(kr.Scope.PrincipalPubHex), cand) {
				matched = true
				break
			}
		}
		if !matched {
			return nil, fmt.Errorf("%w: bsecret KeyRing neither issued by nor granted to owner %s", ErrHolderMismatch, allowed[0])
		}
	}
	return &kr, nil
}
