package bstack

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strings"

	"github.com/lightwebinc/bbox/boxrec"

	"github.com/kryptokrates/nektar-core/core"
)

func safeBoxInt(v uint64) boxrec.Int {
	if v > math.MaxInt64 {
		return boxrec.Int(math.MaxInt64)
	}
	return boxrec.Int(v)
}

const (
	// BboxSubRequestBox is the LightBSV `bbox` box carrying NAT-proof 1:1 subscription requests (and optional BRC-29 payment).
	BboxSubRequestBox = "sub_request"
	// BboxSubInviteBox is the LightBSV `bbox` box carrying encrypted `borg` epoch keys + `blogs` stream invites.
	BboxSubInviteBox = "sub_invite"

	// BboxSubRequestExt and BboxSubInviteExt are the boxrec extension member names.
	BboxSubRequestExt = "nektarSubRequest"
	BboxSubInviteExt  = "nektarSubInvite"
)

// BboxSubRequestSpec requests reader access to a Seller/Author's 1-way Memory subscription stream behind NAT.
type BboxSubRequestSpec struct {
	RequestID      string `json:"requestId"`
	Shard          string `json:"shard"`
	Mode           string `json:"mode"` // "subscription"
	DurationSec    int64  `json:"durationSec,omitempty"`
	ReplyOffice    string `json:"replyOffice,omitempty"`
	ReplyToPub     string `json:"replyToPub,omitempty"`
	RelaySecretHex string `json:"relaySecretHex,omitempty"`
}

// BboxSubInviteSpec grants an authorized subscriber a BRC-369 `borg` reader epoch key and 1-way `blogs` stream descriptor.
type BboxSubInviteSpec struct {
	SubID          string   `json:"subId"`
	RequestID      string   `json:"requestId,omitempty"`
	Mode           string   `json:"mode"` // "subscription"
	Shard          string   `json:"shard"`
	OwnerPub       string   `json:"ownerPub"`
	BlogsStream    string   `json:"blogsStream"`
	BorgHall       string   `json:"borgHall,omitempty"`
	BorgGroup      string   `json:"borgGroup"`
	BorgOrgPub     string   `json:"borgOrgPub,omitempty"`
	Role           string   `json:"role"` // "reader"
	Epoch          int64    `json:"epoch"`
	EpochKeyB64    string   `json:"epochKeyB64"`
	RelayHosts     []string `json:"relayHosts,omitempty"`
	PriceSats      uint64   `json:"priceSats,omitempty"`
	PaymentTxID    string   `json:"paymentTxid,omitempty"`
	ExpiresAt      int64    `json:"expiresAt,omitempty"`
	RelaySecretHex string   `json:"relaySecretHex,omitempty"`
}

// SealNativeBboxSubRequest seals a NAT-proof subscription request (with optional unbroadcast BRC-29 payment)
// into a canonical LightBSV `bbe\x01` `boxrec.Envelope`.
//
//nolint:revive // matches SealNativeBboxBoxCall exported signature
func SealNativeBboxSubRequest(
	ctx context.Context,
	w boxrec.Sealer,
	office, fromPubHex, toPubHex string,
	req BboxSubRequestSpec,
	pay *BboxPaymentSpec,
	created, expires uint64,
) (*boxrec.Envelope, []byte, error) {
	if w == nil {
		return nil, nil, errors.New("bbox sub_request: sealer wallet required")
	}
	if strings.TrimSpace(req.Shard) == "" {
		return nil, nil, errors.New("bbox sub_request: shard required")
	}
	_, fromBytes, err := core.ParseStrictCompressedPubKey(fromPubHex)
	if err != nil {
		return nil, nil, fmt.Errorf("bbox sub_request: invalid sender pubkey: %w", err)
	}
	_, toBytes, err := core.ParseStrictCompressedPubKey(toPubHex)
	if err != nil {
		return nil, nil, fmt.Errorf("bbox sub_request: invalid recipient pubkey: %w", err)
	}
	if created == 0 {
		created = 1
	}
	if pay != nil && expires < created+BboxPaymentMinTTLSeconds {
		expires = created + BboxPaymentMinTTLSeconds
	} else if expires <= created {
		expires = created + 7*24*3600
	}
	if strings.TrimSpace(office) == "" {
		office = DefaultBboxCascadeOffice
	}
	mode := SyncModeSubscription

	ext := &boxrec.Object{}
	ext.Set("requestId", strings.TrimSpace(req.RequestID))
	ext.Set("shard", strings.TrimSpace(req.Shard))
	ext.Set("mode", mode)
	if req.DurationSec > 0 {
		ext.Set("durationSec", boxrec.Int(req.DurationSec))
	}
	if req.ReplyOffice != "" {
		ext.Set("replyOffice", strings.TrimSpace(req.ReplyOffice))
	}
	if req.ReplyToPub != "" {
		ext.Set("replyToPub", strings.ToLower(strings.TrimSpace(req.ReplyToPub)))
	}

	doc := &boxrec.Object{}
	if pay != nil {
		if len(pay.AtomicBEEF) == 0 || pay.Satoshis == 0 || pay.DerivationPrefix == "" || pay.DerivationSuffix == "" {
			return nil, nil, errors.New("bbox sub_request: incomplete BRC-29 payment spec")
		}
		outObj := &boxrec.Object{}
		outObj.Set("outputIndex", boxrec.Int(pay.OutputIndex))
		outObj.Set("derivationSuffix", pay.DerivationSuffix)
		outObj.Set("satoshis", safeBoxInt(pay.Satoshis))
		payObj := &boxrec.Object{}
		payObj.Set("beef", base64.StdEncoding.EncodeToString(pay.AtomicBEEF))
		payObj.Set("derivationPrefix", pay.DerivationPrefix)
		payObj.Set("outputs", []any{outObj})
		doc.Set(boxrec.PlainPayment, payObj)
	} else {
		doc.Set(boxrec.PlainBody, fmt.Sprintf("nektar subscription request: %s (%s)", req.Shard, mode))
	}
	doc.Set(BboxSubRequestExt, ext)
	SetPlaintextRelaySecret(doc, req.RelaySecretHex)
	canonPlain, err := boxrec.EncodePlaintext(doc)
	if err != nil {
		return nil, nil, fmt.Errorf("bbox sub_request: encode plaintext: %w", err)
	}
	return sealCanonicalBboxDoc(ctx, w, office, BboxSubRequestBox, fromBytes, toBytes, canonPlain, created, expires)
}

// ParseBboxSubRequestPlaintext extracts BboxSubRequestSpec from an already-decrypted boxrec.Plaintext.
func ParseBboxSubRequestPlaintext(pt *boxrec.Plaintext) (BboxSubRequestSpec, error) {
	if pt == nil {
		return BboxSubRequestSpec{}, errors.New("bbox sub_request: nil plaintext")
	}
	ext, ok := pt.Extension(BboxSubRequestExt)
	if !ok || ext == nil {
		return BboxSubRequestSpec{}, errors.New("bbox sub_request: missing nektarSubRequest extension")
	}
	spec := BboxSubRequestSpec{
		RequestID:   boxExtStr(ext, "requestId"),
		Shard:       boxExtStr(ext, "shard"),
		Mode:        boxExtStr(ext, "mode"),
		DurationSec: boxExtInt64(ext, "durationSec"),
		ReplyOffice: boxExtStr(ext, "replyOffice"),
		ReplyToPub:  strings.ToLower(boxExtStr(ext, "replyToPub")),
	}
	if spec.Shard == "" {
		return BboxSubRequestSpec{}, errors.New("bbox sub_request: empty shard")
	}
	spec.Mode = SyncModeSubscription
	if sec, hasSec := ExtractPlaintextRelaySecret(pt); hasSec {
		spec.RelaySecretHex = hex.EncodeToString(sec[:])
	}
	return spec, nil
}

// SealNativeBboxSubInvite seals a `borg` epoch key + `blogs` stream invite strictly to `toPubHex`
// inside a BRC-169-signed, BRC-78-encrypted `bbe\x01` `boxrec.Envelope`.
// The returned base64 token can be delivered over Hub `bbox` OR passed directly to `nektar ops sync join --invite`.
//
//nolint:revive // matches SealNativeBboxDeviceSync exported signature
func SealNativeBboxSubInvite(
	ctx context.Context,
	w boxrec.Sealer,
	office, fromPubHex, toPubHex string,
	inv BboxSubInviteSpec,
	created, expires uint64,
) (*boxrec.Envelope, []byte, string, error) {
	if w == nil {
		return nil, nil, "", errors.New("bbox sub_invite: sealer wallet required")
	}
	if err := validateSubInviteSpec(inv); err != nil {
		return nil, nil, "", err
	}
	_, fromBytes, err := core.ParseStrictCompressedPubKey(fromPubHex)
	if err != nil {
		return nil, nil, "", fmt.Errorf("bbox sub_invite: invalid sender pubkey: %w", err)
	}
	_, toBytes, err := core.ParseStrictCompressedPubKey(toPubHex)
	if err != nil {
		return nil, nil, "", fmt.Errorf("bbox sub_invite: invalid recipient pubkey: %w", err)
	}
	if created == 0 {
		created = 1
	}
	if expires <= created {
		expires = created + 14*24*3600
	}
	if strings.TrimSpace(office) == "" {
		office = DefaultBboxCascadeOffice
	}

	ext := encodeSubInviteExt(inv, strings.ToLower(strings.TrimSpace(fromPubHex)))
	doc := &boxrec.Object{}
	doc.Set(boxrec.PlainBody, fmt.Sprintf("nektar subscription invite: %s (%s)", inv.Shard, inv.Mode))
	doc.Set(BboxSubInviteExt, ext)
	SetPlaintextRelaySecret(doc, inv.RelaySecretHex)
	canonPlain, err := boxrec.EncodePlaintext(doc)
	if err != nil {
		return nil, nil, "", fmt.Errorf("bbox sub_invite: encode plaintext: %w", err)
	}
	env, envCBOR, err := sealCanonicalBboxDoc(ctx, w, office, BboxSubInviteBox, fromBytes, toBytes, canonPlain, created, expires)
	if err != nil {
		return nil, nil, "", err
	}
	return env, envCBOR, base64.StdEncoding.EncodeToString(envCBOR), nil
}

func encodeSubInviteExt(inv BboxSubInviteSpec, ownerPub string) *boxrec.Object {
	ext := &boxrec.Object{}
	ext.Set("subId", strings.TrimSpace(inv.SubID))
	if inv.RequestID != "" {
		ext.Set("requestId", strings.TrimSpace(inv.RequestID))
	}
	ext.Set("mode", strings.TrimSpace(inv.Mode))
	ext.Set("shard", strings.TrimSpace(inv.Shard))
	ext.Set("ownerPub", ownerPub)
	ext.Set("blogsStream", strings.TrimSpace(inv.BlogsStream))
	if inv.BorgHall != "" {
		ext.Set("borgHall", strings.TrimSpace(inv.BorgHall))
	}
	ext.Set("borgGroup", strings.TrimSpace(inv.BorgGroup))
	if inv.BorgOrgPub != "" {
		ext.Set("borgOrgPub", strings.ToLower(strings.TrimSpace(inv.BorgOrgPub)))
	}
	ext.Set("role", "reader")
	ext.Set("epoch", boxrec.Int(inv.Epoch))
	ext.Set("epochKeyB64", strings.TrimSpace(inv.EpochKeyB64))
	if len(inv.RelayHosts) > 0 {
		ext.Set("relayHosts", strings.Join(inv.RelayHosts, ","))
	}
	if inv.PriceSats > 0 {
		ext.Set("priceSats", safeBoxInt(inv.PriceSats))
	}
	if inv.PaymentTxID != "" {
		ext.Set("paymentTxid", strings.ToLower(strings.TrimSpace(inv.PaymentTxID)))
	}
	if inv.ExpiresAt > 0 {
		ext.Set("expiresAt", boxrec.Int(inv.ExpiresAt))
	}
	return ext
}

func validateSubInviteSpec(inv BboxSubInviteSpec) error {
	if strings.TrimSpace(inv.SubID) == "" || strings.TrimSpace(inv.Shard) == "" {
		return errors.New("bbox sub_invite: subId and shard required")
	}
	if strings.TrimSpace(inv.BlogsStream) == "" || strings.TrimSpace(inv.BorgGroup) == "" {
		return errors.New("bbox sub_invite: blogsStream and borgGroup required")
	}
	if inv.Mode != SyncModeSubscription {
		return fmt.Errorf("bbox sub_invite: invalid mode %q", inv.Mode)
	}
	if inv.Epoch <= 0 {
		return errors.New("bbox sub_invite: positive epoch required")
	}
	rawKey, err := base64.StdEncoding.DecodeString(strings.TrimSpace(inv.EpochKeyB64))
	if err != nil || len(rawKey) != 32 {
		return errors.New("bbox sub_invite: valid 32-byte base64 epochKeyB64 required")
	}
	return nil
}

// OpenNativeBboxSubInviteEnvelope verifies recipient identity & signature, decrypts BRC-78 ciphertext,
// and parses a `nektarSubInvite` payload.
func OpenNativeBboxSubInviteEnvelope(
	ctx context.Context,
	w boxrec.Decrypter,
	expectedSelfPubHex string,
	env *boxrec.Envelope,
) (BboxSubInviteSpec, error) {
	if w == nil || env == nil {
		return BboxSubInviteSpec{}, errors.New("bbox sub_invite: decrypter wallet and envelope required")
	}
	_, selfBytes, err := core.ParseStrictCompressedPubKey(expectedSelfPubHex)
	if err != nil {
		return BboxSubInviteSpec{}, fmt.Errorf("bbox sub_invite: invalid self pubkey: %w", err)
	}
	if env.Box != BboxSubInviteBox {
		return BboxSubInviteSpec{}, fmt.Errorf("bbox sub_invite: unexpected box %q", env.Box)
	}
	if !bytes.Equal(env.To, selfBytes) {
		return BboxSubInviteSpec{}, errors.New("bbox sub_invite: recipient pubkey mismatch")
	}
	checked, err := boxrec.CheckContent(env)
	if err != nil {
		return BboxSubInviteSpec{}, fmt.Errorf("bbox sub_invite: check content: %w", err)
	}
	canonPlain, err := boxrec.Open(ctx, w, Originator, checked, env.From)
	if err != nil {
		return BboxSubInviteSpec{}, fmt.Errorf("bbox sub_invite: decrypt envelope: %w", err)
	}
	pt, err := boxrec.ParsePlaintext(canonPlain)
	if err != nil {
		return BboxSubInviteSpec{}, fmt.Errorf("bbox sub_invite: parse plaintext: %w", err)
	}
	inv, err := parseSubInviteExtension(pt, strings.ToLower(hex.EncodeToString(env.From)))
	if err != nil {
		return BboxSubInviteSpec{}, err
	}
	return inv, nil
}

// OpenSubInviteToken decodes a base64-encoded `bbe\x01` subscription invite token for `expectedSelfPubHex`.
func OpenSubInviteToken(
	ctx context.Context,
	w boxrec.Decrypter,
	expectedSelfPubHex, tokenB64 string,
) (BboxSubInviteSpec, error) {
	rawCBOR, err := base64.StdEncoding.DecodeString(strings.TrimSpace(tokenB64))
	if err != nil {
		return BboxSubInviteSpec{}, fmt.Errorf("bbox sub_invite: decode base64 token: %w", err)
	}
	env, err := boxrec.DecodeEnvelope(rawCBOR)
	if err != nil {
		return BboxSubInviteSpec{}, fmt.Errorf("bbox sub_invite: decode CBOR envelope: %w", err)
	}
	return OpenNativeBboxSubInviteEnvelope(ctx, w, expectedSelfPubHex, env)
}

func parseSubInviteExtension(pt *boxrec.Plaintext, senderPubHex string) (BboxSubInviteSpec, error) {
	ext, ok := pt.Extension(BboxSubInviteExt)
	if !ok || ext == nil {
		return BboxSubInviteSpec{}, errors.New("bbox sub_invite: missing nektarSubInvite extension")
	}
	inv := BboxSubInviteSpec{
		SubID:       boxExtStr(ext, "subId"),
		RequestID:   boxExtStr(ext, "requestId"),
		Mode:        boxExtStr(ext, "mode"),
		Shard:       boxExtStr(ext, "shard"),
		OwnerPub:    strings.ToLower(boxExtStr(ext, "ownerPub")),
		BlogsStream: boxExtStr(ext, "blogsStream"),
		BorgHall:    boxExtStr(ext, "borgHall"),
		BorgGroup:   boxExtStr(ext, "borgGroup"),
		BorgOrgPub:  strings.ToLower(boxExtStr(ext, "borgOrgPub")),
		Role:        "reader",
		Epoch:       boxExtInt64(ext, "epoch"),
		EpochKeyB64: boxExtStr(ext, "epochKeyB64"),
		RelayHosts:  splitCSVTrim(boxExtStr(ext, "relayHosts")),
		PriceSats:   uint64(max(boxExtInt64(ext, "priceSats"), 0)),
		PaymentTxID: strings.ToLower(boxExtStr(ext, "paymentTxid")),
		ExpiresAt:   boxExtInt64(ext, "expiresAt"),
	}
	if inv.Mode == "" {
		inv.Mode = SyncModeSubscription
	}
	if inv.OwnerPub == "" {
		inv.OwnerPub = senderPubHex
	}
	if !strings.EqualFold(inv.OwnerPub, senderPubHex) {
		return BboxSubInviteSpec{}, fmt.Errorf("%w: invite ownerPub %s != envelope sender %s", ErrBlogsSyncUnauthorized, inv.OwnerPub, senderPubHex)
	}
	if err := validateSubInviteSpec(inv); err != nil {
		return BboxSubInviteSpec{}, err
	}
	if sec, hasSec := ExtractPlaintextRelaySecret(pt); hasSec {
		inv.RelaySecretHex = hex.EncodeToString(sec[:])
	}
	return inv, nil
}

func boxExtStr(ext *boxrec.Object, key string) string {
	if v, ok := ext.Get(key); ok {
		if s, sOK := v.(string); sOK {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

func boxExtInt64(ext *boxrec.Object, key string) int64 {
	if v, ok := ext.Get(key); ok {
		if n, nOK := v.(boxrec.Int); nOK {
			return int64(n)
		}
	}
	return 0
}

func splitCSVTrim(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if c := strings.TrimSpace(p); c != "" {
			out = append(out, c)
		}
	}
	return out
}
