package bstack

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/bsv-blockchain/go-sdk/transaction"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bbox/boxrec"
	"github.com/lightwebinc/bcommon/carrier"

	"github.com/kryptokrates/nektar-core/core"
)

// BboxCarrierParams pins Lightweb's canonical bbox carrier parameters (`[1, "bbox message"]` key `"envelope"`, tag `bb\x02`).
var BboxCarrierParams = carrier.Params{
	Derivation: boxrec.EnvelopeDerivation,
	FundingTag: boxrec.TagFunding,
	ValidatePayload: func(b []byte) error {
		env, err := boxrec.DecodeEnvelope(b)
		if err != nil {
			return err
		}
		_, err = boxrec.CheckContent(env)
		return err
	},
}

type nativeBboxPlainPayload struct {
	AADHex     string `json:"aadHex"`
	PayloadB64 string `json:"payloadB64"`
}

// BboxAAD returns canonical length-prefixed associated data binding the encrypted payload
// unambiguously to its exact envelope metadata (eliminates delimiter collision across fields).
func BboxAAD(office, senderPub, recipientPub, dealID, kind string) []byte {
	return core.Concat(
		[]byte("nektar/bbox-e2e/v2"),
		core.Field([]byte(office)),
		core.Field([]byte(senderPub)),
		core.Field([]byte(recipientPub)),
		core.Field([]byte(dealID)),
		core.Field([]byte(kind)),
	)
}

// NormalizeBboxOffice normalizes a configured office string into Lightweb's strict `<name>_<10letters>`
// BRC-87 office grammar (`boxrec.CheckOffice`). Already-compliant office identifiers are returned unchanged;
// new offices at creation should call NewBboxOffice.
func NormalizeBboxOffice(office string) string {
	s := strings.ToLower(strings.TrimSpace(office))
	if s != "" && boxrec.CheckOffice(s) == nil && CheckBRC87Topic(boxrec.TopicPrefix+s) == nil {
		return s
	}
	prefix := SanitizeBRC87Label(s, "nektar", boxrec.MaxOfficeName)
	sfx := deterministicLetters10("bbox:" + s)
	cand := prefix + "_" + sfx
	if boxrec.CheckOffice(cand) == nil {
		return cand
	}
	return "nektar_" + sfx
}

// NormalizeBboxBox normalizes a message kind into a valid `boxrec.CheckBox` box name.
func NormalizeBboxBox(box string) string {
	s := strings.ToLower(strings.TrimSpace(box))
	if s == "" {
		return "market"
	}
	if boxrec.CheckBox(s) == nil {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s) && b.Len() < boxrec.MaxBox; i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			b.WriteByte(c)
		}
	}
	out := strings.Trim(b.String(), "-_")
	if out == "" || boxrec.CheckBox(out) != nil {
		return "market"
	}
	return out
}

// SealNativeBboxEnvelope seals plaintext into a canonical Lightweb BRC-169 + BRC-78 `boxrec.Envelope`
// (signed under `[1, "bbox message"]` key `"signature"`, encrypted under `[2, "message encryption"]`,
// and validated via `boxrec.CheckContent` + `env.Encode()`).
//
//nolint:revive // exported API signature
func SealNativeBboxEnvelope(
	ctx context.Context,
	w boxrec.Sealer,
	office, box, fromPubHex, toPubHex string,
	aad, plaintext []byte,
	created, expires uint64,
) (*boxrec.Envelope, []byte, error) {
	return SealNativeBboxEnvelopeWithRelaySecret(ctx, w, office, box, fromPubHex, toPubHex, aad, plaintext, "", created, expires)
}

// SealNativeBboxEnvelopeWithRelaySecret seals plaintext plus an optional 64-hex NektarRelayBounty
// delivery secret (`nektarRelay`) into a canonical Lightweb BRC-169 + BRC-78 `boxrec.Envelope`.
//
//nolint:revive // exported API signature
func SealNativeBboxEnvelopeWithRelaySecret(
	ctx context.Context,
	w boxrec.Sealer,
	office, box, fromPubHex, toPubHex string,
	aad, plaintext []byte,
	relaySecretHex string,
	created, expires uint64,
) (*boxrec.Envelope, []byte, error) {
	if w == nil {
		return nil, nil, errors.New("bbox native: sealer wallet required")
	}
	_, fromBytes, err := core.ParseStrictCompressedPubKey(fromPubHex)
	if err != nil {
		return nil, nil, fmt.Errorf("bbox native: invalid sender pubkey: %w", err)
	}
	_, toBytes, err := core.ParseStrictCompressedPubKey(toPubHex)
	if err != nil {
		return nil, nil, fmt.Errorf("bbox native: invalid recipient pubkey: %w", err)
	}
	if created == 0 {
		created = 1
	}
	if expires != 0 && expires <= created {
		expires = created + 3600
	}

	wrapped, err := json.Marshal(nativeBboxPlainPayload{
		AADHex:     hex.EncodeToString(aad),
		PayloadB64: base64.StdEncoding.EncodeToString(plaintext),
	})
	if err != nil {
		return nil, nil, err
	}
	plainDoc := &boxrec.Object{}
	plainDoc.Set(boxrec.PlainBody, string(wrapped))
	SetPlaintextRelaySecret(plainDoc, relaySecretHex)
	canonPlain, err := boxrec.EncodePlaintext(plainDoc)
	if err != nil {
		return nil, nil, fmt.Errorf("bbox native: encode plaintext: %w", err)
	}

	contentJSON, err := boxrec.SealEnvelope(ctx, w, Originator, fromBytes, toBytes, canonPlain, created)
	if err != nil {
		return nil, nil, fmt.Errorf("bbox native: seal BRC-169 envelope: %w", err)
	}
	if len(contentJSON) > boxrec.MaxContent {
		return nil, nil, boxrec.ErrTooLarge
	}
	env := &boxrec.Envelope{
		Office:  NormalizeBboxOffice(office),
		To:      toBytes,
		Box:     NormalizeBboxBox(box),
		From:    fromBytes,
		Created: created,
		Expires: expires,
		Content: contentJSON,
	}
	if _, err := boxrec.CheckContent(env); err != nil {
		return nil, nil, fmt.Errorf("bbox native: check sealed content: %w", err)
	}
	envCBOR, err := env.Encode()
	if err != nil {
		return nil, nil, err
	}
	return env, envCBOR, nil
}

// OpenNativeBboxContent verifies a Lightweb BRC-169 + BRC-78 `boxrec` content JSON payload via
// `boxrec.CheckContent`, decrypts it via `boxrec.Open`, validates canonical `boxrec.ParsePlaintext`,
// and verifies the exact length-framed AAD binding.
//
//nolint:revive // exported API signature
func OpenNativeBboxContent(
	ctx context.Context,
	w boxrec.Decrypter,
	office, box, fromPubHex, toPubHex string,
	created, expires uint64,
	aad, contentJSON []byte,
) ([]byte, error) {
	plain, _, _, err := OpenNativeBboxContentWithRelaySecret(ctx, w, office, box, fromPubHex, toPubHex, created, expires, aad, contentJSON)
	return plain, err
}

// OpenNativeBboxContentWithRelaySecret verifies and decrypts a Lightweb BRC-169 + BRC-78 `boxrec`
// payload and also extracts any optional 32-byte `nektarRelay` delivery secret.
//
//nolint:revive // exported API signature
func OpenNativeBboxContentWithRelaySecret(
	ctx context.Context,
	w boxrec.Decrypter,
	office, box, fromPubHex, toPubHex string,
	created, expires uint64,
	aad, contentJSON []byte,
) ([]byte, [32]byte, bool, error) {
	var zero [32]byte
	if w == nil {
		return nil, zero, false, errors.New("bbox native: decrypter wallet required")
	}
	_, fromBytes, err := core.ParseStrictCompressedPubKey(fromPubHex)
	if err != nil {
		return nil, zero, false, err
	}
	_, toBytes, err := core.ParseStrictCompressedPubKey(toPubHex)
	if err != nil {
		return nil, zero, false, err
	}
	if created == 0 {
		created = 1
	}
	env := &boxrec.Envelope{
		Office:  NormalizeBboxOffice(office),
		To:      toBytes,
		Box:     NormalizeBboxBox(box),
		From:    fromBytes,
		Created: created,
		Expires: expires,
		Content: contentJSON,
	}
	if err := env.Validate(); err != nil {
		return nil, zero, false, err
	}
	checked, err := boxrec.CheckContent(env)
	if err != nil {
		return nil, zero, false, err
	}
	canonPlain, err := boxrec.Open(ctx, w, Originator, checked, fromBytes)
	if err != nil {
		return nil, zero, false, err
	}
	pt, err := boxrec.ParsePlaintext(canonPlain)
	if err != nil {
		return nil, zero, false, err
	}
	if pt.Body == nil {
		return nil, zero, false, errors.New("bbox native: missing plaintext body")
	}
	var wrapped nativeBboxPlainPayload
	if err := json.Unmarshal([]byte(*pt.Body), &wrapped); err != nil {
		return nil, zero, false, fmt.Errorf("bbox native: decode wrapped payload: %w", err)
	}
	gotAAD, err := hex.DecodeString(wrapped.AADHex)
	if err != nil || !bytes.Equal(gotAAD, aad) {
		return nil, zero, false, errors.New("bbox native: AAD binding mismatch")
	}
	dec, err := base64.StdEncoding.DecodeString(wrapped.PayloadB64)
	if err != nil {
		return nil, zero, false, err
	}
	sec, hasSec := ExtractPlaintextRelaySecret(pt)
	return dec, sec, hasSec, nil
}

// TxIDToHashByteOrder converts a 64-hex display txid into 32-byte internal hash byte order
// (reversed display bytes), as required by LightBSV commitments (boxrec.Receipt.Acks, blogs, bfinger).
func TxIDToHashByteOrder(txidHex string) ([32]byte, error) {
	var out [32]byte
	raw, err := hex.DecodeString(strings.TrimSpace(txidHex))
	if err != nil || len(raw) != 32 {
		return out, fmt.Errorf("bbox native: invalid 64-hex txid %q", txidHex)
	}
	for i := range 32 {
		out[i] = raw[31-i]
	}
	return out, nil
}

// EncodeNativeBboxReceipt encodes a canonical LightBSV `boxrec.Receipt` (`bbr\x01`) acknowledging
// 1..64 envelope carrier txids (sorted in ascending hash byte order) so `ls_bbox` retires them across hosts.
func EncodeNativeBboxReceipt(office, byPubHex string, envelopeTxIDs []string, created uint64) ([]byte, error) {
	_, byBytes, err := core.ParseStrictCompressedPubKey(byPubHex)
	if err != nil {
		return nil, fmt.Errorf("bbox receipt: invalid recipient pubkey: %w", err)
	}
	seen := make(map[[32]byte]struct{}, len(envelopeTxIDs))
	acks := make([][32]byte, 0, min(len(envelopeTxIDs), boxrec.MaxAcks))
	for _, id := range envelopeTxIDs {
		c, cErr := TxIDToHashByteOrder(id)
		if cErr != nil {
			return nil, cErr
		}
		if _, dup := seen[c]; dup {
			continue
		}
		seen[c] = struct{}{}
		acks = append(acks, c)
		if len(acks) >= boxrec.MaxAcks {
			break
		}
	}
	if len(acks) == 0 {
		return nil, boxrec.ErrAcks
	}
	slices.SortFunc(acks, func(a, b [32]byte) int {
		return bytes.Compare(a[:], b[:])
	})
	if created == 0 {
		created = 1
	}
	rec := &boxrec.Receipt{
		Office:  NormalizeBboxOffice(office),
		By:      byBytes,
		Acks:    acks,
		Created: created,
	}
	return rec.Encode()
}

// MintNativeBboxReceipt mints an unmineable LightBSV receipt carrier (`bbr\x01`) spending `(fundTx, vout)`.
func MintNativeBboxReceipt(
	ctx context.Context,
	w sdkwallet.Interface,
	office, byPubHex string,
	envelopeTxIDs []string,
	created uint64,
	fundTx *transaction.Transaction,
	vout uint32,
) ([]byte, string, error) {
	receiptCBOR, err := EncodeNativeBboxReceipt(office, byPubHex, envelopeTxIDs, created)
	if err != nil {
		return nil, "", err
	}
	carrierTx, err := carrier.Mint(ctx, w, Originator, boxrec.Params(), receiptCBOR, fundTx, vout)
	if err != nil {
		return nil, "", fmt.Errorf("bbox receipt carrier.Mint: %w", err)
	}
	if len(carrierTx.Inputs) > 0 && carrierTx.Inputs[0].SourceTransaction == nil {
		carrierTx.Inputs[0].SourceTransaction = fundTx
	}
	beef, err := carrierTx.AtomicBEEF(false)
	if err != nil {
		return nil, "", err
	}
	return beef, carrierTx.TxID().String(), nil
}

