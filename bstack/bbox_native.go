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
	"unicode/utf8"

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

// Bbox extension member names carried directly inside canonical `boxrec.Plaintext` (`boxrec.Plaintext.Extension`).
const (
	BboxBoxCallExt   = "nektarBox"
	BboxBoxResultExt = "nektarBoxResult"
	// BboxPaymentMinTTLSeconds satisfies `boxrec.PaymentMinLife` (7200s) + `boxrec.PaymentMargin` (3600s) + clock margin.
	BboxPaymentMinTTLSeconds = boxrec.PaymentMinLife + boxrec.PaymentMargin + 3600
)

// BboxPaymentSpec describes the BRC-29 payment packed into `boxrec.PlainPayment`.
type BboxPaymentSpec struct {
	AtomicBEEF       []byte
	DerivationPrefix string
	OutputIndex      uint32
	DerivationSuffix string
	Satoshis         uint64
}

// BboxBoxCallSpec is the NAT WASM Box invocation payload carried in `boxrec.Plaintext.Extension("nektarBox")`.
type BboxBoxCallSpec struct {
	CallID      string
	BoxName     string
	Version     string
	CommitHash  string
	Input       []byte
	ReplyOffice    string
	ReplyToPub     string
	RelaySecretHex string
}

// BboxBoxResultSpec is the NAT WASM Box execution response carried in `boxrec.Plaintext.Extension("nektarBoxResult")`.
type BboxBoxResultSpec struct {
	CallID         string
	OK             bool
	BoxName        string
	Version        string
	CommitHash     string
	PaymentTxID    string
	PaidSats       uint64
	Output         string
	ReceiptToken   string
	ElapsedMs      int64
	Error          string
	RelaySecretHex string
}

// SealNativeBboxBoxCall seals a NAT WASM Box call directly into `boxrec.PlainPayment` +
// `boxrec.Plaintext.Extension("nektarBox")` (zero double-base64 JSON wrapper) so the Seller
// verifies SPV & internalizes BRC-29 sats via `bbox/reader.Open` + `Message.Internalize`.
func SealNativeBboxBoxCall(
	ctx context.Context,
	w boxrec.Sealer,
	office, fromPubHex, toPubHex string,
	call BboxBoxCallSpec,
	pay BboxPaymentSpec,
	created, expires uint64,
) (*boxrec.Envelope, []byte, error) {
	if w == nil {
		return nil, nil, errors.New("bbox box_call: sealer wallet required")
	}
	_, fromBytes, err := core.ParseStrictCompressedPubKey(fromPubHex)
	if err != nil {
		return nil, nil, fmt.Errorf("bbox box_call: invalid sender pubkey: %w", err)
	}
	_, toBytes, err := core.ParseStrictCompressedPubKey(toPubHex)
	if err != nil {
		return nil, nil, fmt.Errorf("bbox box_call: invalid recipient pubkey: %w", err)
	}
	if created == 0 {
		created = 1
	}
	if expires < created+BboxPaymentMinTTLSeconds {
		expires = created + BboxPaymentMinTTLSeconds
	}
	if len(pay.AtomicBEEF) == 0 || pay.Satoshis == 0 || pay.DerivationPrefix == "" || pay.DerivationSuffix == "" {
		return nil, nil, errors.New("bbox box_call: complete BRC-29 payment spec required")
	}

	outObj := &boxrec.Object{}
	outObj.Set("outputIndex", boxrec.Int(pay.OutputIndex))
	outObj.Set("derivationSuffix", pay.DerivationSuffix)
	outObj.Set("satoshis", boxrec.Int(pay.Satoshis))

	payObj := &boxrec.Object{}
	payObj.Set("beef", base64.StdEncoding.EncodeToString(pay.AtomicBEEF))
	payObj.Set("derivationPrefix", pay.DerivationPrefix)
	payObj.Set("outputs", []any{outObj})

	extObj := &boxrec.Object{}
	extObj.Set("callId", call.CallID)
	extObj.Set("box", call.BoxName)
	if call.Version != "" {
		extObj.Set("version", call.Version)
	}
	if call.CommitHash != "" {
		extObj.Set("commitHash", call.CommitHash)
	}
	if utf8.Valid(call.Input) {
		extObj.Set("input", string(call.Input))
	} else {
		extObj.Set("inputB64", base64.StdEncoding.EncodeToString(call.Input))
	}
	if call.ReplyOffice != "" {
		extObj.Set("replyOffice", call.ReplyOffice)
	}
	if call.ReplyToPub != "" {
		extObj.Set("replyToPub", strings.ToLower(strings.TrimSpace(call.ReplyToPub)))
	}

	doc := &boxrec.Object{}
	doc.Set(boxrec.PlainPayment, payObj)
	doc.Set(BboxBoxCallExt, extObj)
	SetPlaintextRelaySecret(doc, call.RelaySecretHex)
	canonPlain, err := boxrec.EncodePlaintext(doc)
	if err != nil {
		return nil, nil, fmt.Errorf("bbox box_call: encode plaintext: %w", err)
	}
	return sealCanonicalBboxDoc(ctx, w, office, "box_call", fromBytes, toBytes, canonPlain, created, expires)
}

// ParseBboxBoxCallExtension extracts a `BboxBoxCallSpec` from `pt.Extension("nektarBox")`.
func ParseBboxBoxCallExtension(pt *boxrec.Plaintext) (BboxBoxCallSpec, error) {
	if pt == nil {
		return BboxBoxCallSpec{}, errors.New("bbox box_call: nil plaintext")
	}
	ext, ok := pt.Extension(BboxBoxCallExt)
	if !ok || ext == nil {
		return BboxBoxCallSpec{}, errors.New("bbox box_call: missing nektarBox extension")
	}
	strField := func(k string) string {
		if v, exists := ext.Get(k); exists {
			if s, sOK := v.(string); sOK {
				return s
			}
		}
		return ""
	}
	spec := BboxBoxCallSpec{
		CallID:      strings.TrimSpace(strField("callId")),
		BoxName:     strings.TrimSpace(strField("box")),
		Version:     strings.TrimSpace(strField("version")),
		CommitHash:  strings.TrimSpace(strField("commitHash")),
		ReplyOffice: strings.TrimSpace(strField("replyOffice")),
		ReplyToPub:  strings.ToLower(strings.TrimSpace(strField("replyToPub"))),
	}
	if spec.CallID == "" || spec.BoxName == "" {
		return BboxBoxCallSpec{}, errors.New("bbox box_call: missing callId or box name")
	}
	if rawIn, exists := ext.Get("input"); exists {
		if s, sOK := rawIn.(string); sOK {
			spec.Input = []byte(s)
		}
	} else if b64In := strField("inputB64"); b64In != "" {
		dec, err := base64.StdEncoding.DecodeString(b64In)
		if err != nil {
			return BboxBoxCallSpec{}, fmt.Errorf("bbox box_call: invalid inputB64: %w", err)
		}
		spec.Input = dec
	}
	if sec, ok := ExtractPlaintextRelaySecret(pt); ok {
		spec.RelaySecretHex = hex.EncodeToString(sec[:])
	}
	return spec, nil
}

// SealNativeBboxBoxResult seals a NAT WASM Box execution result into `boxrec.Plaintext.Extension("nektarBoxResult")`.
func SealNativeBboxBoxResult(
	ctx context.Context,
	w boxrec.Sealer,
	office, fromPubHex, toPubHex string,
	res BboxBoxResultSpec,
	created, expires uint64,
) (*boxrec.Envelope, []byte, error) {
	if w == nil {
		return nil, nil, errors.New("bbox box_result: sealer wallet required")
	}
	_, fromBytes, err := core.ParseStrictCompressedPubKey(fromPubHex)
	if err != nil {
		return nil, nil, fmt.Errorf("bbox box_result: invalid sender pubkey: %w", err)
	}
	_, toBytes, err := core.ParseStrictCompressedPubKey(toPubHex)
	if err != nil {
		return nil, nil, fmt.Errorf("bbox box_result: invalid recipient pubkey: %w", err)
	}
	if created == 0 {
		created = 1
	}
	if expires <= created {
		expires = created + 3600
	}
	extObj := &boxrec.Object{}
	extObj.Set("callId", res.CallID)
	extObj.Set("ok", res.OK)
	extObj.Set("box", res.BoxName)
	if res.Version != "" {
		extObj.Set("version", res.Version)
	}
	if res.CommitHash != "" {
		extObj.Set("commitHash", res.CommitHash)
	}
	if res.PaymentTxID != "" {
		extObj.Set("paymentTxid", res.PaymentTxID)
	}
	if res.PaidSats > 0 {
		extObj.Set("paidSats", boxrec.Int(res.PaidSats))
	}
	if res.Output != "" {
		extObj.Set("output", res.Output)
	}
	if res.ReceiptToken != "" {
		extObj.Set("receiptToken", res.ReceiptToken)
	}
	if res.ElapsedMs > 0 {
		extObj.Set("elapsedMs", boxrec.Int(res.ElapsedMs))
	}
	if res.Error != "" {
		extObj.Set("error", res.Error)
	}

	doc := &boxrec.Object{}
	doc.Set(BboxBoxResultExt, extObj)
	SetPlaintextRelaySecret(doc, res.RelaySecretHex)
	canonPlain, err := boxrec.EncodePlaintext(doc)
	if err != nil {
		return nil, nil, fmt.Errorf("bbox box_result: encode plaintext: %w", err)
	}
	return sealCanonicalBboxDoc(ctx, w, office, "box_result", fromBytes, toBytes, canonPlain, created, expires)
}

// ParseBboxBoxResultExtension extracts a `BboxBoxResultSpec` from `pt.Extension("nektarBoxResult")`.
func ParseBboxBoxResultExtension(pt *boxrec.Plaintext) (BboxBoxResultSpec, error) {
	if pt == nil {
		return BboxBoxResultSpec{}, errors.New("bbox box_result: nil plaintext")
	}
	ext, ok := pt.Extension(BboxBoxResultExt)
	if !ok || ext == nil {
		return BboxBoxResultSpec{}, errors.New("bbox box_result: missing nektarBoxResult extension")
	}
	strField := func(k string) string {
		if v, exists := ext.Get(k); exists {
			if s, sOK := v.(string); sOK {
				return s
			}
		}
		return ""
	}
	intField := func(k string) int64 {
		if v, exists := ext.Get(k); exists {
			if n, nOK := v.(boxrec.Int); nOK {
				return int64(n)
			}
		}
		return 0
	}
	var okVal bool
	if v, exists := ext.Get("ok"); exists {
		okVal, _ = v.(bool)
	}
	spec := BboxBoxResultSpec{
		CallID:       strings.TrimSpace(strField("callId")),
		OK:           okVal,
		BoxName:      strings.TrimSpace(strField("box")),
		Version:      strings.TrimSpace(strField("version")),
		CommitHash:   strings.TrimSpace(strField("commitHash")),
		PaymentTxID:  strings.TrimSpace(strField("paymentTxid")),
		PaidSats:     uint64(max(intField("paidSats"), 0)),
		Output:       strField("output"),
		ReceiptToken: strings.TrimSpace(strField("receiptToken")),
		ElapsedMs:    intField("elapsedMs"),
		Error:        strField("error"),
	}
	if spec.CallID == "" {
		return BboxBoxResultSpec{}, errors.New("bbox box_result: missing callId")
	}
	if sec, ok := ExtractPlaintextRelaySecret(pt); ok {
		spec.RelaySecretHex = hex.EncodeToString(sec[:])
	}
	return spec, nil
}

func sealCanonicalBboxDoc(
	ctx context.Context,
	w boxrec.Sealer,
	office, box string,
	fromBytes, toBytes, canonPlain []byte,
	created, expires uint64,
) (*boxrec.Envelope, []byte, error) {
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
