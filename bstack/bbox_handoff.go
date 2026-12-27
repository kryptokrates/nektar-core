package bstack

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	authhttp "github.com/bsv-blockchain/go-sdk/auth/clients/authhttp"
	"github.com/lightwebinc/bcommon/boxrec"
	"github.com/lightwebinc/bcommon/guard"

	"github.com/kryptokrates/nektar-core/protocol"
)

const (
	// BboxHandoffSchema identifies Nektar's Mode-1 1:1 bbox E2E MemoryPacket / KeyRing handoff payload.
	BboxHandoffSchema = "nektar-bbox-handoff/v1"
	// BboxHandoffAADDealTag binds inbox-discoverable handoff envelopes without out-of-band deal IDs.
	BboxHandoffAADDealTag = "nektar-handoff-v1"
	// BboxBoxHandoff is the canonical bbox box name (`boxrec.CheckBox` valid) for 1:1 MemoryPacket handoffs.
	BboxBoxHandoff = "handoff"
	// BboxBoxKeyRing is the canonical bbox box name for 4 KB SchemeGGM KeyRing licenses.
	BboxBoxKeyRing = "keyring"

	// BboxHandoffKindMemoryPacket delivers a signed `nektar-memory-packet` JSON bundle.
	BboxHandoffKindMemoryPacket = "memory_packet"
	// BboxHandoffKindKeyRing delivers a `krtransport` sealed `KeyRing` license.
	BboxHandoffKindKeyRing = "keyring"
	// BboxHandoffKindCODOrder delivers a buyer request + unbroadcast BRC-29 payment-in-envelope.
	BboxHandoffKindCODOrder = "cod_order"
)

// BboxHandoffPayload is sealed inside a canonical LightBSV `bcommon/boxrec.Envelope` (BRC-169 + BRC-78)
// for 1-command `MemoryPacket` and `KeyRing` handoffs (free or C.O.D. payment-in-envelope).
type BboxHandoffPayload struct {
	Schema            string          `json:"schema"`
	HandoffID         string          `json:"handoffId"`
	Kind              string          `json:"kind"` // memory_packet | keyring | cod_order
	Space             string          `json:"space,omitempty"`
	Title             string          `json:"title,omitempty"`
	SenderHandle      string          `json:"senderHandle,omitempty"`
	PriceSats         uint64          `json:"priceSats,omitempty"`
	PacketBase64      string          `json:"packetBase64,omitempty"`
	PacketGzipB64     string          `json:"packetGzipB64,omitempty"`
	KeyRingEnvelope   json.RawMessage `json:"keyRingEnvelope,omitempty"`
	PaymentTxID       string          `json:"paymentTxid,omitempty"`
	PaymentSaltHex    string          `json:"paymentSaltHex,omitempty"`
	PaymentCommitment string          `json:"paymentCommitment,omitempty"`
	CreatedAt         int64           `json:"createdAt"`
}

// SealBboxHandoffInput configures `SealBboxHandoffEnvelope`.
type SealBboxHandoffInput struct {
	Office          string
	Box             string
	FromPub         string
	ToPub           string
	SenderHandle    string
	Kind            string
	Space           string
	Title           string
	PriceSats       uint64
	PacketBytes     []byte
	KeyRingEnvelope json.RawMessage
	Pay             *BboxPaymentSpec
	PaymentTxID     string
	PaymentSalt     []byte
	Created         uint64
	Expires         uint64
}

// OpenedBboxHandoff holds the verified, decrypted result of opening an incoming `box="handoff"` / `box="keyring"` envelope.
type OpenedBboxHandoff struct {
	EnvCommitHex string              `json:"envCommitHex"`
	Office       string              `json:"office"`
	Box          string              `json:"box"`
	FromPubHex   string              `json:"fromPubHex"`
	ToPubHex     string              `json:"toPubHex"`
	Created      uint64              `json:"created"`
	Expires      uint64              `json:"expires"`
	Payload      *BboxHandoffPayload `json:"payload"`
	PacketBytes  []byte              `json:"-"`
	PaidSats     uint64              `json:"paidSats,omitempty"`
	PaymentTxID  string              `json:"paymentTxid,omitempty"`
	Payment      *BboxPaymentSpec    `json:"-"`
}

// ComputeBboxPaymentCommitment computes the exact blinded `arXiv:2506.13246v1` §16 payment commitment
// (`SHA256("nektar:pay-commit\x00" || lower(txid) || "\x00" || salt32)`), matching `memrepo.EncodePaymentCommitment`.
func ComputeBboxPaymentCommitment(paymentTxID string, salt []byte) (commitmentHex, saltHex string, err error) {
	clean := strings.ToLower(strings.TrimSpace(paymentTxID))
	if clean == "" {
		return "", "", nil
	}
	rawTx, dErr := hex.DecodeString(clean)
	if dErr != nil || len(rawTx) != 32 {
		return "", "", fmt.Errorf("bbox handoff: invalid 64-hex payment txid %q", paymentTxID)
	}
	effSalt := salt
	if len(effSalt) == 0 {
		var rnd [32]byte
		if _, rErr := rand.Read(rnd[:]); rErr != nil {
			return "", "", rErr
		}
		effSalt = rnd[:]
	}
	h := sha256.New()
	_, _ = h.Write([]byte("nektar:pay-commit"))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(clean))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(effSalt)
	return hex.EncodeToString(h.Sum(nil)), hex.EncodeToString(effSalt), nil
}

// SealBboxHandoffEnvelope seals a `MemoryPacket`, `KeyRing`, or C.O.D. order into a canonical
// `bcommon/boxrec.Envelope` (cross-platform, zero Unix-only `bbox/send` dependency), automatically
// deriving `PaymentCommitment` whenever an unbroadcast `BboxPaymentSpec` or `PaymentTxID` is attached.
func SealBboxHandoffEnvelope(
	ctx context.Context,
	w boxrec.Sealer,
	in SealBboxHandoffInput,
) (*boxrec.Envelope, []byte, *BboxHandoffPayload, error) {
	kind := strings.TrimSpace(in.Kind)
	if kind == "" {
		if len(in.KeyRingEnvelope) > 0 && len(in.PacketBytes) == 0 {
			kind = BboxHandoffKindKeyRing
		} else {
			kind = BboxHandoffKindMemoryPacket
		}
	}
	boxName := strings.TrimSpace(in.Box)
	if boxName == "" {
		if kind == BboxHandoffKindKeyRing {
			boxName = BboxBoxKeyRing
		} else {
			boxName = BboxBoxHandoff
		}
	}
	normOffice := NormalizeBboxOffice(in.Office)
	normBox := NormalizeBboxBox(boxName)

	payTxID := strings.ToLower(strings.TrimSpace(in.PaymentTxID))
	if in.Pay != nil && len(in.Pay.AtomicBEEF) > 0 && payTxID == "" {
		_, tx, _, pErr := guard.ParseBEEF(in.Pay.AtomicBEEF, guard.DefaultBound)
		if pErr != nil || tx == nil {
			return nil, nil, nil, fmt.Errorf("bbox handoff: parse payment AtomicBEEF: %w", pErr)
		}
		payTxID = tx.TxID().String()
	}
	commitHex, saltHex, cErr := ComputeBboxPaymentCommitment(payTxID, in.PaymentSalt)
	if cErr != nil {
		return nil, nil, nil, cErr
	}

	created := in.Created
	if created == 0 {
		created = uint64(max(time.Now().Unix(), 1)) // #nosec G115 -- unix seconds > 0
	}
	var idEntropy [8]byte
	_, _ = rand.Read(idEntropy[:])
	payload := &BboxHandoffPayload{
		Schema:            BboxHandoffSchema,
		HandoffID:         "hof-" + hex.EncodeToString(idEntropy[:]),
		Kind:              kind,
		Space:             strings.TrimSpace(in.Space),
		Title:             strings.TrimSpace(in.Title),
		SenderHandle:      strings.TrimSpace(in.SenderHandle),
		PriceSats:         in.PriceSats,
		KeyRingEnvelope:   in.KeyRingEnvelope,
		PaymentTxID:       payTxID,
		PaymentSaltHex:    saltHex,
		PaymentCommitment: commitHex,
		CreatedAt:         int64(created), // #nosec G115 -- bounded unix timestamp
	}
	if len(in.PacketBytes) > 0 {
		gz, gzErr := gzipCompressBytes(in.PacketBytes)
		if gzErr != nil {
			return nil, nil, nil, gzErr
		}
		payload.PacketGzipB64 = base64.StdEncoding.EncodeToString(gz)
	}
	rawPayload, err := json.Marshal(payload)
	if err != nil {
		return nil, nil, nil, err
	}
	fromLow := strings.ToLower(strings.TrimSpace(in.FromPub))
	toLow := strings.ToLower(strings.TrimSpace(in.ToPub))
	aad := BboxAAD(normOffice, fromLow, toLow, BboxHandoffAADDealTag, normBox)
	env, envCBOR, err := SealNativeBboxPaidEnvelope(ctx, w, SealBboxPaidEnvelopeInput{
		Office:    normOffice,
		Box:       normBox,
		FromPub:   fromLow,
		ToPub:     toLow,
		AAD:       aad,
		Plaintext: rawPayload,
		Pay:       in.Pay,
		Created:   created,
		Expires:   in.Expires,
	})
	if err != nil {
		return nil, nil, nil, err
	}
	return env, envCBOR, payload, nil
}

// BboxHandoffDecrypter is satisfied by any BRC-100 wallet capable of opening `bcommon/boxrec` envelopes.
type BboxHandoffDecrypter = boxrec.Decrypter

// OpenBboxHandoffEnvelope verifies BRC-169 sender authenticity, decrypts BRC-78 ciphertext, checks
// length-framed AAD, decodes `BboxHandoffPayload`, and extracts any embedded unbroadcast BRC-29 payment.
func OpenBboxHandoffEnvelope(
	ctx context.Context,
	w boxrec.Decrypter,
	envCBOR []byte,
) (*OpenedBboxHandoff, error) {
	if w == nil {
		return nil, errors.New("bbox handoff: decrypter wallet required")
	}
	env, err := boxrec.DecodeEnvelope(envCBOR)
	if err != nil {
		return nil, fmt.Errorf("bbox handoff: decode envelope: %w", err)
	}
	if err := env.Validate(); err != nil {
		return nil, fmt.Errorf("bbox handoff: validate envelope: %w", err)
	}
	checked, err := boxrec.CheckContent(env)
	if err != nil {
		return nil, fmt.Errorf("bbox handoff: verify BRC-169 content: %w", err)
	}
	canonPlain, err := boxrec.Open(ctx, w, Originator, checked, env.From)
	if err != nil {
		return nil, fmt.Errorf("bbox handoff: decrypt envelope: %w", err)
	}
	pt, err := boxrec.ParsePlaintext(canonPlain)
	if err != nil {
		return nil, fmt.Errorf("bbox handoff: parse plaintext: %w", err)
	}
	if pt.Body == nil {
		return nil, errors.New("bbox handoff: missing plaintext body")
	}

	fromHex := strings.ToLower(hex.EncodeToString(env.From))
	toHex := strings.ToLower(hex.EncodeToString(env.To))
	var wrapped nativeBboxPlainPayload
	if err := json.Unmarshal([]byte(*pt.Body), &wrapped); err != nil {
		return nil, fmt.Errorf("bbox handoff: decode wrapped body: %w", err)
	}
	wantAAD := BboxAAD(env.Office, fromHex, toHex, BboxHandoffAADDealTag, env.Box)
	gotAAD, err := hex.DecodeString(wrapped.AADHex)
	if err != nil || !bytes.Equal(gotAAD, wantAAD) {
		return nil, errors.New("bbox handoff: AAD binding mismatch")
	}
	bodyBytes, err := base64.StdEncoding.DecodeString(wrapped.PayloadB64)
	if err != nil {
		return nil, err
	}
	var payload BboxHandoffPayload
	if err := json.Unmarshal(bodyBytes, &payload); err != nil {
		return nil, fmt.Errorf("bbox handoff: decode payload: %w", err)
	}
	if payload.Schema != BboxHandoffSchema {
		return nil, fmt.Errorf("bbox handoff: unsupported schema %q", payload.Schema)
	}
	var pktBytes []byte
	switch {
	case payload.PacketGzipB64 != "":
		gzBytes, dErr := base64.StdEncoding.DecodeString(payload.PacketGzipB64)
		if dErr != nil {
			return nil, fmt.Errorf("bbox handoff: decode packetGzipB64: %w", dErr)
		}
		pktBytes, err = gzipDecompressBounded(gzBytes, 8<<20)
		if err != nil {
			return nil, fmt.Errorf("bbox handoff: decompress packetGzipB64: %w", err)
		}
	case payload.PacketBase64 != "":
		pktBytes, err = base64.StdEncoding.DecodeString(payload.PacketBase64)
		if err != nil {
			return nil, fmt.Errorf("bbox handoff: decode packetBase64: %w", err)
		}
	}

	commit := sha256.Sum256(envCBOR)
	out := &OpenedBboxHandoff{
		EnvCommitHex: hex.EncodeToString(commit[:]),
		Office:       env.Office,
		Box:          env.Box,
		FromPubHex:   fromHex,
		ToPubHex:     toHex,
		Created:      env.Created,
		Expires:      env.Expires,
		Payload:      &payload,
		PacketBytes:  pktBytes,
	}
	if pt.Payment != nil {
		if err := extractPlaintextPayment(pt.Payment, out); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func gzipCompressBytes(src []byte) ([]byte, error) {
	var buf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	if _, err := zw.Write(src); err != nil {
		_ = zw.Close()
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func gzipDecompressBounded(src []byte, maxBytes int64) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(src))
	if err != nil {
		return nil, err
	}
	defer func() { _ = zr.Close() }()
	out, err := io.ReadAll(io.LimitReader(zr, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(out)) > maxBytes {
		return nil, errors.New("decompressed payload exceeds safety bound")
	}
	return out, nil
}

func extractPlaintextPayment(pay *boxrec.Payment, out *OpenedBboxHandoff) error {
	_, tx, _, err := guard.ParseBEEF(pay.BEEF, guard.DefaultBound)
	if err != nil || tx == nil {
		return fmt.Errorf("bbox handoff: invalid embedded payment BEEF: %w", err)
	}
	var total uint64
	for _, o := range pay.Outputs {
		if int(o.OutputIndex) >= len(tx.Outputs) || tx.Outputs[o.OutputIndex].Satoshis < o.Satoshis {
			return errors.New("bbox handoff: payment output index or satoshis mismatch")
		}
		total += o.Satoshis
	}
	out.PaidSats = total
	out.PaymentTxID = tx.TxID().String()
	out.Payment = &BboxPaymentSpec{
		AtomicBEEF:       pay.BEEF,
		DerivationPrefix: pay.DerivationPrefix,
		Outputs:          pay.Outputs,
	}
	if out.Payload.PaymentTxID != "" && !strings.EqualFold(out.Payload.PaymentTxID, out.PaymentTxID) {
		return errors.New("bbox handoff: payload paymentTxid mismatch with embedded BEEF")
	}
	return nil
}

// SubmitBboxFastlaneEnvelope delivers a sealed `boxrec.Envelope` CBOR to an Overlay Hub's `/v1/bbox/fastlane`
// over mutual BRC-104 auth (`authhttp.AuthFetch`), solving any free-Hub stateless PoW challenge automatically.
func SubmitBboxFastlaneEnvelope(
	ctx context.Context,
	af *authhttp.AuthFetch,
	hubURL, office string,
	envCBOR []byte,
	extraHeaders map[string]string,
) (string, error) {
	if af == nil {
		return "", errors.New("bbox handoff: BRC-104 auth client required")
	}
	targetURL := strings.TrimRight(strings.TrimSpace(hubURL), "/") + "/v1/bbox/fastlane"
	normOffice := NormalizeBboxOffice(office)
	envB64 := base64.StdEncoding.EncodeToString(envCBOR)

	status, hdrs, rawResp, err := postFastlaneJSON(ctx, af, targetURL, map[string]any{
		"office":     normOffice,
		"envCborB64": envB64,
	}, extraHeaders)
	if err != nil {
		return "", err
	}
	if status == http.StatusTooManyRequests {
		status, rawResp, err = retryFastlaneWithPoW(ctx, af, fastlaneRetryInput{
			targetURL: targetURL, normOffice: normOffice, envB64: envB64,
			hdrs: hdrs, rawResp: rawResp, extraHeaders: extraHeaders,
		})
		if err != nil {
			return "", err
		}
	}
	if status != http.StatusCreated && status != http.StatusOK {
		return "", fmt.Errorf("bbox fastlane HTTP %d: %s", status, strings.TrimSpace(string(rawResp)))
	}
	var res struct {
		EnvCommitHex string `json:"envCommitHex"`
	}
	_ = json.Unmarshal(rawResp, &res)
	if res.EnvCommitHex == "" {
		sum := sha256.Sum256(envCBOR)
		res.EnvCommitHex = hex.EncodeToString(sum[:])
	}
	return res.EnvCommitHex, nil
}

type fastlaneRetryInput struct {
	targetURL    string
	normOffice   string
	envB64       string
	hdrs         http.Header
	rawResp      []byte
	extraHeaders map[string]string
}

func retryFastlaneWithPoW(
	ctx context.Context,
	af *authhttp.AuthFetch,
	in fastlaneRetryInput,
) (int, []byte, error) {
	chal := strings.TrimSpace(in.hdrs.Get("X-Nektar-PoW-Challenge"))
	if chal == "" {
		var errDoc struct {
			PoWChallenge string `json:"powChallenge"`
		}
		_ = json.Unmarshal(in.rawResp, &errDoc)
		chal = strings.TrimSpace(errDoc.PoWChallenge)
	}
	if chal == "" {
		return http.StatusTooManyRequests, in.rawResp, nil
	}
	sol, err := protocol.SolvePoW(chal)
	if err != nil {
		return 0, nil, fmt.Errorf("bbox fastlane solve PoW: %w", err)
	}
	retryHdrs := make(map[string]string, len(in.extraHeaders)+1)
	for k, v := range in.extraHeaders {
		retryHdrs[k] = v
	}
	retryHdrs["X-Nektar-PoW"] = sol
	status, _, nextResp, err := postFastlaneJSON(ctx, af, in.targetURL, map[string]any{
		"office":     in.normOffice,
		"envCborB64": in.envB64,
		"pow":        sol,
	}, retryHdrs)
	return status, nextResp, err
}

func postFastlaneJSON(
	ctx context.Context,
	af *authhttp.AuthFetch,
	targetURL string,
	body any,
	headers map[string]string,
) (int, http.Header, []byte, error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return 0, nil, nil, err
	}
	hdrMap := map[string]string{"content-type": "application/json"}
	for k, v := range headers {
		if strings.TrimSpace(k) != "" && strings.TrimSpace(v) != "" {
			hdrMap[strings.ToLower(strings.TrimSpace(k))] = v
		}
	}
	resp, err := af.Fetch(ctx, targetURL, &authhttp.SimplifiedFetchRequestOptions{
		Method:  http.MethodPost,
		Headers: hdrMap,
		Body:    raw,
	})
	if err != nil {
		return 0, nil, nil, err
	}
	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	_ = resp.Body.Close()
	return resp.StatusCode, resp.Header, respBytes, nil
}

// DrainBboxFastlaneInbox polls `/v1/bbox/fastlane/inbox` over BRC-104 auth, verifies & decrypts all valid
// `nektar-bbox-handoff/v1` envelopes addressed to the caller, and optionally acknowledges retired commits.
func DrainBboxFastlaneInbox(
	ctx context.Context,
	w boxrec.Decrypter,
	af *authhttp.AuthFetch,
	hubURL, office string,
	autoAck bool,
) ([]*OpenedBboxHandoff, error) {
	if w == nil || af == nil {
		return nil, errors.New("bbox handoff: decrypter wallet and BRC-104 auth client required")
	}
	base := strings.TrimRight(strings.TrimSpace(hubURL), "/")
	inboxURL := base + "/v1/bbox/fastlane/inbox"
	if strings.TrimSpace(office) != "" {
		inboxURL += "?office=" + url.QueryEscape(NormalizeBboxOffice(office))
	}
	resp, err := af.Fetch(ctx, inboxURL, &authhttp.SimplifiedFetchRequestOptions{
		Method: http.MethodGet,
	})
	if err != nil {
		return nil, err
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("bbox fastlane inbox HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var doc struct {
		Items []struct {
			Office       string `json:"office"`
			EnvCommitHex string `json:"envCommitHex"`
			EnvCBORB64   string `json:"envCborB64"`
		} `json:"items"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	var out []*OpenedBboxHandoff
	for _, it := range doc.Items {
		envCBOR, dErr := base64.StdEncoding.DecodeString(strings.TrimSpace(it.EnvCBORB64))
		if dErr != nil || len(envCBOR) == 0 {
			continue
		}
		opened, oErr := OpenBboxHandoffEnvelope(ctx, w, envCBOR)
		if oErr != nil {
			continue
		}
		out = append(out, opened)
		if autoAck && opened.EnvCommitHex != "" {
			_, _, _, _ = postFastlaneJSON(ctx, af, base+"/v1/bbox/fastlane/ack", map[string]any{
				"envCommitHex": opened.EnvCommitHex,
			}, nil)
		}
	}
	return out, nil
}
