package bstack

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/bsv-blockchain/go-sdk/transaction"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bbox/boxrec"
	"github.com/lightwebinc/bcommon/carrier"
	"github.com/lightwebinc/bcommon/cbor"
	"github.com/lightwebinc/bcommon/guard"

	"github.com/kryptokrates/nektar-core/core"
)

const (
	// BboxRelayExt is the boxrec.Plaintext application extension member carrying
	// the sender-generated 32-byte L1 relay delivery secret (r_deliver) encrypted to the recipient.
	BboxRelayExt = "nektarRelay"

	// ReceiptRelaySecretsKey is the boxrec.Receipt.Extra CBOR integer key (> 4) carrying
	// canonical sorted [[envelopeCommitment32, deliverySecret32], ...] reveal pairs in bbr\x01 receipts.
	ReceiptRelaySecretsKey uint64 = 5
)

// DecodeRelaySecretHex parses a 64-hex relay delivery secret into 32 raw bytes.
func DecodeRelaySecretHex(secretHex string) ([32]byte, bool) {
	var out [32]byte
	s := strings.TrimSpace(secretHex)
	if len(s) != 64 {
		return out, false
	}
	raw, err := hex.DecodeString(s)
	if err != nil || len(raw) != 32 {
		return out, false
	}
	copy(out[:], raw)
	var zero [32]byte
	if out == zero {
		return zero, false
	}
	return out, true
}

// SetPlaintextRelaySecret attaches `nektarRelay: {"deliverySecretHex": "<64-hex>"}` to a boxrec.Plaintext document
// when secretHex is a valid non-zero 32-byte hex secret.
func SetPlaintextRelaySecret(doc *boxrec.Object, secretHex string) {
	if doc == nil {
		return
	}
	secret, ok := DecodeRelaySecretHex(secretHex)
	if !ok {
		return
	}
	ext := &boxrec.Object{}
	ext.Set("deliverySecretHex", hex.EncodeToString(secret[:]))
	doc.Set(BboxRelayExt, ext)
}

// ExtractPlaintextRelaySecret reads the optional 32-byte relay delivery secret from `pt.Extension("nektarRelay")`.
func ExtractPlaintextRelaySecret(pt *boxrec.Plaintext) ([32]byte, bool) {
	var zero [32]byte
	if pt == nil {
		return zero, false
	}
	ext, ok := pt.Extension(BboxRelayExt)
	if !ok || ext == nil {
		return zero, false
	}
	v, exists := ext.Get("deliverySecretHex")
	if !exists {
		return zero, false
	}
	s, sOK := v.(string)
	if !sOK {
		return zero, false
	}
	return DecodeRelaySecretHex(s)
}

// EncodeNativeBboxReceiptWithSecrets encodes a canonical LightBSV `boxrec.Receipt` (`bbr\x01`)
// acknowledging 1..64 envelope carrier txids and optionally revealing 32-byte `NektarRelayBounty`
// delivery secrets in `Receipt.Extra` (CBOR integer key 5) so relaying Hubs can sweep their L1 bounties.
func EncodeNativeBboxReceiptWithSecrets(
	office, byPubHex string,
	envelopeTxIDs []string,
	secretsByTxID map[string][32]byte,
	created uint64,
) ([]byte, error) {
	if len(secretsByTxID) == 0 {
		return EncodeNativeBboxReceipt(office, byPubHex, envelopeTxIDs, created)
	}
	_, byBytes, err := core.ParseStrictCompressedPubKey(byPubHex)
	if err != nil {
		return nil, fmt.Errorf("bbox receipt: invalid recipient pubkey: %w", err)
	}
	seen := make(map[[32]byte]struct{}, len(envelopeTxIDs))
	acks := make([][32]byte, 0, min(len(envelopeTxIDs), boxrec.MaxAcks))
	secretByCommit := make(map[[32]byte][32]byte, len(secretsByTxID))
	var zero [32]byte
	for txid, sec := range secretsByTxID {
		if sec == zero {
			continue
		}
		if c, cErr := TxIDToHashByteOrder(txid); cErr == nil {
			secretByCommit[c] = sec
		}
	}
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

	var pairs []cbor.Value
	for _, c := range acks {
		sec, ok := secretByCommit[c]
		if !ok {
			continue
		}
		cCopy := append([]byte(nil), c[:]...)
		sCopy := append([]byte(nil), sec[:]...)
		pairs = append(pairs, []cbor.Value{cCopy, sCopy})
	}

	rec := &boxrec.Receipt{
		Office:  NormalizeBboxOffice(office),
		By:      byBytes,
		Acks:    acks,
		Created: created,
	}
	if len(pairs) > 0 {
		rec.Extra = cbor.Map{
			{Key: ReceiptRelaySecretsKey, Val: pairs},
		}
	}
	return rec.Encode()
}

// MintNativeBboxReceiptWithSecrets mints an unmineable LightBSV receipt carrier (`bbr\x01`)
// carrying optional L1 relay bounty delivery secrets in `Receipt.Extra[5]`.
//
//nolint:revive // matches MintNativeBboxReceipt signature
func MintNativeBboxReceiptWithSecrets(
	ctx context.Context,
	w sdkwallet.Interface,
	office, byPubHex string,
	envelopeTxIDs []string,
	secretsByTxID map[string][32]byte,
	created uint64,
	fundTx *transaction.Transaction,
	vout uint32,
) ([]byte, string, error) {
	receiptCBOR, err := EncodeNativeBboxReceiptWithSecrets(office, byPubHex, envelopeTxIDs, secretsByTxID, created)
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

// ParseRelaySecretsFromReceipt extracts `(envelopeCommitment -> deliverySecret)` pairs from a decoded `boxrec.Receipt`.
func ParseRelaySecretsFromReceipt(rec *boxrec.Receipt) map[[32]byte][32]byte {
	if rec == nil || len(rec.Extra) == 0 {
		return nil
	}
	ackSet := make(map[[32]byte]bool, len(rec.Acks))
	for _, a := range rec.Acks {
		ackSet[a] = true
	}
	var out map[[32]byte][32]byte
	var zero [32]byte
	for _, pair := range rec.Extra {
		if k, ok := pair.Key.(uint64); !ok || k != ReceiptRelaySecretsKey {
			continue
		}
		outer, ok := pair.Val.([]cbor.Value)
		if !ok || len(outer) == 0 || len(outer) > boxrec.MaxAcks {
			continue
		}
		out = make(map[[32]byte][32]byte, len(outer))
		for _, item := range outer {
			tuple, tOK := item.([]cbor.Value)
			if !tOK || len(tuple) != 2 {
				continue
			}
			cBytes, cOK := tuple[0].([]byte)
			sBytes, sOK := tuple[1].([]byte)
			if !cOK || !sOK || len(cBytes) != 32 || len(sBytes) != 32 {
				continue
			}
			var c32, s32 [32]byte
			copy(c32[:], cBytes)
			copy(s32[:], sBytes)
			if s32 == zero || !ackSet[c32] {
				continue
			}
			out[c32] = s32
		}
	}
	return out
}

// DecodeVerifiedBboxCarrier classifies an incoming `tm_bbox_*` carrier transaction as either
// an envelope (`bbe\x01`) or receipt (`bbr\x01`), verifying carrier shape, unmineability,
// BRC-43 lock derivation, and strict PushDrop ECDSA payload signature.
func DecodeVerifiedBboxCarrier(tx *transaction.Transaction) (c *carrier.Carrier, env *boxrec.Envelope, rcpt *boxrec.Receipt, err error) {
	if tx == nil {
		return nil, nil, nil, errors.New("bbox carrier: nil transaction")
	}
	decoded, err := carrier.Decode(tx, func(payload []byte) (bool, error) {
		switch {
		case boxrec.IsEnvelope(payload):
			_, dErr := boxrec.DecodeEnvelope(payload)
			return true, dErr
		case boxrec.IsReceipt(payload):
			_, dErr := boxrec.DecodeReceipt(payload)
			return true, dErr
		default:
			return false, nil
		}
	})
	if err != nil {
		return nil, nil, nil, err
	}
	if boxrec.IsEnvelope(decoded.Payload) {
		e, dErr := boxrec.DecodeEnvelope(decoded.Payload)
		if dErr != nil {
			return nil, nil, nil, dErr
		}
		if vErr := decoded.Validate(boxrec.Params(), e.From); vErr != nil {
			return nil, nil, nil, vErr
		}
		return decoded, e, nil, nil
	}
	r, dErr := boxrec.DecodeReceipt(decoded.Payload)
	if dErr != nil {
		return nil, nil, nil, dErr
	}
	if vErr := decoded.Validate(boxrec.Params(), r.By); vErr != nil {
		return nil, nil, nil, vErr
	}
	return decoded, nil, r, nil
}

// ExtractRelaySecretsFromReceiptBEEF parses an AtomicBEEF `bbr\x01` receipt carrier, cryptographically
// verifies the recipient's carrier signature against `rec.By`, and returns the revealed relay secrets.
func ExtractRelaySecretsFromReceiptBEEF(rawBEEF []byte) (*boxrec.Receipt, map[[32]byte][32]byte, error) {
	_, tx, _, err := guard.ParseBEEF(rawBEEF, guard.DefaultBound)
	if err != nil || tx == nil {
		return nil, nil, fmt.Errorf("bbox receipt: parse BEEF: %w", err)
	}
	_, _, rcpt, err := DecodeVerifiedBboxCarrier(tx)
	if err != nil {
		return nil, nil, err
	}
	if rcpt == nil {
		return nil, nil, errors.New("bbox receipt: carrier is not a bbr\\x01 receipt")
	}
	return rcpt, ParseRelaySecretsFromReceipt(rcpt), nil
}
