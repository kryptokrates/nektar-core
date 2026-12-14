package bstack

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/chaintracker"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/carrier"
	"github.com/lightwebinc/bcommon/cbor"
	"github.com/lightwebinc/bcommon/chaintoken"
	"github.com/lightwebinc/bcommon/funding"
	"github.com/lightwebinc/bcommon/guard"
	"github.com/lightwebinc/bcommon/pushdrop"
	"github.com/lightwebinc/bcommon/record"
	"github.com/lightwebinc/bcommon/verify"
	fingermod "github.com/lightwebinc/bfinger/module"

	"github.com/kryptokrates/nektar-core/core"
)

// Frozen LightBSV bfinger v1 protocol constants (github.com/lightwebinc/bfinger).
const (
	BfingerProtocolName = "bfinger"
	BfingerKeyProfile   = "profile"
	BfingerKeyRecord    = "record"
	BfingerTopic        = fingermod.Topic
	BfingerLookup       = fingermod.LookupName

	BfingerKindCreate   = uint64(1)
	BfingerKindUpdate   = uint64(2)
	BfingerKindRotate   = uint64(3)
	BfingerKindRetire   = uint64(4)
	BfingerKindSub      = uint64(5)
	BfingerKindManifest = uint64(6)

	bfingerMaxTransitionBody = 16 << 10
	bfingerMaxStoreBody      = 64 << 10
	bfingerMaxRecordBytes    = bfingerMaxStoreBody + 4096
	DefaultBfingerFundSats   = uint64(1) // Paper 009/011 & upstream bfinger@v0.9.2: 1-sat unmineable carrier slots
	DefaultBfingerTreeWidth  = 8         // 8 × 1 = 8 sats total tree lockup (bf\x01 token funded by wallet with change)
)

var (
	BfingerTokenTag   = []byte{'b', 'f', 0x01}
	BfingerFundingTag = []byte{'b', 'f', 0x02}
	BfingerMagic      = []byte{'b', 'f', 'r', 0x01}

	BfingerProtocol          = sdkwallet.Protocol{SecurityLevel: sdkwallet.SecurityLevelEveryApp, Protocol: BfingerProtocolName}
	BfingerProfileDerivation = pushdrop.Derivation{Protocol: BfingerProtocol, KeyID: BfingerKeyProfile}
	BfingerRecordDerivation  = pushdrop.Derivation{Protocol: BfingerProtocol, KeyID: BfingerKeyRecord}

	// BfingerCarrierParams pins LightBSV's canonical bfinger record carrier parameters.
	BfingerCarrierParams = carrier.Params{
		Derivation: BfingerRecordDerivation,
		FundingTag: BfingerFundingTag,
		ValidatePayload: func(b []byte) error {
			_, err := DecodeBfingerRecord(b)
			return err
		},
	}
)

// BfingerRecord represents a committed LightBSV bfinger v1 record (`bfr\x01`).
type BfingerRecord struct {
	IdentityKey [33]byte
	Seq         uint64
	Kind        uint64
	Prev        [32]byte
	Salt        [32]byte
	WC          [32]byte
	PrevWitness *[32]byte
	NotBefore   uint64
	NotAfter    uint64
	Body        cbor.Map
	Refs        []cbor.Value
	Successor   *[33]byte
	Seal        cbor.Map
	Extra       cbor.Map
}

// BodyStrings extracts UTF-8 string fields from a bfinger record's Body map.
func (r *BfingerRecord) BodyStrings() map[string]string {
	if r == nil || len(r.Body) == 0 {
		return nil
	}
	out := make(map[string]string, len(r.Body))
	for _, pair := range r.Body {
		k, kOK := pair.Key.(string)
		v, vOK := pair.Val.(string)
		if kOK && vOK {
			out[k] = v
		}
	}
	return out
}

// BfingerBodyFromMap builds a canonical deterministic CBOR map from UTF-8 string pairs.
func BfingerBodyFromMap(fields map[string]string) cbor.Map {
	if len(fields) == 0 {
		return cbor.Map{}
	}
	keys := make([]string, 0, len(fields))
	for k := range fields {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b string) int {
		if len(a) != len(b) {
			return len(a) - len(b)
		}
		return strings.Compare(a, b)
	})
	m := make(cbor.Map, 0, len(keys))
	for _, k := range keys {
		m = append(m, cbor.Pair{Key: k, Val: fields[k]})
	}
	return m
}

// Validate checks the normative bfinger v1 record rules (committed-record.md §2 & §4.3).
func (r *BfingerRecord) Validate() error {
	if r == nil {
		return errors.New("bfinger: nil record")
	}
	if _, _, err := core.ParseStrictCompressedPubKey(hex.EncodeToString(r.IdentityKey[:])); err != nil {
		return fmt.Errorf("bfinger: invalid identityKey: %w", err)
	}
	if r.Kind < BfingerKindCreate || r.Kind > BfingerKindManifest {
		return fmt.Errorf("bfinger: unsupported kind %d", r.Kind)
	}
	if r.NotBefore > 0 && r.NotAfter > 0 && r.NotBefore > r.NotAfter {
		return errors.New("bfinger: notBefore > notAfter")
	}
	bodyBytes, err := cbor.Encode(r.Body)
	if err != nil {
		return fmt.Errorf("bfinger: invalid body map: %w", err)
	}
	maxBody := bfingerMaxTransitionBody
	if r.Kind == BfingerKindSub || r.Kind == BfingerKindManifest {
		maxBody = bfingerMaxStoreBody
	}
	if len(bodyBytes) > maxBody {
		return fmt.Errorf("bfinger: body length %d exceeds %d", len(bodyBytes), maxBody)
	}
	for _, pair := range r.Body {
		if _, ok := pair.Key.(string); !ok {
			return errors.New("bfinger: body keys must be UTF-8 text strings")
		}
	}
	if len(r.Refs) > 64 {
		return errors.New("bfinger: refs exceeds 64 entries")
	}
	if len(r.Seal) > 0 && r.Kind != BfingerKindSub && r.Kind != BfingerKindManifest {
		return errors.New("bfinger: seal allowed only on sub-record or manifest kinds")
	}

	var zero32 [32]byte
	switch r.Kind {
	case BfingerKindCreate, BfingerKindSub, BfingerKindManifest:
		if r.Seq != 1 {
			return fmt.Errorf("bfinger: kind %d requires seq=1, got %d", r.Kind, r.Seq)
		}
		if r.Prev != zero32 {
			return fmt.Errorf("bfinger: kind %d requires zero prev", r.Kind)
		}
		if r.PrevWitness != nil {
			return fmt.Errorf("bfinger: kind %d forbids prevWitness", r.Kind)
		}
		if r.Successor != nil {
			return fmt.Errorf("bfinger: kind %d forbids successor", r.Kind)
		}
	case BfingerKindUpdate, BfingerKindRotate, BfingerKindRetire:
		if r.Seq < 2 {
			return fmt.Errorf("bfinger: kind %d requires seq>=2, got %d", r.Kind, r.Seq)
		}
		if r.Prev == zero32 {
			return fmt.Errorf("bfinger: kind %d requires non-zero prev", r.Kind)
		}
		if r.PrevWitness == nil {
			return fmt.Errorf("bfinger: kind %d requires prevWitness", r.Kind)
		}
		if r.Kind == BfingerKindRotate {
			if r.Successor == nil {
				return errors.New("bfinger: rotate requires successor")
			}
			if _, _, sErr := core.ParseStrictCompressedPubKey(hex.EncodeToString(r.Successor[:])); sErr != nil {
				return fmt.Errorf("bfinger: invalid successor key: %w", sErr)
			}
		} else if r.Successor != nil {
			return fmt.Errorf("bfinger: kind %d forbids successor", r.Kind)
		}
		if r.Kind == BfingerKindRetire && len(r.Body) != 0 {
			return errors.New("bfinger: retire requires empty body")
		}
	}
	return record.CheckExtraKeys(r.Extra, 13)
}

// Encode serializes r as canonical RFC 8949 CDE CBOR (`bfr\x01`).
func (r *BfingerRecord) Encode() ([]byte, error) {
	if r == nil {
		return nil, errors.New("bfinger: nil record")
	}
	if r.Body == nil {
		r.Body = cbor.Map{}
	}
	if r.Refs == nil {
		r.Refs = []cbor.Value{}
	}
	if err := r.Validate(); err != nil {
		return nil, err
	}
	m := cbor.Map{
		{Key: uint64(0), Val: BfingerMagic},
		{Key: uint64(1), Val: append([]byte(nil), r.IdentityKey[:]...)},
		{Key: uint64(2), Val: r.Seq},
		{Key: uint64(3), Val: r.Kind},
		{Key: uint64(4), Val: append([]byte(nil), r.Prev[:]...)},
		{Key: uint64(5), Val: append([]byte(nil), r.Salt[:]...)},
		{Key: uint64(6), Val: append([]byte(nil), r.WC[:]...)},
	}
	if r.PrevWitness != nil {
		m = append(m, cbor.Pair{Key: uint64(7), Val: append([]byte(nil), r.PrevWitness[:]...)})
	}
	m = append(m,
		cbor.Pair{Key: uint64(8), Val: r.NotBefore},
		cbor.Pair{Key: uint64(9), Val: r.NotAfter},
		cbor.Pair{Key: uint64(10), Val: r.Body},
		cbor.Pair{Key: uint64(11), Val: r.Refs},
	)
	if r.Successor != nil {
		m = append(m, cbor.Pair{Key: uint64(12), Val: append([]byte(nil), r.Successor[:]...)})
	}
	if len(r.Seal) > 0 {
		m = append(m, cbor.Pair{Key: uint64(13), Val: r.Seal})
	}
	return record.Encode(m, r.Extra, bfingerMaxRecordBytes)
}

// DecodeBfingerRecord parses and validates a canonical `bfr\x01` CBOR record.
func DecodeBfingerRecord(raw []byte) (*BfingerRecord, error) {
	if !record.Claims(raw, BfingerMagic) {
		return nil, errors.New("bfinger: payload does not carry bfr\\x01 magic")
	}
	f, err := record.Decode(raw, bfingerMaxRecordBytes, 13, BfingerMagic)
	if err != nil {
		return nil, fmt.Errorf("bfinger: decode record: %w", err)
	}
	rec := &BfingerRecord{Extra: f.Extra}
	idBytes, err := f.BytesN(1, 33)
	if err != nil {
		return nil, fmt.Errorf("bfinger: identityKey: %w", err)
	}
	copy(rec.IdentityKey[:], idBytes)
	if rec.Seq, err = f.Uint(2, 1, 1<<53-1); err != nil {
		return nil, fmt.Errorf("bfinger: seq: %w", err)
	}
	if rec.Kind, err = f.Uint(3, BfingerKindCreate, BfingerKindManifest); err != nil {
		return nil, fmt.Errorf("bfinger: kind: %w", err)
	}
	prevBytes, err := f.BytesN(4, 32)
	if err != nil {
		return nil, fmt.Errorf("bfinger: prev: %w", err)
	}
	copy(rec.Prev[:], prevBytes)
	saltBytes, err := f.BytesN(5, 32)
	if err != nil {
		return nil, fmt.Errorf("bfinger: salt: %w", err)
	}
	copy(rec.Salt[:], saltBytes)
	wcBytes, err := f.BytesN(6, 32)
	if err != nil {
		return nil, fmt.Errorf("bfinger: wc: %w", err)
	}
	copy(rec.WC[:], wcBytes)
	if f.Has(7) {
		pwBytes, pwErr := f.BytesN(7, 32)
		if pwErr != nil {
			return nil, fmt.Errorf("bfinger: prevWitness: %w", pwErr)
		}
		var pw [32]byte
		copy(pw[:], pwBytes)
		rec.PrevWitness = &pw
	}
	if rec.NotBefore, err = f.Uint(8, 0, 1<<53-1); err != nil {
		return nil, fmt.Errorf("bfinger: notBefore: %w", err)
	}
	if rec.NotAfter, err = f.Uint(9, 0, 1<<53-1); err != nil {
		return nil, fmt.Errorf("bfinger: notAfter: %w", err)
	}
	bodyVal, ok := f.Get(10)
	if !ok {
		return nil, errors.New("bfinger: missing body")
	}
	bodyMap, ok := bodyVal.(cbor.Map)
	if !ok {
		return nil, errors.New("bfinger: body must be a CBOR map")
	}
	rec.Body = bodyMap

	refsVal, ok := f.Get(11)
	if !ok {
		return nil, errors.New("bfinger: missing refs")
	}
	refsArr, ok := refsVal.([]cbor.Value)
	if !ok {
		return nil, errors.New("bfinger: refs must be a CBOR array")
	}
	rec.Refs = refsArr

	if f.Has(12) {
		succBytes, sErr := f.BytesN(12, 33)
		if sErr != nil {
			return nil, fmt.Errorf("bfinger: successor: %w", sErr)
		}
		var succ [33]byte
		copy(succ[:], succBytes)
		rec.Successor = &succ
	}
	if f.Has(13) {
		sealVal, _ := f.Get(13)
		sealMap, sOK := sealVal.(cbor.Map)
		if !sOK {
			return nil, errors.New("bfinger: seal must be a CBOR map")
		}
		rec.Seal = sealMap
	}
	if err := rec.Validate(); err != nil {
		return nil, err
	}
	return rec, nil
}

// DecodeBfingerTokenScript decodes and signature-verifies a `bf\x01` PushDrop state token script.
func DecodeBfingerTokenScript(s *script.Script, expectedIdentity *ec.PublicKey) ([32]byte, error) {
	var zero [32]byte
	d, err := pushdrop.DecodeTagged(s, BfingerTokenTag, 2)
	if err != nil {
		return zero, fmt.Errorf("bfinger token: %w", err)
	}
	if len(d.Fields[1]) != 32 {
		return zero, fmt.Errorf("bfinger token: commitment is %d bytes", len(d.Fields[1]))
	}
	if !d.VerifySignature() {
		return zero, errors.New("bfinger token: invalid field signature")
	}
	if expectedIdentity != nil {
		expKey, kErr := BfingerProfileDerivation.ExpectedLockingKey(expectedIdentity)
		if kErr != nil {
			return zero, kErr
		}
		if !bytes.Equal(expKey.Compressed(), d.LockingKey.Compressed()) {
			return zero, errors.New("bfinger token: locking key does not match identity profile derivation")
		}
	}
	var c [32]byte
	copy(c[:], d.Fields[1])
	return c, nil
}

func bfingerCarrierClassify(payload []byte) (bool, error) {
	if !record.Claims(payload, BfingerMagic) {
		return false, nil
	}
	_, dErr := DecodeBfingerRecord(payload)
	return true, dErr
}

// DecodeBfingerCarrierTx decodes and verifies a `bfr\x01` unmined carrier transaction.
func DecodeBfingerCarrierTx(tx *transaction.Transaction) (*BfingerRecord, [32]byte, error) {
	var zero [32]byte
	if tx == nil {
		return nil, zero, errors.New("bfinger carrier: nil tx")
	}
	out, err := carrier.Decode(tx, bfingerCarrierClassify)
	if err != nil {
		return nil, zero, fmt.Errorf("bfinger carrier: %w", err)
	}
	rec, err := DecodeBfingerRecord(out.Payload)
	if err != nil {
		return nil, zero, err
	}
	if err := out.Validate(BfingerCarrierParams, rec.IdentityKey[:]); err != nil {
		return nil, zero, fmt.Errorf("bfinger carrier: %w", err)
	}
	return rec, carrier.Commitment(tx), nil
}

// BfingerVerifiedProfile summarizes a reader-verified `ls_finger` lookup result.
type BfingerVerifiedProfile struct {
	IdentityPubHex string            `json:"identityPubHex"`
	Seq            uint64            `json:"seq"`
	Kind           uint64            `json:"kind"`
	CommitmentHex  string            `json:"commitmentHex"`
	TokenTxID      string            `json:"tokenTxId"`
	CarrierTxID    string            `json:"carrierTxId"`
	Mined          bool              `json:"mined"`
	Fields         map[string]string `json:"fields"`
	Record         *BfingerRecord    `json:"-"`
}

// VerifyBfingerLookupOutputs verifies the hydrated BEEF outputs returned by `ls_finger` for `identityPubHex`.
func VerifyBfingerLookupOutputs(identityPubHex string, rawBEEFs [][]byte) (*BfingerVerifiedProfile, error) {
	return VerifyBfingerLookupOutputsWithTracker(context.Background(), identityPubHex, rawBEEFs, nil)
}

// VerifyBfingerLookupOutputsWithTracker verifies the hydrated BEEF outputs returned by `ls_finger` for `identityPubHex`
// AND, when tracker != nil, cryptographically verifies the state token's BUMP Merkle proof against witnessed PoW headers
// via LightBSV `chaintoken.MinedCheck(ctx, tx, tracker)` so forged unverified MerklePaths can never fake `Mined: true`.
func VerifyBfingerLookupOutputsWithTracker(
	ctx context.Context,
	identityPubHex string,
	rawBEEFs [][]byte,
	tracker chaintracker.ChainTracker,
) (*BfingerVerifiedProfile, error) {
	idPub, idBytes, err := core.ParseStrictCompressedPubKey(identityPubHex)
	if err != nil {
		return nil, fmt.Errorf("bfinger verify: invalid identityPubHex: %w", err)
	}
	type parsedToken struct {
		txid  string
		c     [32]byte
		mined bool
	}
	type parsedCarrier struct {
		txid    string
		c       [32]byte
		rec     *BfingerRecord
		rawBeef []byte
		vout    uint32
	}
	var tok *parsedToken
	carriersByC := make(map[[32]byte]parsedCarrier, len(rawBEEFs))

	for _, raw := range rawBEEFs {
		if len(raw) == 0 {
			continue
		}
		var tx *transaction.Transaction
		if _, pTx, _, pErr := guard.ParseBEEF(raw, guard.DefaultBound); pErr == nil {
			tx = pTx
		}
		if tx == nil {
			continue
		}
		if tok == nil {
			for _, out := range tx.Outputs {
				if out == nil || out.LockingScript == nil {
					continue
				}
				if c, tErr := DecodeBfingerTokenScript(out.LockingScript, idPub); tErr == nil {
					minedOK := tx.MerklePath != nil
					if tracker != nil {
						isMined, mErr := chaintoken.MinedCheck(ctx, tx, tracker)
						if mErr != nil || (!isMined && tx.MerklePath != nil) {
							return nil, fmt.Errorf("bfinger verify: state token SPV MinedCheck failed (mined=%v): %w", isMined, mErr)
						}
						minedOK = isMined
					}
					tok = &parsedToken{
						txid:  tx.TxID().String(),
						c:     c,
						mined: minedOK,
					}
					break
				}
			}
		}
		if rec, c, cErr := DecodeBfingerCarrierTx(tx); cErr == nil {
			var vout uint32
			if co, dErr := carrier.Decode(tx, bfingerCarrierClassify); dErr == nil && co != nil {
				vout = co.OutputIndex
			}
			carriersByC[c] = parsedCarrier{
				txid:    tx.TxID().String(),
				c:       c,
				rec:     rec,
				rawBeef: raw,
				vout:    vout,
			}
		}
	}
	if tok == nil {
		return nil, errors.New("bfinger verify: no valid state token found for identity")
	}
	cur, ok := carriersByC[tok.c]
	if !ok {
		return nil, errors.New("bfinger verify: state token commitment carrier missing from lookup outputs")
	}
	if !bytes.Equal(cur.rec.IdentityKey[:], idBytes) {
		return nil, errors.New("bfinger verify: carrier identityKey mismatch")
	}
	if tracker != nil {
		spec := verify.CarrierSpec{
			Params:   BfingerCarrierParams,
			Classify: bfingerCarrierClassify,
			IdentityOf: func(payload []byte) ([]byte, error) {
				r, dErr := DecodeBfingerRecord(payload)
				if dErr != nil {
					return nil, dErr
				}
				return r.IdentityKey[:], nil
			},
			Expect: func(payload []byte) (verify.Code, string) {
				r, dErr := DecodeBfingerRecord(payload)
				if dErr != nil {
					return verify.RefusedDecode, dErr.Error()
				}
				if !bytes.Equal(r.IdentityKey[:], idBytes) {
					return verify.RefusedKeyDerive, "bfinger carrier identityKey mismatch"
				}
				return "", ""
			},
		}
		if _, code, reason, _ := verify.VerifyCarrier(ctx, []verify.Item{{Beef: cur.rawBeef, OutputIndex: cur.vout}}, tok.c, "bfinger-carrier", spec, tracker); code != verify.Verified {
			return nil, fmt.Errorf("bfinger verify: carrier SPV check failed (%s): %s", code, reason)
		}
	}
	if cur.rec.Seq >= 2 {
		if prev, hasPrev := carriersByC[cur.rec.Prev]; hasPrev {
			if cur.rec.PrevWitness == nil || sha256.Sum256(cur.rec.PrevWitness[:]) != prev.rec.WC {
				return nil, errors.New("bfinger verify: prevWitness does not match previous carrier wc")
			}
			if cur.rec.Seq != prev.rec.Seq+1 {
				return nil, fmt.Errorf("bfinger verify: sequence gap (%d -> %d)", prev.rec.Seq, cur.rec.Seq)
			}
		}
	}
	fields := cur.rec.BodyStrings()
	if fields == nil {
		fields = map[string]string{}
	} else {
		fields = maps.Clone(fields)
	}
	return &BfingerVerifiedProfile{
		IdentityPubHex: strings.ToLower(strings.TrimSpace(identityPubHex)),
		Seq:            cur.rec.Seq,
		Kind:           cur.rec.Kind,
		CommitmentHex:  hex.EncodeToString(tok.c[:]),
		TokenTxID:      tok.txid,
		CarrierTxID:    cur.txid,
		Mined:          tok.mined,
		Fields:         fields,
		Record:         cur.rec,
	}, nil
}

// PersistedBfingerState stores durable producer state across daemon restarts.
type PersistedBfingerState struct {
	Seq              uint64 `json:"seq"`
	CommitmentHex    string `json:"commitmentHex,omitempty"`
	WitnessHex       string `json:"witnessHex,omitempty"`
	PrevTokenRawHex  string `json:"prevTokenRawHex,omitempty"`
	PrevTokenBEEFHex string `json:"prevTokenBeefHex,omitempty"`
	PrevTokenVout    uint32 `json:"prevTokenVout,omitempty"`
}

// BfingerProducerConfig configures a LightBSV `bfinger` state-token + carrier publisher.
type BfingerProducerConfig struct {
	IdentityPubHex     string
	Wallet             sdkwallet.Interface
	FundTree           CarrierFundFunc
	SettleToken        func(ctx context.Context, tx *transaction.Transaction) (*transaction.MerklePath, uint32, error)
	FundAndSettleToken func(ctx context.Context, prevTx *transaction.Transaction, prevVout uint32, tokenLock *script.Script, unlocker transaction.UnlockingScriptTemplate) (*transaction.Transaction, *transaction.MerklePath, uint32, error)
	ResolvePrevTx      func(ctx context.Context, prevTx *transaction.Transaction) error
	LookupProof        func(ctx context.Context, txid string) (*transaction.MerklePath, uint32, bool)
	VerifyRoot         func(ctx context.Context, root *chainhash.Hash, height uint32) bool
	PublishTopic       func(ctx context.Context, topic string, rawBEEF []byte) error
	LoadState          func() (PersistedBfingerState, bool)
	SaveState          func(PersistedBfingerState) error
	LoadPostage        func() (PersistedCarrierTrees, bool)
	SavePostage        func(PersistedCarrierTrees) error
}

// BfingerPublishResult summarizes a published `bfinger` profile transition (`K_n` + `O_n`).
type BfingerPublishResult struct {
	Seq           uint64
	Kind          uint64
	CommitmentHex string
	CarrierTxID   string
	TokenTxID     string
	CarrierBEEF   []byte
	TokenBEEF     []byte
}

// BfingerProducer publishes genuine LightBSV `bfinger` profile transitions (`bfr\x01` carrier + `bf\x01` state token)
// to `tm_finger` backed by `CarrierPostage` (`bcommon/producer.Trees`).
type BfingerProducer struct {
	mu           sync.Mutex
	cfg          BfingerProducerConfig
	idKey        [33]byte
	postage      *CarrierPostage
	seq          uint64
	commitment   [32]byte
	witness      [32]byte
	tokenRawHex  string
	tokenBEEFHex string
	tokenVout    uint32
}

// NewBfingerProducer constructs a LightBSV `bfinger` profile producer.
func NewBfingerProducer(cfg BfingerProducerConfig) (*BfingerProducer, error) {
	_, pubBytes, err := core.ParseStrictCompressedPubKey(cfg.IdentityPubHex)
	if err != nil {
		return nil, fmt.Errorf("bfinger producer: invalid identity pubkey: %w", err)
	}
	if cfg.Wallet == nil {
		return nil, errors.New("bfinger producer: wallet required")
	}
	if cfg.SettleToken == nil && cfg.FundAndSettleToken == nil {
		return nil, errors.New("bfinger producer: SettleToken or FundAndSettleToken callback required")
	}
	p := &BfingerProducer{cfg: cfg}
	copy(p.idKey[:], pubBytes)
	p.postage = NewCarrierPostage(CarrierPostageConfig{
		IdentityPubHex: cfg.IdentityPubHex,
		Params:         BfingerCarrierParams,
		Topic:          BfingerTopic,
		Width:          DefaultBfingerTreeWidth,
		OutputSats:     DefaultBfingerFundSats,
		Fund:           cfg.FundTree,
		LookupProof:    cfg.LookupProof,
		VerifyRoot:     cfg.VerifyRoot,
		LoadState:      cfg.LoadPostage,
		SaveState:      cfg.SavePostage,
		PublishTree: func(ctx context.Context, topic string, treeBEEF []byte) {
			if cfg.PublishTopic != nil {
				_ = cfg.PublishTopic(ctx, topic, treeBEEF)
			}
		},
	})
	if cfg.LoadState != nil {
		if st, ok := cfg.LoadState(); ok && st.Seq > 0 {
			p.seq = st.Seq
			if b, dErr := hex.DecodeString(st.CommitmentHex); dErr == nil && len(b) == 32 {
				copy(p.commitment[:], b)
			}
			if b, dErr := hex.DecodeString(st.WitnessHex); dErr == nil && len(b) == 32 {
				copy(p.witness[:], b)
			}
			p.tokenRawHex = st.PrevTokenRawHex
			p.tokenBEEFHex = st.PrevTokenBEEFHex
			p.tokenVout = st.PrevTokenVout
		}
	}
	return p, nil
}

func (p *BfingerProducer) saveLocked() error {
	if p.cfg.SaveState == nil {
		return nil
	}
	return p.cfg.SaveState(PersistedBfingerState{
		Seq:              p.seq,
		CommitmentHex:    hex.EncodeToString(p.commitment[:]),
		WitnessHex:       hex.EncodeToString(p.witness[:]),
		PrevTokenRawHex:  p.tokenRawHex,
		PrevTokenBEEFHex: p.tokenBEEFHex,
		PrevTokenVout:    p.tokenVout,
	})
}

func (p *BfingerProducer) loadPrevTokenTx(ctx context.Context) (*transaction.Transaction, error) {
	var prevTokTx *transaction.Transaction
	if beefHex := strings.TrimSpace(p.tokenBEEFHex); beefHex != "" {
		if rawBeef, hErr := hex.DecodeString(beefHex); hErr == nil {
			if _, tx, _, err := guard.ParseBEEF(rawBeef, guard.DefaultBound); err == nil && tx != nil {
				prevTokTx = tx
			}
		}
	}
	if prevTokTx == nil {
		tx, err := transaction.NewTransactionFromHex(p.tokenRawHex)
		if err != nil {
			return nil, fmt.Errorf("bfinger producer: rebuild previous token tx: %w", err)
		}
		prevTokTx = tx
	}
	if prevTokTx.MerklePath == nil && p.cfg.ResolvePrevTx != nil {
		_ = p.cfg.ResolvePrevTx(ctx, prevTokTx)
	}
	return prevTokTx, nil
}

// BfingerRecoveryKit captures the emergency witness & token state needed to rotate, retire,
// or recover a `bfinger` handle profile (`handle-recovery.json`, mode 0600).
type BfingerRecoveryKit struct {
	IdentityPubHex string                `json:"identityPubHex"`
	State          PersistedBfingerState `json:"state"`
}

// ExportRecoveryKit returns a snapshot of the current `bfinger` state chain witness and token BEEF.
func (p *BfingerProducer) ExportRecoveryKit() (*BfingerRecoveryKit, error) {
	if p == nil {
		return nil, errors.New("bfinger producer: nil instance")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.seq == 0 {
		return nil, errors.New("bfinger producer: no published profile state yet")
	}
	return &BfingerRecoveryKit{
		IdentityPubHex: hex.EncodeToString(p.idKey[:]),
		State: PersistedBfingerState{
			Seq:              p.seq,
			CommitmentHex:    hex.EncodeToString(p.commitment[:]),
			WitnessHex:       hex.EncodeToString(p.witness[:]),
			PrevTokenRawHex:  p.tokenRawHex,
			PrevTokenBEEFHex: p.tokenBEEFHex,
			PrevTokenVout:    p.tokenVout,
		},
	}, nil
}

// RotateIdentity mints and publishes a `BfingerKindRotate` (`Kind=3`) transition binding `successorPubHex`
// via `PrevWitness` + mined `bf\x01` state token spend onto `tm_finger`.
func (p *BfingerProducer) RotateIdentity(ctx context.Context, successorPubHex string, fields map[string]string) (*BfingerPublishResult, error) {
	_, succBytes, err := core.ParseStrictCompressedPubKey(successorPubHex)
	if err != nil {
		return nil, fmt.Errorf("bfinger rotate: invalid successor pubkey: %w", err)
	}
	var succ33 [33]byte
	copy(succ33[:], succBytes)
	return p.publishTransition(ctx, BfingerKindRotate, &succ33, fields)
}

// RetireProfile mints and publishes a `BfingerKindRetire` (`Kind=4`) terminal transition onto `tm_finger`.
func (p *BfingerProducer) RetireProfile(ctx context.Context, reason string) (*BfingerPublishResult, error) {
	body := map[string]string{"retired": "true"}
	if strings.TrimSpace(reason) != "" {
		body["reason"] = strings.TrimSpace(reason)
	}
	return p.publishTransition(ctx, BfingerKindRetire, nil, body)
}

// PublishProfile mints and publishes a `KindCreate` (`seq=1`) or `KindUpdate` (`seq=n+1`) `bfinger`
// profile transition (`bfr\x01` unmined carrier + `bf\x01` mined state token) to `tm_finger`.
func (p *BfingerProducer) PublishProfile(ctx context.Context, fields map[string]string) (*BfingerPublishResult, error) {
	return p.publishTransition(ctx, 0, nil, fields)
}

func (p *BfingerProducer) publishTransition(ctx context.Context, explicitKind uint64, successor *[33]byte, fields map[string]string) (*BfingerPublishResult, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	var salt, nextWitness [32]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return nil, err
	}
	if _, err := rand.Read(nextWitness[:]); err != nil {
		return nil, err
	}
	nextWC := sha256.Sum256(nextWitness[:])

	nextSeq := p.seq + 1
	if (explicitKind == BfingerKindRotate || explicitKind == BfingerKindRetire) && p.seq == 0 {
		return nil, errors.New("bfinger producer: cannot rotate or retire an uncreated profile (seq == 0)")
	}
	kind := explicitKind
	if kind == 0 {
		kind = BfingerKindCreate
		if nextSeq >= 2 {
			kind = BfingerKindUpdate
		}
	}
	var prev [32]byte
	var prevWitnessPtr *[32]byte
	if nextSeq >= 2 {
		prev = p.commitment
		pw := p.witness
		prevWitnessPtr = &pw
	}

	rec := &BfingerRecord{
		IdentityKey: p.idKey,
		Seq:         nextSeq,
		Kind:        kind,
		Prev:        prev,
		Salt:        salt,
		WC:          nextWC,
		PrevWitness: prevWitnessPtr,
		Body:        BfingerBodyFromMap(fields),
		Refs:        []cbor.Value{},
		Successor:   successor,
	}
	recCBOR, err := rec.Encode()
	if err != nil {
		return nil, err
	}

	// 1. Mint unmined carrier K_n spending one dedicated bf\x02 funding slot.
	carrierSlotTx, carrierSlotVout, err := p.postage.SpendSlot(ctx, p.cfg.Wallet)
	if err != nil {
		return nil, fmt.Errorf("bfinger producer: spend carrier slot: %w", err)
	}
	carrierTx, err := carrier.Mint(ctx, p.cfg.Wallet, Originator, BfingerCarrierParams, recCBOR, carrierSlotTx, carrierSlotVout)
	if err != nil {
		return nil, fmt.Errorf("bfinger producer: mint carrier: %w", err)
	}
	if len(carrierTx.Inputs) > 0 && carrierTx.Inputs[0].SourceTransaction == nil {
		carrierTx.Inputs[0].SourceTransaction = carrierSlotTx
	}
	carrierBEEF, err := carrierTx.AtomicBEEF(false)
	if err != nil {
		return nil, fmt.Errorf("bfinger producer: encode carrier BEEF: %w", err)
	}
	c := carrier.Commitment(carrierTx)

	// 2. Mint 1-sat state token O_n committing C = txid(K_n) under [1, "bfinger"]/"profile",
	// spending O_{n-1} (when seq >= 2) and funding miner fee from the wallet with change back
	// (upstream bfinger@v0.9.2 / Paper 009), or via a carrier fee slot in unit tests.
	tokenLock, err := BfingerProfileDerivation.Lock(ctx, p.cfg.Wallet, Originator, [][]byte{BfingerTokenTag, c[:]}, true)
	if err != nil {
		return nil, fmt.Errorf("bfinger producer: lock state token: %w", err)
	}
	tokTx, mp, err := p.settleProfileToken(ctx, nextSeq, tokenLock)
	if err != nil {
		return nil, err
	}
	if mp != nil {
		tokTx.MerklePath = mp
	}
	var tokenBEEF []byte
	if tokTx.MerklePath != nil {
		tokenBEEF, err = funding.BEEF(tokTx)
	} else {
		tokenBEEF, err = tokTx.AtomicBEEF(false)
	}
	if err != nil {
		return nil, fmt.Errorf("bfinger producer: encode state token BEEF: %w", err)
	}
	// Persist settled state token (with full BEEF ancestry) and nextWitness BEFORE network topic
	// publishing so restarts or transient Hub failures can never strand the witness/BEEF chain.
	p.seq = nextSeq
	p.commitment = c
	p.witness = nextWitness
	p.tokenRawHex = tokTx.Hex()
	p.tokenBEEFHex = hex.EncodeToString(tokenBEEF)
	p.tokenVout = 0
	if err := p.saveLocked(); err != nil {
		return nil, err
	}

	if p.cfg.PublishTopic != nil {
		if err := p.cfg.PublishTopic(ctx, BfingerTopic, carrierBEEF); err != nil {
			return nil, fmt.Errorf("bfinger producer: publish carrier to %s: %w", BfingerTopic, err)
		}
		if err := p.cfg.PublishTopic(ctx, BfingerTopic, tokenBEEF); err != nil {
			return nil, fmt.Errorf("bfinger producer: publish token to %s: %w", BfingerTopic, err)
		}
	}

	return &BfingerPublishResult{
		Seq:           nextSeq,
		Kind:          kind,
		CommitmentHex: hex.EncodeToString(c[:]),
		CarrierTxID:   carrierTx.TxID().String(),
		TokenTxID:     tokTx.TxID().String(),
		CarrierBEEF:   carrierBEEF,
		TokenBEEF:     tokenBEEF,
	}, nil
}

func (p *BfingerProducer) settleProfileToken(ctx context.Context, nextSeq uint64, tokenLock *script.Script) (*transaction.Transaction, *transaction.MerklePath, error) {
	if p.cfg.FundAndSettleToken != nil {
		return p.settleProfileTokenWalletFunded(ctx, nextSeq, tokenLock)
	}
	feeSlotTx, feeSlotVout, sErr := p.postage.SpendSlot(ctx, p.cfg.Wallet)
	if sErr != nil {
		return nil, nil, fmt.Errorf("bfinger producer: spend fee slot for token: %w", sErr)
	}
	tokTx := transaction.NewTransaction()
	if nextSeq >= 2 {
		prevTokTx, rErr := p.loadPrevTokenTx(ctx)
		if rErr != nil {
			return nil, nil, rErr
		}
		tokTx.AddInputFromTx(prevTokTx, p.tokenVout, BfingerProfileDerivation.Unlocker(ctx, p.cfg.Wallet, Originator))
		tokTx.Inputs[len(tokTx.Inputs)-1].SequenceNumber = transaction.MaxTxInSequenceNum
	}
	tokTx.AddInputFromTx(feeSlotTx, feeSlotVout, BfingerRecordDerivation.Unlocker(ctx, p.cfg.Wallet, Originator))
	tokTx.Inputs[len(tokTx.Inputs)-1].SequenceNumber = transaction.MaxTxInSequenceNum
	tokTx.AddOutput(&transaction.TransactionOutput{
		Satoshis:      1,
		LockingScript: tokenLock,
	})
	if err := tokTx.Sign(); err != nil {
		return nil, nil, fmt.Errorf("bfinger producer: sign state token: %w", err)
	}
	mp, _, err := p.cfg.SettleToken(ctx, tokTx)
	if err != nil {
		return nil, nil, fmt.Errorf("bfinger producer: settle state token: %w", err)
	}
	return tokTx, mp, nil
}

func (p *BfingerProducer) settleProfileTokenWalletFunded(ctx context.Context, nextSeq uint64, tokenLock *script.Script) (*transaction.Transaction, *transaction.MerklePath, error) {
	var prevTokTx *transaction.Transaction
	var unlocker transaction.UnlockingScriptTemplate
	if nextSeq >= 2 {
		var err error
		prevTokTx, err = p.loadPrevTokenTx(ctx)
		if err != nil {
			return nil, nil, err
		}
		unlocker = BfingerProfileDerivation.Unlocker(ctx, p.cfg.Wallet, Originator)
	}
	tokTx, mp, _, err := p.cfg.FundAndSettleToken(ctx, prevTokTx, p.tokenVout, tokenLock, unlocker)
	if err != nil {
		return nil, nil, fmt.Errorf("bfinger producer: settle state token: %w", err)
	}
	return tokTx, mp, nil
}
