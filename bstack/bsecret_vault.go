package bstack

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/carrier"
	"github.com/lightwebinc/bcommon/cbor"
	"github.com/lightwebinc/bcommon/guard"
	"github.com/lightwebinc/bcommon/keyed"
	"github.com/lightwebinc/bcommon/pushdrop"
	"github.com/lightwebinc/bcommon/record"
	"github.com/lightwebinc/borg/borgrec"

	"github.com/kryptokrates/nektar-core/core"

	"github.com/kryptokrates/nektar-core/sysutil"
)

// Frozen LightBSV bsecret v1 protocol constants (lightwebinc/bsecret docs/frozen.md).
const (
	BsecretProtocolName     = "bsecret"
	BsecretSelfProtocolName = "bsecret self"
	BsecretKeyVault         = "vault"
	BsecretKeySecret        = "secret"
	BsecretKeyChain         = "chain"
	BsecretTopicPrefix      = "tm_bsecret_"
	BsecretLookupService    = "ls_bsecret"

	DomainBsecretVaultID   = "bsecret vault id v1"
	DomainBsecretSecretID  = "bsecret secret id v1"
	DomainBsecretEpochWrap = "bsecret epoch wrap v1"

	DefaultBsecretCryptSuffix = "nektarsecr"
	DefaultBorgHallSuffix     = "nektarborg"

	BsecretMaxInline     = 16384
	BsecretMaxSecretRec  = BsecretMaxInline + 1024
	BsecretMaxPayload    = 1 << 26
	BsecretDefaultSegLen = 4096
	BsecretPadBlock      = 256
)

var (
	BsecretTagVault     = []byte{'s', 'e', 0x01}
	BsecretTagFunding   = []byte{'s', 'e', 0x02}
	BsecretMagicVault   = []byte{'s', 'e', 'v', 0x01}
	BsecretMagicSecret  = []byte{'s', 'e', 's', 0x01}
	BsecretMagicPayload = []byte{'s', 'e', 'p', 0x01}

	BsecretProtocol = sdkwallet.Protocol{
		SecurityLevel: sdkwallet.SecurityLevelEveryApp,
		Protocol:      BsecretProtocolName,
	}
	BsecretSelfProtocol = sdkwallet.Protocol{
		SecurityLevel: sdkwallet.SecurityLevelEveryAppAndCounterparty,
		Protocol:      BsecretSelfProtocolName,
	}
	BsecretSecretDerivation = pushdrop.Derivation{Protocol: BsecretProtocol, KeyID: BsecretKeySecret}
	BsecretVaultDerivation  = pushdrop.Derivation{Protocol: BsecretProtocol, KeyID: BsecretKeyVault}

	// BsecretCarrierParams pins Lightweb's canonical bsecret carrier shape (`[1, "bsecret"]` key `"secret"`, tag `se\x02`).
	BsecretCarrierParams = carrier.Params{
		Derivation: BsecretSecretDerivation,
		FundingTag: BsecretTagFunding,
		ValidatePayload: func(b []byte) error {
			_, err := DecodeBsecretRecord(b)
			return err
		},
	}
)

// NormalizeBsecretCrypt normalizes a crypt name into Lightweb's strict `<name>_<10 lowercase letters>` grammar.
func NormalizeBsecretCrypt(crypt string) string {
	return normalizeAlphaSuffixed(crypt, DefaultBsecretCryptSuffix, 27)
}

// NormalizeBorgHall normalizes a borg hall name into Lightweb's strict `<name>_<10 lowercase letters>` grammar (`borgrec.CheckHall`).
func NormalizeBorgHall(hall string) string {
	s := strings.ToLower(strings.TrimSpace(hall))
	if s != "" && borgrec.CheckHall(s) == nil {
		return s
	}
	return normalizeAlphaSuffixed(s, DefaultBorgHallSuffix, 31)
}

func normalizeAlphaSuffixed(raw, suffix10 string, maxPrefix int) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if cut := len(s) - 11; cut >= 1 && s[cut] == '_' {
		ok := true
		for i := cut + 1; i < len(s); i++ {
			if s[i] < 'a' || s[i] > 'z' {
				ok = false
				break
			}
		}
		if ok && validAlphaUnderscore(s[:cut], maxPrefix) {
			return s
		}
	}
	var b strings.Builder
	for i := 0; i < len(s) && b.Len() < maxPrefix; i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z':
			b.WriteByte(c)
		case (c == '-' || c == '_') && b.Len() > 0 && !strings.HasSuffix(b.String(), "_"):
			b.WriteByte('_')
		}
	}
	prefix := strings.Trim(b.String(), "_")
	if prefix == "" {
		prefix = "nektar"
	}
	return prefix + "_" + suffix10
}

func validAlphaUnderscore(s string, maxLen int) bool {
	if len(s) == 0 || len(s) > maxLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z':
		case c == '_':
			if i == 0 || i == len(s)-1 || s[i-1] == '_' {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// BsecretSecretID computes `SHA-256("bsecret secret id v1" || vault || name)`.
func BsecretSecretID(vault [32]byte, name string) ([32]byte, error) {
	if name == "" || len(name) > 128 || !utf8.ValidString(name) {
		return [32]byte{}, errors.New("bsecret: invalid secret name")
	}
	h := sha256.New()
	h.Write([]byte(DomainBsecretSecretID))
	h.Write(vault[:])
	h.Write([]byte(name))
	return [32]byte(h.Sum(nil)), nil
}

// BsecretPayload is the frozen `sep\x01` plaintext payload carried inside a bsecret ciphertext.
type BsecretPayload struct {
	Name        string
	Value       []byte
	Type        string
	NotAfter    uint64
	RotateEvery uint64
	Pad         []byte
}

// EncodePadded encodes the `sep\x01` payload padded to a multiple of BsecretPadBlock (256 bytes).
func (p *BsecretPayload) EncodePadded() ([]byte, error) {
	p.Pad = nil
	b, err := p.encodeOnce()
	if err != nil || len(b)%BsecretPadBlock == 0 {
		return b, err
	}
	for pad := 1; pad <= 2*BsecretPadBlock; pad++ {
		p.Pad = make([]byte, pad)
		b, err = p.encodeOnce()
		if err != nil {
			return nil, err
		}
		if len(b)%BsecretPadBlock == 0 {
			return b, nil
		}
	}
	return nil, errors.New("bsecret: padding failed")
}

func (p *BsecretPayload) encodeOnce() ([]byte, error) {
	val := p.Value
	if val == nil {
		val = []byte{}
	}
	m := cbor.Map{
		{Key: 0, Val: BsecretMagicPayload},
		{Key: 1, Val: p.Name},
		{Key: 2, Val: val},
	}
	if p.Type != "" {
		m = append(m, cbor.Pair{Key: 3, Val: p.Type})
	}
	if p.NotAfter != 0 {
		m = append(m, cbor.Pair{Key: 4, Val: p.NotAfter})
	}
	if p.RotateEvery != 0 {
		m = append(m, cbor.Pair{Key: 5, Val: p.RotateEvery})
	}
	if len(p.Pad) > 0 {
		m = append(m, cbor.Pair{Key: 6, Val: p.Pad})
	}
	return record.Encode(m, nil, BsecretMaxPayload)
}

// DecodeBsecretPayload parses a decrypted `sep\x01` payload.
func DecodeBsecretPayload(raw []byte) (*BsecretPayload, error) {
	f, err := record.Decode(raw, BsecretMaxPayload, 6, BsecretMagicPayload)
	if err != nil {
		return nil, err
	}
	p := &BsecretPayload{}
	if p.Name, err = f.Text(1); err != nil {
		return nil, err
	}
	if p.Value, err = f.BytesN(2, -1); err != nil {
		return nil, err
	}
	if f.Has(3) {
		if p.Type, err = f.Text(3); err != nil {
			return nil, err
		}
	}
	if f.Has(4) {
		if p.NotAfter, err = f.Uint(4, 1, 253402300799); err != nil {
			return nil, err
		}
	}
	if f.Has(5) {
		if p.RotateEvery, err = f.Uint(5, 1, 1<<32-1); err != nil {
			return nil, err
		}
	}
	if f.Has(6) {
		if p.Pad, err = f.BytesN(6, -1); err != nil {
			return nil, err
		}
	}
	return p, nil
}

// BsecretRecord is the frozen `ses\x01` secret carrier record (lightwebinc/bsecret spec §5).
type BsecretRecord struct {
	Crypt      string
	Org        []byte
	Vault      [32]byte
	ID         [32]byte
	Version    uint64
	Previous   [32]byte
	Label      string
	Group      [16]byte
	Epoch      uint64
	EpochID    [32]byte
	Commitment [32]byte
	Hash       [32]byte
	Length     uint64
	Salt       [4]byte
	Segment    uint64
	Created    uint64
	Self       []byte
	Wrap       []byte
	Inline     []byte
	Extra      cbor.Map
}

func (s *BsecretRecord) described() cbor.Map {
	return cbor.Map{
		{Key: 0, Val: BsecretMagicSecret},
		{Key: 1, Val: s.Crypt},
		{Key: 2, Val: append([]byte(nil), s.Org...)},
		{Key: 3, Val: append([]byte(nil), s.Vault[:]...)},
		{Key: 4, Val: append([]byte(nil), s.ID[:]...)},
		{Key: 5, Val: s.Version},
		{Key: 6, Val: append([]byte(nil), s.Previous[:]...)},
		{Key: 7, Val: s.Label},
		{Key: 8, Val: append([]byte(nil), s.Group[:]...)},
		{Key: 9, Val: s.Epoch},
		{Key: 10, Val: append([]byte(nil), s.EpochID[:]...)},
		{Key: 11, Val: append([]byte(nil), s.Commitment[:]...)},
		{Key: 12, Val: append([]byte(nil), s.Hash[:]...)},
		{Key: 13, Val: s.Length},
		{Key: 14, Val: append([]byte(nil), s.Salt[:]...)},
		{Key: 15, Val: s.Segment},
		{Key: 16, Val: s.Created},
	}
}

// ContentID computes SHA-256 of the canonical record without keys 17 (Self), 18 (Wrap), and 19 (Inline).
func (s *BsecretRecord) ContentID() ([32]byte, error) {
	b, err := cbor.Encode(append(s.described(), s.Extra...))
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(b), nil
}

// Encode serializes `ses\x01` canonically.
func (s *BsecretRecord) Encode() ([]byte, error) {
	if _, err := guard.ParsePubKey(s.Org); err != nil {
		return nil, err
	}
	if len(s.Self) != keyed.WrappedKeyLen || len(s.Wrap) != keyed.WrappedKeyLen {
		return nil, errors.New("bsecret: invalid self/epoch wrap length")
	}
	m := s.described()
	m = append(m,
		cbor.Pair{Key: 17, Val: append([]byte(nil), s.Self...)},
		cbor.Pair{Key: 18, Val: append([]byte(nil), s.Wrap...)},
	)
	if len(s.Inline) > 0 {
		m = append(m, cbor.Pair{Key: 19, Val: append([]byte(nil), s.Inline...)})
	}
	return record.Encode(m, s.Extra, BsecretMaxSecretRec)
}

// DecodeBsecretRecord decodes a canonical `ses\x01` record.
func DecodeBsecretRecord(raw []byte) (*BsecretRecord, error) {
	f, err := record.Decode(raw, BsecretMaxSecretRec, 19, BsecretMagicSecret)
	if err != nil {
		return nil, err
	}
	s := &BsecretRecord{Extra: f.Extra}
	if s.Crypt, err = f.Text(1); err != nil {
		return nil, err
	}
	if s.Org, err = f.BytesN(2, 33); err != nil {
		return nil, err
	}
	if _, err := guard.ParsePubKey(s.Org); err != nil {
		return nil, err
	}
	var b []byte
	for _, pair := range []struct {
		key int
		dst *[32]byte
	}{
		{3, &s.Vault}, {4, &s.ID}, {6, &s.Previous}, {10, &s.EpochID}, {11, &s.Commitment}, {12, &s.Hash},
	} {
		if b, err = f.BytesN(uint64(pair.key), 32); err != nil {
			return nil, err
		}
		copy(pair.dst[:], b)
	}
	if s.Version, err = f.Uint(5, 1, 1<<53-1); err != nil {
		return nil, err
	}
	if s.Label, err = f.Text(7); err != nil {
		return nil, err
	}
	if b, err = f.BytesN(8, 16); err != nil {
		return nil, err
	}
	copy(s.Group[:], b)
	if s.Epoch, err = f.Uint(9, 0, 1<<32-1); err != nil {
		return nil, err
	}
	if s.Length, err = f.Uint(13, 1, 1<<27); err != nil {
		return nil, err
	}
	if b, err = f.BytesN(14, 4); err != nil {
		return nil, err
	}
	copy(s.Salt[:], b)
	if s.Segment, err = f.Uint(15, 16, 1<<20); err != nil {
		return nil, err
	}
	if s.Created, err = f.Uint(16, 1, 253402300799); err != nil {
		return nil, err
	}
	if s.Self, err = f.BytesN(17, keyed.WrappedKeyLen); err != nil {
		return nil, err
	}
	if s.Wrap, err = f.BytesN(18, keyed.WrappedKeyLen); err != nil {
		return nil, err
	}
	if f.Has(19) {
		if s.Inline, err = f.BytesRange(19, 1, BsecretMaxInline); err != nil {
			return nil, err
		}
		if uint64(len(s.Inline)) != s.Length || sha256.Sum256(s.Inline) != s.Hash {
			return nil, errors.New("bsecret: inline ciphertext hash/length mismatch")
		}
	}
	return s, nil
}

// SealBsecretInput parameterizes sealing one secret version into a frozen `ses\x01` record.
type SealBsecretInput struct {
	Crypt         string
	OrgPub        []byte
	VaultID       [32]byte
	GroupID       [16]byte
	Epoch         uint64
	EpochID       [32]byte
	EpochSymKey   [32]byte
	Version       uint64
	PrevContentID [32]byte
	Label         string
	Name          string
	Value         []byte
	MediaType     string
}

// SealBsecretRecord encrypts Value into a 256-byte padded `sep\x01` BRC-369 segmented ciphertext and wraps
// the fresh content key both to ownerWallet (`[2, "bsecret self"]`) and to `EpochSymKey` (`"bsecret epoch wrap v1"`).
func SealBsecretRecord(ctx context.Context, ownerWallet sdkwallet.Interface, in SealBsecretInput) (*BsecretRecord, []byte, error) {
	if ownerWallet == nil {
		return nil, nil, errors.New("bsecret: ownerWallet required")
	}
	crypt := NormalizeBsecretCrypt(in.Crypt)
	secID, err := BsecretSecretID(in.VaultID, in.Name)
	if err != nil {
		return nil, nil, err
	}
	payload := &BsecretPayload{
		Name:  in.Name,
		Value: in.Value,
		Type:  in.MediaType,
	}
	padded, err := payload.EncodePadded()
	if err != nil {
		return nil, nil, err
	}
	defer core.ZeroBytes(padded)

	contentKey, err := keyed.SampleKey(nil)
	if err != nil {
		return nil, nil, err
	}
	defer core.Zero32Array(&contentKey)

	salt, err := keyed.SampleSalt(nil)
	if err != nil {
		return nil, nil, err
	}
	ct, err := bsecretSealSegments(contentKey, salt, BsecretDefaultSegLen, padded)
	if err != nil {
		return nil, nil, err
	}
	ver := in.Version
	if ver == 0 {
		ver = 1
	}
	lbl := strings.TrimSpace(in.Label)
	if lbl == "" {
		lbl = "default"
	}
	rec := &BsecretRecord{
		Crypt:      crypt,
		Org:        append([]byte(nil), in.OrgPub...),
		Vault:      in.VaultID,
		ID:         secID,
		Version:    ver,
		Previous:   in.PrevContentID,
		Label:      lbl,
		Group:      in.GroupID,
		Epoch:      in.Epoch,
		EpochID:    in.EpochID,
		Commitment: keyed.Commitment(contentKey),
		Hash:       sha256.Sum256(ct),
		Length:     uint64(len(ct)),
		Salt:       salt,
		Segment:    BsecretDefaultSegLen,
		Created:    uint64(time.Now().Unix()),
	}
	if len(ct) <= BsecretMaxInline {
		rec.Inline = ct
	}
	cid, err := rec.ContentID()
	if err != nil {
		return nil, nil, err
	}
	selfWrap, err := bsecretWrapToSelf(ctx, ownerWallet, cid, contentKey)
	if err != nil {
		return nil, nil, err
	}
	epochWrap, err := keyed.WrapToEpoch(DomainBsecretEpochWrap, in.EpochSymKey, cid, contentKey, nil)
	if err != nil {
		return nil, nil, err
	}
	rec.Self = selfWrap
	rec.Wrap = epochWrap
	return rec, ct, nil
}

// OpenBsecretAsMember verifies and opens a `ses\x01` record using the group epoch's symmetric key (bsecret spec §7.2).
func OpenBsecretAsMember(rec *BsecretRecord, ciphertext []byte, epochSymmetric [32]byte) (*BsecretPayload, error) {
	if rec == nil {
		return nil, errors.New("bsecret: nil record")
	}
	if len(ciphertext) == 0 {
		ciphertext = rec.Inline
	}
	if uint64(len(ciphertext)) != rec.Length || sha256.Sum256(ciphertext) != rec.Hash {
		return nil, errors.New("bsecret: ciphertext hash/length mismatch")
	}
	cid, err := rec.ContentID()
	if err != nil {
		return nil, err
	}
	k, err := keyed.UnwrapFromEpoch(DomainBsecretEpochWrap, epochSymmetric, cid, rec.Wrap, rec.Commitment)
	if err != nil {
		return nil, fmt.Errorf("bsecret: unwrap epoch: %w", err)
	}
	defer core.Zero32Array(&k)
	return openVerifiedBsecretContent(rec, ciphertext, k)
}

// OpenBsecretAsOwner verifies and opens a `ses\x01` record via the owner's BRC-100 wallet self-wrap (`[2, "bsecret self"]`).
func OpenBsecretAsOwner(ctx context.Context, ownerWallet sdkwallet.Interface, rec *BsecretRecord, ciphertext []byte) (*BsecretPayload, error) {
	if ownerWallet == nil || rec == nil {
		return nil, errors.New("bsecret: wallet and record required")
	}
	if len(ciphertext) == 0 {
		ciphertext = rec.Inline
	}
	if uint64(len(ciphertext)) != rec.Length || sha256.Sum256(ciphertext) != rec.Hash {
		return nil, errors.New("bsecret: ciphertext hash/length mismatch")
	}
	cid, err := rec.ContentID()
	if err != nil {
		return nil, err
	}
	k, err := bsecretUnwrapFromSelf(ctx, ownerWallet, cid, rec.Self, rec.Commitment)
	if err != nil {
		return nil, err
	}
	defer core.Zero32Array(&k)
	return openVerifiedBsecretContent(rec, ciphertext, k)
}

func openVerifiedBsecretContent(rec *BsecretRecord, ciphertext []byte, k [32]byte) (*BsecretPayload, error) {
	if err := keyed.CheckScalar(k); err != nil {
		return nil, err
	}
	if keyed.Commitment(k) != rec.Commitment {
		return nil, errors.New("bsecret: content key commitment mismatch")
	}
	pt, err := bsecretOpenSegments(k, rec.Salt, rec.Segment, ciphertext)
	if err != nil {
		return nil, err
	}
	defer core.ZeroBytes(pt)
	p, err := DecodeBsecretPayload(pt)
	if err != nil {
		return nil, err
	}
	wantID, err := BsecretSecretID(rec.Vault, p.Name)
	if err != nil || wantID != rec.ID {
		return nil, errors.New("bsecret: payload name does not match record secret ID")
	}
	return p, nil
}

func bsecretSelfEncArgs(contentID [32]byte) sdkwallet.EncryptionArgs {
	return sdkwallet.EncryptionArgs{
		ProtocolID:   BsecretSelfProtocol,
		KeyID:        base64.StdEncoding.EncodeToString(contentID[:]),
		Counterparty: sdkwallet.Counterparty{Type: sdkwallet.CounterpartyTypeSelf},
	}
}

func bsecretWrapToSelf(ctx context.Context, w sdkwallet.Interface, contentID, k [32]byte) ([]byte, error) {
	if err := keyed.CheckScalar(k); err != nil {
		return nil, err
	}
	res, err := w.Encrypt(ctx, sdkwallet.EncryptArgs{
		EncryptionArgs: bsecretSelfEncArgs(contentID),
		Plaintext:      k[:],
	}, Originator)
	if err != nil {
		return nil, err
	}
	if len(res.Ciphertext) != keyed.WrappedKeyLen {
		return nil, fmt.Errorf("bsecret: unexpected self-wrap length %d", len(res.Ciphertext))
	}
	return res.Ciphertext, nil
}

func bsecretUnwrapFromSelf(ctx context.Context, w sdkwallet.Interface, contentID [32]byte, wrap []byte, commitment [32]byte) ([32]byte, error) {
	if len(wrap) != keyed.WrappedKeyLen {
		return [32]byte{}, errors.New("bsecret: invalid self-wrap length")
	}
	res, err := w.Decrypt(ctx, sdkwallet.DecryptArgs{
		EncryptionArgs: bsecretSelfEncArgs(contentID),
		Ciphertext:     wrap,
	}, Originator)
	if err != nil {
		return [32]byte{}, err
	}
	defer core.ZeroBytes(res.Plaintext)
	return keyed.CheckOpened(res.Plaintext, commitment)
}

func bsecretSealSegments(k [32]byte, salt [4]byte, segment uint64, plaintext []byte) ([]byte, error) {
	sym := keyed.SymmetricKey(k)
	defer core.Zero32Array(&sym)
	blk, err := aes.NewCipher(sym[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	segs := (uint64(len(plaintext)) + segment - 1) / segment
	out := make([]byte, 0, uint64(len(plaintext))+segs*16)
	for i, off := uint64(0), uint64(0); off < uint64(len(plaintext)); i, off = i+1, off+segment {
		end := min(off+segment, uint64(len(plaintext)))
		iv := keyed.SegmentIV(salt, i)
		out = gcm.Seal(out, iv[:], plaintext[off:end], nil)
	}
	return out, nil
}

func bsecretOpenSegments(k [32]byte, salt [4]byte, segment uint64, ciphertext []byte) ([]byte, error) {
	sym := keyed.SymmetricKey(k)
	defer core.Zero32Array(&sym)
	blk, err := aes.NewCipher(sym[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	step := segment + 16
	var out []byte
	for i, off := uint64(0), uint64(0); off < uint64(len(ciphertext)); i, off = i+1, off+step {
		end := min(off+step, uint64(len(ciphertext)))
		if end-off <= 16 {
			return nil, errors.New("bsecret: truncated segment tag")
		}
		iv := keyed.SegmentIV(salt, i)
		var oErr error
		out, oErr = gcm.Open(out, iv[:], ciphertext[off:end], nil)
		if oErr != nil {
			return nil, fmt.Errorf("bsecret: segment %d authentication failed: %w", i, oErr)
		}
	}
	return out, nil
}

// BsecretKVStore persists ciphertext-only `ses\x01` records by `<vault>/<name>` (zero plaintext or keys on disk).
type BsecretKVStore interface {
	GetKV(key string) (string, bool, error)
	SetKV(key, val string) error
}

// PutBsecretVaultSecret seals a secret into a `ses\x01` record wrapped to ownerWallet (`[2, "bsecret self"]`)
// and persists ONLY the ciphertext record in kv (`bsecret_rec:<vault>:<name>`).
func PutBsecretVaultSecret(
	ctx context.Context,
	kv BsecretKVStore,
	ownerWallet sdkwallet.Interface,
	orgPub []byte,
	vaultName, secretName string,
	value []byte,
) (*BsecretRecord, error) {
	if kv == nil || ownerWallet == nil {
		return nil, errors.New("bsecret: kv store and wallet required")
	}
	vClean := strings.ToLower(strings.TrimSpace(vaultName))
	sClean := strings.TrimSpace(secretName)
	if vClean == "" || sClean == "" {
		return nil, errors.New("bsecret: vault and secret name required")
	}
	vaultID := sha256.Sum256([]byte(DomainBsecretVaultID + ":" + vClean))
	hmacRes, err := ownerWallet.CreateHMAC(ctx, sdkwallet.CreateHMACArgs{
		ProtocolID:   BsecretSelfProtocol,
		KeyID:        "local-epoch:" + hex.EncodeToString(vaultID[:]),
		Counterparty: sdkwallet.Counterparty{Type: sdkwallet.CounterpartyTypeSelf},
		Data:         vaultID[:],
	}, Originator)
	if err != nil {
		return nil, fmt.Errorf("bsecret: derive owner-keyed local epoch secret: %w", err)
	}
	epochSym := hmacRes.HMAC
	defer core.Zero32Array(&epochSym)

	var prevCID [32]byte
	ver := uint64(1)
	kvKey := "bsecret_rec:" + vClean + ":" + sClean
	if existingB64, ok, _ := kv.GetKV(kvKey); ok && existingB64 != "" {
		if rawPrev, dErr := base64.StdEncoding.DecodeString(existingB64); dErr == nil {
			if prevRec, pErr := DecodeBsecretRecord(rawPrev); pErr == nil {
				ver = prevRec.Version + 1
				prevCID, _ = prevRec.ContentID()
			}
		}
	}

	rec, _, err := SealBsecretRecord(ctx, ownerWallet, SealBsecretInput{
		Crypt:         NormalizeBsecretCrypt("nektar"),
		OrgPub:        orgPub,
		VaultID:       vaultID,
		Epoch:         1,
		EpochID:       vaultID,
		EpochSymKey:   epochSym,
		Version:       ver,
		PrevContentID: prevCID,
		Label:         "agent",
		Name:          sClean,
		Value:         value,
	})
	if err != nil {
		return nil, err
	}
	encoded, err := rec.Encode()
	if err != nil {
		return nil, err
	}
	if err := kv.SetKV(kvKey, base64.StdEncoding.EncodeToString(encoded)); err != nil {
		return nil, err
	}
	return rec, nil
}

// ParseBsecretURI parses `bsecret://<vault>/<name>` (allowing nested slashes in `<name>`).
func ParseBsecretURI(raw string) (vaultName, secretName string, ok bool) {
	trimmed := strings.TrimSpace(raw)
	rest, found := strings.CutPrefix(trimmed, "bsecret://")
	if !found {
		return "", "", false
	}
	vault, name, hasSlash := strings.Cut(rest, "/")
	vault = strings.ToLower(strings.TrimSpace(vault))
	name = strings.TrimSpace(name)
	if !hasSlash || vault == "" || name == "" || strings.Contains(vault, "..") || strings.ContainsAny(vault, "?#\\@") ||
		strings.Contains(name, "..") || strings.ContainsAny(name, "?#\\") {
		return "", "", false
	}
	return vault, name, true
}

// ResolveBsecretURI resolves `bsecret://<vault>/<name>` strictly in RAM:
//  1. Local ciphertext-only `ses\x01` vault record opened via BRC-100 `ownerWallet` (`[2, "bsecret self"]`).
//  2. Loopback `bsecret serve` HashiCorp Vault KV v2 HTTP daemon (`BSECRET_SERVE_URL`, default `http://127.0.0.1:8250`).
func ResolveBsecretURI(
	ctx context.Context,
	kv BsecretKVStore,
	ownerWallet sdkwallet.Interface,
	httpClient *http.Client,
	uri string,
) ([]byte, error) {
	vaultName, secretName, ok := ParseBsecretURI(uri)
	if !ok {
		return nil, fmt.Errorf("bsecret: invalid URI %q (expected bsecret://<vault>/<name>)", uri)
	}
	if kv != nil && ownerWallet != nil {
		kvKey := "bsecret_rec:" + vaultName + ":" + secretName
		if rawB64, exists, err := kv.GetKV(kvKey); err == nil && exists && rawB64 != "" {
			rawBytes, dErr := base64.StdEncoding.DecodeString(rawB64)
			if dErr != nil {
				return nil, dErr
			}
			rec, rErr := DecodeBsecretRecord(rawBytes)
			if rErr != nil {
				return nil, rErr
			}
			pl, oErr := OpenBsecretAsOwner(ctx, ownerWallet, rec, rec.Inline)
			if oErr != nil {
				return nil, oErr
			}
			return pl.Value, nil
		}
	}
	// Fallback: query loopback `bsecret serve` KV v2 endpoint (`/v1/<mount>/data/<name>`).
	serveBase := strings.TrimRight(strings.TrimSpace(os.Getenv("BSECRET_SERVE_URL")), "/")
	if serveBase == "" {
		serveBase = "http://127.0.0.1:8250"
	}
	parsedServe, uErr := url.Parse(serveBase)
	if uErr != nil || parsedServe.Scheme != "http" || parsedServe.User != nil || parsedServe.RawQuery != "" || parsedServe.Fragment != "" {
		return nil, errors.New("bsecret: BSECRET_SERVE_URL must be a strict loopback http:// URL without userinfo")
	}
	switch strings.ToLower(parsedServe.Hostname()) {
	case "127.0.0.1", "::1", "localhost":
	default:
		return nil, errors.New("bsecret: BSECRET_SERVE_URL must be loopback")
	}
	hc := httpClient
	if hc == nil {
		hc = sysutil.SafeHTTPClientForNetwork("local", 3*time.Second)
	}
	reqCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	targetURL := serveBase + "/v1/" + url.PathEscape(vaultName) + "/data/" + url.PathEscape(secretName)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, targetURL, nil) // #nosec G704 -- loopback-validated serveBase with PathEscape segments
	if err != nil {
		return nil, err
	}
	if tok := strings.TrimSpace(os.Getenv("BSECRET_SERVE_TOKEN")); tok != "" {
		req.Header.Set("X-Vault-Token", tok)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("bsecret: secret %s/%s not in local vault and bsecret serve unreachable: %w", vaultName, secretName, err)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("bsecret: bsecret serve returned HTTP %d for %s/%s", resp.StatusCode, vaultName, secretName)
	}
	var kv2 struct {
		Data struct {
			Data struct {
				Value       string `json:"value"`
				ValueBase64 string `json:"value_base64"`
			} `json:"data"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &kv2); err != nil {
		return nil, err
	}
	if kv2.Data.Data.ValueBase64 != "" {
		return base64.StdEncoding.DecodeString(kv2.Data.Data.ValueBase64)
	}
	if bytes.Equal([]byte(kv2.Data.Data.Value), nil) {
		return nil, errors.New("bsecret: empty secret response")
	}
	return []byte(kv2.Data.Data.Value), nil
}
