package core

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"runtime"
	"strings"
	"sync"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	dsecp "github.com/decred/dcrd/dcrec/secp256k1/v4"
	decdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

var (
	halfSecp256k1N = new(big.Int).Rsh(ec.S256().N, 1)

	ErrNonCanonicalPubKey = errors.New("crypto: public key must be 33-byte lowercase compressed secp256k1 hex")
	ErrNonCanonicalDER    = errors.New("crypto: non-canonical DER signature (trailing bytes or malformed encoding)")
	ErrHighSSignature     = errors.New("crypto: malleable high-S ECDSA signature rejected")
)

const (
	pubCacheShards       = 64
	pubCacheShardCap     = 128
	brc29InvoicePrefixV2 = "2-3241645161d8-"
)

type pubCacheEntry struct {
	pub   *dsecp.PublicKey
	bytes [33]byte
}

type pubCacheShard struct {
	mu sync.RWMutex
	m  map[string]*pubCacheEntry
}

var (
	fastPubCache     [pubCacheShards]pubCacheShard
	verifiedSigCache [64]struct {
		mu sync.RWMutex
		m  map[[32]byte]struct{}
	}
)

func init() {
	for i := range fastPubCache {
		fastPubCache[i].m = make(map[string]*pubCacheEntry, 32)
	}
	for i := range verifiedSigCache {
		verifiedSigCache[i].m = make(map[[32]byte]struct{}, 64)
	}
}

func pubShardIndex(pubHex string) int {
	if len(pubHex) < 4 {
		return 0
	}
	h := uint32(pubHex[len(pubHex)-1]) ^ (uint32(pubHex[len(pubHex)-2]) << 3) ^ (uint32(pubHex[len(pubHex)-3]) << 6)
	return int(h & (pubCacheShards - 1))
}

// ParseFastStrictPubKey parses a 66-character lowercase hex compressed secp256k1 public key
// (0x02/0x03 prefix) using decred/dcrd/dcrec/secp256k1/v4 with a bounded sharded cache.
func ParseFastStrictPubKey(pubHex string) (*dsecp.PublicKey, [33]byte, error) {
	if len(pubHex) != 66 {
		return nil, [33]byte{}, ErrNonCanonicalPubKey
	}
	sh := &fastPubCache[pubShardIndex(pubHex)]
	sh.mu.RLock()
	if ent, ok := sh.m[pubHex]; ok {
		sh.mu.RUnlock()
		return ent.pub, ent.bytes, nil
	}
	sh.mu.RUnlock()

	if pubHex != strings.ToLower(pubHex) {
		return nil, [33]byte{}, ErrNonCanonicalPubKey
	}
	pubBytes, err := hex.DecodeString(pubHex)
	if err != nil || len(pubBytes) != 33 || (pubBytes[0] != 0x02 && pubBytes[0] != 0x03) {
		return nil, [33]byte{}, ErrNonCanonicalPubKey
	}
	pub, err := dsecp.ParsePubKey(pubBytes)
	if err != nil || pub == nil {
		if err != nil {
			return nil, [33]byte{}, fmt.Errorf("%w: %w", ErrNonCanonicalPubKey, err)
		}
		return nil, [33]byte{}, ErrNonCanonicalPubKey
	}
	var arr [33]byte
	copy(arr[:], pubBytes)
	ent := &pubCacheEntry{pub: pub, bytes: arr}
	sh.mu.Lock()
	if existing, ok := sh.m[pubHex]; ok {
		sh.mu.Unlock()
		return existing.pub, existing.bytes, nil
	}
	if len(sh.m) >= pubCacheShardCap {
		clear(sh.m)
	}
	sh.m[pubHex] = ent
	sh.mu.Unlock()
	return ent.pub, ent.bytes, nil
}

// ParseStrictCompressedPubKey parses a canonical 66-character lowercase hex compressed
// secp256k1 public key (0x02/0x03 prefix), rejecting 65-byte uncompressed/hybrid keys and
// case-variant bypasses of string-keyed maps and rate limiters.
func ParseStrictCompressedPubKey(pubHex string) (*ec.PublicKey, []byte, error) {
	pub, arr, err := ParseFastStrictPubKey(pubHex)
	if err != nil {
		return nil, nil, err
	}
	outBytes := make([]byte, 33)
	copy(outBytes, arr[:])
	return &ec.PublicKey{Curve: ec.S256(), X: pub.X(), Y: pub.Y()}, outBytes, nil
}

// ParseStrictLowSDER parses a DER-encoded ECDSA signature while enforcing:
//  1. Exact DER byte length (rejects trailing bytes silently truncated by go-sdk ParseDERSignature),
//  2. Non-zero R and S within [1, N-1], and
//  3. Low-S canonicality (S <= N/2, BIP-62 / BIP-146) to prevent signature malleability.
func ParseStrictLowSDER(sigHex string) (*ec.Signature, error) {
	sigBytes, err := hex.DecodeString(sigHex)
	if err != nil || len(sigBytes) < 8 || len(sigBytes) > 73 {
		return nil, ErrNonCanonicalDER
	}
	sig, err := ec.ParseDERSignature(sigBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNonCanonicalDER, err)
	}
	if sig == nil || sig.R == nil || sig.S == nil {
		return nil, ErrNonCanonicalDER
	}
	canon := sig.Serialize()
	if !EqualBytes(sigBytes, canon) {
		return nil, ErrNonCanonicalDER
	}
	if sig.R.Sign() <= 0 || sig.R.Cmp(ec.S256().N) >= 0 {
		return nil, ErrNonCanonicalDER
	}
	if sig.S.Sign() <= 0 || sig.S.Cmp(halfSecp256k1N) > 0 {
		return nil, ErrHighSSignature
	}
	return sig, nil
}

// FastSignWithPriv signs a 32-byte digest using decred/dcrd/dcrec/secp256k1/v4/ecdsa.Sign
// (constant-time RFC 6979 nonce + constant-time base-point multiplication + canonical low-S DER).
func FastSignWithPriv(priv *dsecp.PrivateKey, digest32 []byte) ([]byte, error) {
	if priv == nil {
		return nil, errors.New("crypto: nil private key")
	}
	if len(digest32) != 32 {
		return nil, fmt.Errorf("crypto: digest32 must be 32 bytes (got %d)", len(digest32))
	}
	return decdsa.Sign(priv, digest32).Serialize(), nil
}

// isStrictBIP66DER checks canonical minimal DER encoding of an ECDSA signature without heap allocation.
func isStrictBIP66DER(b []byte) bool {
	if len(b) < 8 || len(b) > 72 || b[0] != 0x30 || int(b[1])+2 != len(b) || b[2] != 0x02 {
		return false
	}
	rLen := int(b[3])
	if rLen == 0 || 4+rLen+2 > len(b) {
		return false
	}
	rBytes := b[4 : 4+rLen]
	if (rBytes[0]&0x80) != 0 || (rLen > 1 && rBytes[0] == 0x00 && (rBytes[1]&0x80) == 0) {
		return false
	}
	sPos := 4 + rLen
	if b[sPos] != 0x02 {
		return false
	}
	sLen := int(b[sPos+1])
	if sLen == 0 || sPos+2+sLen != len(b) {
		return false
	}
	sBytes := b[sPos+2:]
	if (sBytes[0]&0x80) != 0 || (sLen > 1 && sBytes[0] == 0x00 && (sBytes[1]&0x80) == 0) {
		return false
	}
	return true
}

// FastVerifyStrictBytes validates canonical 33-byte lowercase compressed pubHex, strict minimal low-S DER sigBytes,
// and verifies the ECDSA signature over digest32 via decred/dcrd/dcrec/secp256k1/v4.
func FastVerifyStrictBytes(pubHex string, sigBytes, digest32 []byte) error {
	if len(digest32) != 32 {
		return fmt.Errorf("crypto: digest must be 32 bytes (got %d)", len(digest32))
	}
	pub, _, err := ParseFastStrictPubKey(pubHex)
	if err != nil {
		return err
	}
	if !isStrictBIP66DER(sigBytes) {
		return ErrNonCanonicalDER
	}
	var cacheBuf [200]byte
	n := copy(cacheBuf[:], "nektar:sigok:v1\x00")
	n += copy(cacheBuf[n:], pubHex)
	cacheBuf[n] = 0
	n++
	n += copy(cacheBuf[n:], sigBytes)
	n += copy(cacheBuf[n:], digest32)
	cacheKey := sha256.Sum256(cacheBuf[:n])
	sigShard := &verifiedSigCache[cacheKey[0]&63]
	sigShard.mu.RLock()
	_, cachedOK := sigShard.m[cacheKey]
	sigShard.mu.RUnlock()
	if cachedOK {
		return nil
	}

	sig, err := decdsa.ParseDERSignature(sigBytes)
	if err != nil || sig == nil {
		if err != nil {
			return fmt.Errorf("%w: %w", ErrNonCanonicalDER, err)
		}
		return ErrNonCanonicalDER
	}
	r := sig.R()
	s := sig.S()
	if r.IsZero() || s.IsZero() {
		return ErrNonCanonicalDER
	}
	if s.IsOverHalfOrder() {
		return ErrHighSSignature
	}
	if !sig.Verify(digest32, pub) {
		return errors.New("crypto: invalid ECDSA signature")
	}
	sigShard.mu.Lock()
	if len(sigShard.m) >= 256 {
		clear(sigShard.m)
	}
	sigShard.m[cacheKey] = struct{}{}
	sigShard.mu.Unlock()
	return nil
}

// FastVerifyStrictHex validates canonical 33-byte lowercase compressed pubHex, strict minimal low-S DER sigHex,
// and verifies the ECDSA signature over digest32 via decred/dcrd/dcrec/secp256k1/v4.
func FastVerifyStrictHex(pubHex, sigHex string, digest32 []byte) error {
	var sigBuf [73]byte
	if len(sigHex) < 16 || len(sigHex) > 146 || len(sigHex)%2 != 0 {
		return ErrNonCanonicalDER
	}
	n, err := hex.Decode(sigBuf[:], []byte(sigHex))
	if err != nil {
		return ErrNonCanonicalDER
	}
	return FastVerifyStrictBytes(pubHex, sigBuf[:n], digest32)
}

// FastECDHSharedFromPub computes the 33-byte compressed ECDH shared point (0x02/0x03 || X)
// directly from an already-parsed *dsecp.PublicKey (avoiding redundant modular square-root decompression).
func FastECDHSharedFromPub(priv *dsecp.PrivateKey, peerPub *dsecp.PublicKey) ([33]byte, error) {
	var out [33]byte
	if priv == nil || peerPub == nil {
		return out, errors.New("crypto: invalid ECDH inputs")
	}
	var peerJac, resJac dsecp.JacobianPoint
	peerPub.AsJacobian(&peerJac)
	dsecp.ScalarMultNonConst(&priv.Key, &peerJac, &resJac)
	resJac.ToAffine()
	if (resJac.X.IsZero() && resJac.Y.IsZero()) || resJac.Z.IsZero() {
		return out, errors.New("crypto: invalid ECDH shared point at infinity")
	}
	if resJac.Y.IsOdd() {
		out[0] = 0x03
	} else {
		out[0] = 0x02
	}
	resJac.X.PutBytesUnchecked(out[1:])
	return out, nil
}

// FastECDHSharedCompressed computes the 33-byte compressed ECDH shared point (0x02/0x03 || X),
// byte-for-byte identical to go-sdk PrivateKey.DeriveSharedSecret(peerPub).Compressed().
func FastECDHSharedCompressed(priv *dsecp.PrivateKey, peerPubCompressed33 []byte) ([]byte, error) {
	if priv == nil || len(peerPubCompressed33) != 33 {
		return nil, errors.New("crypto: invalid ECDH inputs")
	}
	peerPub, err := dsecp.ParsePubKey(peerPubCompressed33)
	if err != nil {
		return nil, err
	}
	arr, err := FastECDHSharedFromPub(priv, peerPub)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 33)
	copy(out, arr[:])
	return out, nil
}

func brc29InvoiceHMAC(shared []byte, prefix, suffix string) [32]byte {
	var out [32]byte
	mac := hmac.New(sha256.New, shared)
	mac.Write([]byte(brc29InvoicePrefixV2))
	mac.Write([]byte(prefix))
	mac.Write([]byte(" "))
	mac.Write([]byte(suffix))
	mac.Sum(out[:0])
	return out
}

// BRC29LockScriptFromShared computes the 25-byte P2PKH BRC-29 locking script from a precomputed
// 33-byte ECDH shared secret and recipient base public key (using fast precomputed G-table base mult).
func BRC29LockScriptFromShared(basePub *dsecp.PublicKey, shared33 []byte, prefix, suffix string) ([]byte, error) {
	tweakBuf := brc29InvoiceHMAC(shared33, prefix, suffix)
	defer Zero32Array(&tweakBuf)
	return brc29LockScriptFromBaseAndTweak(basePub, &tweakBuf)
}

func brc29LockScriptFromBaseAndTweak(basePub *dsecp.PublicKey, tweakBytes *[32]byte) ([]byte, error) {
	var tweak dsecp.ModNScalar
	tweak.SetBytes(tweakBytes)
	defer tweak.Zero()

	var tweakJac, baseJac, sumJac dsecp.JacobianPoint
	dsecp.ScalarBaseMultNonConst(&tweak, &tweakJac)
	basePub.AsJacobian(&baseJac)
	dsecp.AddNonConst(&tweakJac, &baseJac, &sumJac)
	sumJac.ToAffine()
	if (sumJac.X.IsZero() && sumJac.Y.IsZero()) || sumJac.Z.IsZero() {
		return nil, errors.New("crypto: invalid derived BRC-29 public key")
	}
	var comp [33]byte
	if sumJac.Y.IsOdd() {
		comp[0] = 0x03
	} else {
		comp[0] = 0x02
	}
	sumJac.X.PutBytesUnchecked(comp[1:])
	return P2PKHLockScript(Hash160(comp[:])), nil
}

// FastDeriveBRC29LockingScript derives the 25-byte P2PKH locking script for a BRC-29 payment
// from senderRoot to recipPubHex (byte-for-byte identical to go-wallet-toolbox/pkg/brc29.LockForCounterparty).
func FastDeriveBRC29LockingScript(senderRoot *dsecp.PrivateKey, recipPubHex, prefix, suffix string) ([]byte, error) {
	if senderRoot == nil {
		return nil, errors.New("crypto: nil senderRoot")
	}
	recipPub, _, err := ParseFastStrictPubKey(strings.ToLower(strings.TrimSpace(recipPubHex)))
	if err != nil {
		return nil, err
	}
	shared, err := FastECDHSharedFromPub(senderRoot, recipPub)
	if err != nil {
		return nil, err
	}
	defer ZeroBytes(shared[:])
	return BRC29LockScriptFromShared(recipPub, shared[:], prefix, suffix)
}

// FastDeriveBRC29LockingScriptForRecipient computes the recipient's expected 25-byte P2PKH locking script
// for an incoming BRC-29 payment from senderPubHex.
func FastDeriveBRC29LockingScriptForRecipient(recipRoot *dsecp.PrivateKey, senderPubHex, prefix, suffix string) ([]byte, error) {
	if recipRoot == nil {
		return nil, errors.New("crypto: nil recipRoot")
	}
	senderPub, _, err := ParseFastStrictPubKey(strings.ToLower(strings.TrimSpace(senderPubHex)))
	if err != nil {
		return nil, err
	}
	shared, err := FastECDHSharedFromPub(recipRoot, senderPub)
	if err != nil {
		return nil, err
	}
	defer ZeroBytes(shared[:])
	return BRC29LockScriptFromShared(recipRoot.PubKey(), shared[:], prefix, suffix)
}

// FastDeriveBRC29PrivKey derives the spending private key for a BRC-29 output received from senderPubHex.
func FastDeriveBRC29PrivKey(recipRoot *dsecp.PrivateKey, senderPubHex, prefix, suffix string) (*dsecp.PrivateKey, error) {
	if recipRoot == nil {
		return nil, errors.New("crypto: nil recipRoot")
	}
	_, senderBytes, err := ParseFastStrictPubKey(strings.ToLower(strings.TrimSpace(senderPubHex)))
	if err != nil {
		return nil, err
	}
	shared, err := FastECDHSharedCompressed(recipRoot, senderBytes[:])
	if err != nil {
		return nil, err
	}
	defer ZeroBytes(shared)
	tweakBuf := brc29InvoiceHMAC(shared, prefix, suffix)
	defer Zero32Array(&tweakBuf)

	var tweak, derived dsecp.ModNScalar
	tweak.SetBytes(&tweakBuf)
	defer tweak.Zero()
	derived.Set(&recipRoot.Key).Add(&tweak)
	if derived.IsZero() {
		return nil, errors.New("crypto: derived zero BRC-29 private key")
	}
	return dsecp.NewPrivateKey(&derived), nil
}

// DeriveBRC42AnyoneChildPubKeyHex derives the 33-byte lowercase hex BRC-42 public key for
// counterparty="anyone" (scalar 1, so ECDH(1, P) == P) and invoiceNumber without constructing
// any raw PrivateKey object: P' = P + HMAC-SHA256(P_compressed33, invoiceNumber)*G.
func DeriveBRC42AnyoneChildPubKeyHex(pubHex, invoiceNumber string) (string, error) {
	basePub, shared33, err := ParseFastStrictPubKey(pubHex)
	if err != nil {
		return "", err
	}
	var tweakBytes [32]byte
	mac := hmac.New(sha256.New, shared33[:])
	mac.Write([]byte(invoiceNumber))
	mac.Sum(tweakBytes[:0])

	var tweak dsecp.ModNScalar
	if overflow := tweak.SetBytes(&tweakBytes); overflow != 0 || tweak.IsZero() {
		return "", errors.New("crypto: invalid BRC-42 tweak scalar")
	}
	var tweakJac, baseJac, sumJac dsecp.JacobianPoint
	dsecp.ScalarBaseMultNonConst(&tweak, &tweakJac)
	basePub.AsJacobian(&baseJac)
	dsecp.AddNonConst(&tweakJac, &baseJac, &sumJac)
	sumJac.ToAffine()
	if (sumJac.X.IsZero() && sumJac.Y.IsZero()) || sumJac.Z.IsZero() {
		return "", errors.New("crypto: derived BRC-42 public key at infinity")
	}
	var comp [33]byte
	if sumJac.Y.IsOdd() {
		comp[0] = 0x03
	} else {
		comp[0] = 0x02
	}
	sumJac.X.PutBytesUnchecked(comp[1:])
	return hex.EncodeToString(comp[:]), nil
}

// P2PKHLockScript constructs the standard 25-byte P2PKH locking script: OP_DUP OP_HASH160 <20> <pkh> OP_EQUALVERIFY OP_CHECKSIG.
func P2PKHLockScript(pkh20 []byte) []byte {
	out := make([]byte, 25)
	out[0] = 0x76 // OP_DUP
	out[1] = 0xa9 // OP_HASH160
	out[2] = 0x14 // push 20 bytes
	copy(out[3:23], pkh20)
	out[23] = 0x88 // OP_EQUALVERIFY
	out[24] = 0xac // OP_CHECKSIG
	return out
}

// ZeroBytes overwrites b with zeros and prevents dead-store elimination.
func ZeroBytes(b []byte) {
	if len(b) == 0 {
		return
	}
	clear(b)
	runtime.KeepAlive(b)
}

// Zero32Array overwrites a 32-byte secret array with zeros.
func Zero32Array(b *[32]byte) {
	if b == nil {
		return
	}
	clear(b[:])
	runtime.KeepAlive(b)
}
