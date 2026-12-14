package core

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	dsecp "github.com/decred/dcrd/dcrec/secp256k1/v4"
)

var (
	tagBRC29DLEQ      = []byte("nektar/brc29-dleq/v1")
	tagBRC29DLEQNonce = []byte("nektar/brc29-dleq-nonce/v1")
)

// BRC29DLEQProof is a 64-byte Chaum-Pedersen Schnorr DLEQ proof binding a buyer's identity pubkey B = b*G
// and a seller's identity pubkey A to the non-secret BRC-29 ECDH point S = b*A without revealing any private key.
// Any third party can verify log_G(B) == log_A(S) and derive P_child = A + HMAC(S, invoice)*G -> P2PKH locking script.
type BRC29DLEQProof struct {
	SharedPointHex     string `json:"sharedPointHex"`
	ProofHex           string `json:"proofHex"`           // 64 bytes: 32-byte e || 32-byte s
	DerivedPayeePubHex string `json:"derivedPayeePubHex"` // 33-byte compressed P_child
}

func secpGeneratorCompressed() [33]byte {
	var one dsecp.ModNScalar
	one.SetInt(1)
	var jac dsecp.JacobianPoint
	dsecp.ScalarBaseMultNonConst(&one, &jac)
	return jacobianToCompressed33(&jac)
}

func jacobianToCompressed33(jac *dsecp.JacobianPoint) [33]byte {
	var copyJac = *jac
	copyJac.ToAffine()
	var comp [33]byte
	if copyJac.Y.IsOdd() {
		comp[0] = 0x03
	} else {
		comp[0] = 0x02
	}
	copyJac.X.PutBytesUnchecked(comp[1:])
	return comp
}

func isJacobianInfinity(jac *dsecp.JacobianPoint) bool {
	if jac == nil || jac.Z.IsZero() {
		return true
	}
	var c = *jac
	c.ToAffine()
	return c.X.IsZero() && c.Y.IsZero()
}

func dleqChallengeScalar(g33, b33, a33, s33, r133, r233 [33]byte) dsecp.ModNScalar {
	h := sha256.New()
	_, _ = h.Write(tagBRC29DLEQ)
	_, _ = h.Write(g33[:])
	_, _ = h.Write(b33[:])
	_, _ = h.Write(a33[:])
	_, _ = h.Write(s33[:])
	_, _ = h.Write(r133[:])
	_, _ = h.Write(r233[:])
	var digest [32]byte
	h.Sum(digest[:0])
	var e dsecp.ModNScalar
	e.SetBytes(&digest)
	return e
}

// BRC29DerivedPubAndScriptFromShared derives the 33-byte compressed child public key and 25-byte P2PKH
// locking script for a BRC-29 recipient basePub given the 33-byte compressed ECDH point shared33.
func BRC29DerivedPubAndScriptFromShared(basePub *dsecp.PublicKey, shared33 []byte, prefix, suffix string) ([]byte, string, error) {
	if basePub == nil || len(shared33) != 33 {
		return nil, "", errors.New("crypto: invalid BRC-29 derivation inputs")
	}
	tweakBuf := brc29InvoiceHMAC(shared33, prefix, suffix)
	defer Zero32Array(&tweakBuf)

	var tweak dsecp.ModNScalar
	tweak.SetBytes(&tweakBuf)
	defer tweak.Zero()

	var tweakJac, baseJac, sumJac dsecp.JacobianPoint
	dsecp.ScalarBaseMultNonConst(&tweak, &tweakJac)
	basePub.AsJacobian(&baseJac)
	dsecp.AddNonConst(&tweakJac, &baseJac, &sumJac)
	if isJacobianInfinity(&sumJac) {
		return nil, "", errors.New("crypto: invalid derived BRC-29 public key")
	}
	comp := jacobianToCompressed33(&sumJac)
	return P2PKHLockScript(Hash160(comp[:])), hex.EncodeToString(comp[:]), nil
}

// ProveBRC29DLEQ proves that senderPriv (with public key B = b*G) computed S = b*A for recipPubHex
// and derives the expected BRC-29 child pubkey for (prefix, suffix) without revealing senderPriv.
func ProveBRC29DLEQ(senderPriv *dsecp.PrivateKey, recipPubHex, prefix, suffix string) (BRC29DLEQProof, error) {
	if senderPriv == nil {
		return BRC29DLEQProof{}, errors.New("crypto: nil sender private key")
	}
	recipPub, a33, err := ParseFastStrictPubKey(strings.ToLower(strings.TrimSpace(recipPubHex)))
	if err != nil {
		return BRC29DLEQProof{}, fmt.Errorf("crypto: invalid recipient pubkey: %w", err)
	}
	s33, err := FastECDHSharedFromPub(senderPriv, recipPub)
	if err != nil {
		return BRC29DLEQProof{}, err
	}

	var b33 [33]byte
	copy(b33[:], senderPriv.PubKey().SerializeCompressed())
	g33 := secpGeneratorCompressed()

	// Hedged CSPRNG + deterministic nonce k in [1, N-1].
	var k dsecp.ModNScalar
	var privBytes [32]byte
	senderPriv.Key.PutBytes(&privBytes)
	defer Zero32Array(&privBytes)

	for range 8 {
		var rnd [32]byte
		if _, err := rand.Read(rnd[:]); err != nil {
			return BRC29DLEQProof{}, fmt.Errorf("crypto: dleq nonce rng: %w", err)
		}
		h := sha256.New()
		_, _ = h.Write(tagBRC29DLEQNonce)
		_, _ = h.Write(rnd[:])
		_, _ = h.Write(privBytes[:])
		_, _ = h.Write(a33[:])
		_, _ = h.Write([]byte(prefix))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(suffix))
		var seed [32]byte
		h.Sum(seed[:0])
		k.SetBytes(&seed)
		Zero32Array(&seed)
		Zero32Array(&rnd)
		if !k.IsZero() {
			break
		}
	}
	defer k.Zero()
	if k.IsZero() {
		return BRC29DLEQProof{}, errors.New("crypto: failed to generate non-zero dleq nonce")
	}

	var r1Jac, aJac, r2Jac dsecp.JacobianPoint
	dsecp.ScalarBaseMultNonConst(&k, &r1Jac)
	recipPub.AsJacobian(&aJac)
	dsecp.ScalarMultNonConst(&k, &aJac, &r2Jac)
	if isJacobianInfinity(&r1Jac) || isJacobianInfinity(&r2Jac) {
		return BRC29DLEQProof{}, errors.New("crypto: degenerate dleq commitment")
	}
	r133 := jacobianToCompressed33(&r1Jac)
	r233 := jacobianToCompressed33(&r2Jac)

	e := dleqChallengeScalar(g33, b33, a33, s33, r133, r233)
	if e.IsZero() {
		return BRC29DLEQProof{}, errors.New("crypto: degenerate zero dleq challenge")
	}

	// s = (k - e*b) mod N  =>  s*G + e*B = R1 and s*A + e*S = R2
	var eb, negEB, s dsecp.ModNScalar
	eb.Set(&e).Mul(&senderPriv.Key)
	negEB.Set(&eb).Negate()
	s.Set(&k).Add(&negEB)
	eb.Zero()
	negEB.Zero()
	if s.IsZero() {
		return BRC29DLEQProof{}, errors.New("crypto: degenerate zero dleq response")
	}

	var proof [64]byte
	e.PutBytesUnchecked(proof[:32])
	s.PutBytesUnchecked(proof[32:])

	_, derivedPubHex, err := BRC29DerivedPubAndScriptFromShared(recipPub, s33[:], prefix, suffix)
	if err != nil {
		return BRC29DLEQProof{}, err
	}
	return BRC29DLEQProof{
		SharedPointHex:     hex.EncodeToString(s33[:]),
		ProofHex:           hex.EncodeToString(proof[:]),
		DerivedPayeePubHex: derivedPubHex,
	}, nil
}

// VerifyBRC29DLEQAndScript verifies a Chaum-Pedersen DLEQ proof that sharedPointHex == b*A for
// senderPubHex (B = b*G) and recipPubHex (A), and returns the canonical 25-byte P2PKH locking script
// and 33-byte derived payee public key hex for BRC-29 (prefix, suffix).
func VerifyBRC29DLEQAndScript(senderPubHex, recipPubHex, prefix, suffix, sharedPointHex, dleqProofHex string) ([]byte, string, error) {
	senderPub, b33, err := ParseFastStrictPubKey(strings.ToLower(strings.TrimSpace(senderPubHex)))
	if err != nil {
		return nil, "", fmt.Errorf("crypto: dleq invalid senderPub: %w", err)
	}
	recipPub, a33, err := ParseFastStrictPubKey(strings.ToLower(strings.TrimSpace(recipPubHex)))
	if err != nil {
		return nil, "", fmt.Errorf("crypto: dleq invalid recipPub: %w", err)
	}
	sharedPub, s33, err := ParseFastStrictPubKey(strings.ToLower(strings.TrimSpace(sharedPointHex)))
	if err != nil {
		return nil, "", fmt.Errorf("crypto: dleq invalid sharedPoint: %w", err)
	}
	proofBytes, err := hex.DecodeString(strings.TrimSpace(dleqProofHex))
	if err != nil || len(proofBytes) != 64 {
		return nil, "", errors.New("crypto: dleq proof must be 64-byte hex")
	}
	var eBytes, sBytes [32]byte
	copy(eBytes[:], proofBytes[:32])
	copy(sBytes[:], proofBytes[32:])

	var e, s dsecp.ModNScalar
	if e.SetBytes(&eBytes) != 0 || e.IsZero() {
		return nil, "", errors.New("crypto: dleq challenge out of range")
	}
	if s.SetBytes(&sBytes) != 0 || s.IsZero() {
		return nil, "", errors.New("crypto: dleq response out of range")
	}

	// R1 = s*G + e*B
	var sG, bJac, eB, r1Jac dsecp.JacobianPoint
	dsecp.ScalarBaseMultNonConst(&s, &sG)
	senderPub.AsJacobian(&bJac)
	dsecp.ScalarMultNonConst(&e, &bJac, &eB)
	dsecp.AddNonConst(&sG, &eB, &r1Jac)
	if isJacobianInfinity(&r1Jac) {
		return nil, "", errors.New("crypto: dleq invalid R1 point")
	}

	// R2 = s*A + e*S
	var aJac, sA, shJac, eS, r2Jac dsecp.JacobianPoint
	recipPub.AsJacobian(&aJac)
	dsecp.ScalarMultNonConst(&s, &aJac, &sA)
	sharedPub.AsJacobian(&shJac)
	dsecp.ScalarMultNonConst(&e, &shJac, &eS)
	dsecp.AddNonConst(&sA, &eS, &r2Jac)
	if isJacobianInfinity(&r2Jac) {
		return nil, "", errors.New("crypto: dleq invalid R2 point")
	}

	g33 := secpGeneratorCompressed()
	r133 := jacobianToCompressed33(&r1Jac)
	r233 := jacobianToCompressed33(&r2Jac)
	wantE := dleqChallengeScalar(g33, b33, a33, s33, r133, r233)
	var wantEBytes [32]byte
	wantE.PutBytesUnchecked(wantEBytes[:])
	if subtle.ConstantTimeCompare(wantEBytes[:], eBytes[:]) != 1 {
		return nil, "", errors.New("crypto: brc29 dleq proof verification failed")
	}
	return BRC29DerivedPubAndScriptFromShared(recipPub, s33[:], prefix, suffix)
}
