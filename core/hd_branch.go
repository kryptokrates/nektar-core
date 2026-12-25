package core

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
)

var tagBranchSegV1 = []byte("nektar:branch-seg:v1:")

// NormalizeBranchTopicPath canonicalizes a slash-separated DAG topic branch path
// (e.g. "projects/nektar/auth" -> "projects/nektar/auth", ["projects", "nektar", "auth"]).
// Empty or "/" represents the Space root ("", nil). Rejects "..", ".", colons, and control chars.
func NormalizeBranchTopicPath(raw string) (string, []string, error) {
	s := strings.TrimSpace(strings.ReplaceAll(raw, "\\", "/"))
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f || s[i] == ':' {
			return "", nil, fmt.Errorf("core: invalid character in branch path %q", raw)
		}
	}
	s = strings.Trim(s, "/")
	if s == "" {
		return "", nil, nil
	}
	parts := strings.Split(s, "/")
	segs := make([]string, 0, len(parts))
	for _, p := range parts {
		clean := strings.ToLower(strings.TrimSpace(p))
		if clean == "" || clean == "." || clean == ".." {
			return "", nil, fmt.Errorf("core: invalid segment %q in branch path %q", p, raw)
		}
		segs = append(segs, clean)
	}
	return strings.Join(segs, "/"), segs, nil
}

// PubHexFromScalarSeed derives a valid non-zero secp256k1 compressed public key from a 32-byte seed
// while keeping ec.PrivateKeyFromBytes strictly inside allowlisted package core.
func PubHexFromScalarSeed(seed [32]byte) (string, error) {
	curveN := ec.S256().N
	k := new(big.Int).SetBytes(seed[:])
	k.Mod(k, new(big.Int).Sub(curveN, big.NewInt(1)))
	k.Add(k, big.NewInt(1))
	var scalar [32]byte
	k.FillBytes(scalar[:])
	defer Zero32Array(&scalar)
	_, pub := ec.PrivateKeyFromBytes(scalar[:])
	if pub == nil {
		return "", errors.New("core: nil derived branch root pubkey")
	}
	return hex.EncodeToString(pub.Compressed()), nil
}

func branchChildTweak(parentPub *ec.PublicKey, chainCode [32]byte, seg string) (*big.Int, [32]byte, error) {
	var nextCC [32]byte
	segHash := sha256.Sum256(append(append([]byte(nil), tagBranchSegV1...), []byte(seg)...))
	mac := hmac.New(sha512.New, chainCode[:])
	_, _ = mac.Write(parentPub.Compressed())
	_, _ = mac.Write(segHash[:])
	sum := mac.Sum(nil)
	defer ZeroBytes(sum)

	curveN := ec.S256().N
	delta := new(big.Int).SetBytes(sum[:32])
	if delta.Sign() == 0 || delta.Cmp(curveN) >= 0 {
		delta.Mod(delta, curveN)
	}
	if delta.Sign() == 0 {
		return nil, nextCC, errors.New("core: degenerate zero HD branch tweak")
	}
	copy(nextCC[:], sum[32:64])
	return delta, nextCC, nil
}

// DeriveBranchChildPub derives one non-hardened child node public key P_child = P_parent + delta*G
// and child chainCode along DAG segment `seg` (`m / Hash(seg)`).
func DeriveBranchChildPub(parentPubHex string, chainCode [32]byte, seg string) (string, [32]byte, error) {
	var zeroCC [32]byte
	parentPub, _, err := ParseStrictCompressedPubKey(strings.ToLower(strings.TrimSpace(parentPubHex)))
	if err != nil {
		return "", zeroCC, fmt.Errorf("core: invalid branch parent pubkey: %w", err)
	}
	delta, nextCC, err := branchChildTweak(parentPub, chainCode, seg)
	if err != nil {
		return "", zeroCC, err
	}
	var deltaBytes [32]byte
	delta.FillBytes(deltaBytes[:])
	defer Zero32Array(&deltaBytes)
	_, tweakPub := ec.PrivateKeyFromBytes(deltaBytes[:])

	cx, cy := ec.S256().Add(parentPub.X, parentPub.Y, tweakPub.X, tweakPub.Y)
	if cx == nil || cy == nil || (cx.Sign() == 0 && cy.Sign() == 0) || !ec.S256().IsOnCurve(cx, cy) {
		return "", zeroCC, errors.New("core: invalid derived branch child curve point")
	}
	childPub := &ec.PublicKey{Curve: ec.S256(), X: cx, Y: cy}
	return hex.EncodeToString(childPub.Compressed()), nextCC, nil
}

// DeriveBranchPathPub walks `m / Hash(seg_1) / ... / Hash(seg_k)` from (rootPubHex, rootChainCode).
func DeriveBranchPathPub(rootPubHex string, rootChainCode [32]byte, segments []string) (string, [32]byte, error) {
	curPub := strings.ToLower(strings.TrimSpace(rootPubHex))
	if _, _, err := ParseStrictCompressedPubKey(curPub); err != nil {
		return "", [32]byte{}, err
	}
	curCC := rootChainCode
	for _, seg := range segments {
		var err error
		curPub, curCC, err = DeriveBranchChildPub(curPub, curCC, seg)
		if err != nil {
			return "", [32]byte{}, err
		}
	}
	return curPub, curCC, nil
}

// DeriveBranchPathPriv derives a scoped sub-branch private signing scalar k_branch = (k_root + sum(tweaks)) mod N
// strictly for DAG path `segments`, enabling sub-agent append delegation without exposing k_root.
func DeriveBranchPathPriv(rootPrivHex string, rootChainCode [32]byte, segments []string) (string, string, [32]byte, error) {
	var zeroCC [32]byte
	rawPriv, err := hex.DecodeString(strings.TrimSpace(rootPrivHex))
	if err != nil || len(rawPriv) != 32 {
		return "", "", zeroCC, errors.New("core: rootPrivHex must be 32-byte hex")
	}
	defer ZeroBytes(rawPriv)
	curveN := ec.S256().N
	curPriv := new(big.Int).SetBytes(rawPriv)
	if curPriv.Sign() <= 0 || curPriv.Cmp(curveN) >= 0 {
		return "", "", zeroCC, errors.New("core: rootPrivHex out of secp256k1 scalar range")
	}
	_, curPubObj := ec.PrivateKeyFromBytes(rawPriv)
	curCC := rootChainCode
	for _, seg := range segments {
		delta, nextCC, tErr := branchChildTweak(curPubObj, curCC, seg)
		if tErr != nil {
			return "", "", zeroCC, tErr
		}
		curPriv.Add(curPriv, delta)
		curPriv.Mod(curPriv, curveN)
		if curPriv.Sign() == 0 {
			return "", "", zeroCC, errors.New("core: degenerate zero child branch private key")
		}
		var tmp [32]byte
		curPriv.FillBytes(tmp[:])
		_, curPubObj = ec.PrivateKeyFromBytes(tmp[:])
		Zero32Array(&tmp)
		curCC = nextCC
	}
	var outBytes [32]byte
	curPriv.FillBytes(outBytes[:])
	defer Zero32Array(&outBytes)
	return hex.EncodeToString(outBytes[:]), hex.EncodeToString(curPubObj.Compressed()), curCC, nil
}

// SignDigestWithBranchPriv signs digest32 using a derived 32-byte hex sub-branch key inside allowlisted core.
func SignDigestWithBranchPriv(branchPrivHex string, digest32 []byte) ([]byte, string, error) {
	if len(digest32) != 32 {
		return nil, "", errors.New("core: digest32 must be 32 bytes")
	}
	raw, err := hex.DecodeString(strings.TrimSpace(branchPrivHex))
	if err != nil || len(raw) != 32 {
		return nil, "", errors.New("core: invalid 32-byte branchPrivHex")
	}
	defer ZeroBytes(raw)
	priv, pub := ec.PrivateKeyFromBytes(raw)
	sig, err := priv.Sign(digest32)
	if err != nil {
		return nil, "", err
	}
	return sig.Serialize(), hex.EncodeToString(pub.Compressed()), nil
}
