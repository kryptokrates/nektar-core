package wallet

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"

	"github.com/kryptokrates/nektar-core/core"

	"github.com/kryptokrates/nektar-core/protocol"
)

const recoverySharePrefix = "nktshare1"

// GF(256) arithmetic over Rijndael irreducible polynomial x^8 + x^4 + x^3 + x + 1 (0x11b).
func gf256Add(a, b byte) byte { return a ^ b }

func gf256Mul(a, b byte) byte {
	var p byte
	for range 8 {
		mask := 0 - (b & 1)
		p ^= a & mask
		hi := 0 - ((a >> 7) & 1)
		a = (a << 1) ^ (0x1b & hi)
		b >>= 1
	}
	return p
}

func gf256Inv(a byte) byte {
	// Branchless straight-line a^(254) in GF(2^8) by Fermat's Little Theorem (0^254 == 0).
	// 254 = 2 + 4 + 8 + 16 + 32 + 64 + 128.
	a2 := gf256Mul(a, a)
	a4 := gf256Mul(a2, a2)
	a8 := gf256Mul(a4, a4)
	a16 := gf256Mul(a8, a8)
	a32 := gf256Mul(a16, a16)
	a64 := gf256Mul(a32, a32)
	a128 := gf256Mul(a64, a64)
	res := gf256Mul(a2, a4)
	res = gf256Mul(res, a8)
	res = gf256Mul(res, a16)
	res = gf256Mul(res, a32)
	res = gf256Mul(res, a64)
	return gf256Mul(res, a128)
}

func evalGF256Poly(coeffs []byte, x byte) byte {
	var y byte
	for _, coeff := range slices.Backward(coeffs) {
		y = gf256Add(gf256Mul(y, x), coeff)
	}
	return y
}

// SplitRecoverySeed splits a secret seed (e.g. 32-byte secp256k1 root key) into `total` Shamir GF(256)
// threshold shares requiring `threshold` shares to reconstruct, cryptographically tagged with BSV network
// ("main" vs "test") and a 4-byte DSHA256 integrity checksum.
func SplitRecoverySeed(secret []byte, threshold, total int, network string) ([]string, error) {
	if len(secret) == 0 || len(secret) > 256 {
		return nil, errors.New("wallet: recovery secret length must be 1..256 bytes")
	}
	if threshold < 2 || total < threshold || total > 16 {
		return nil, fmt.Errorf("wallet: invalid threshold %d of %d (require 2 <= threshold <= total <= 16)", threshold, total)
	}
	spec := protocol.SpecForNetwork(network)
	netTag := spec.Short // "main" | "test" | "reg"

	shareBytes := make([][]byte, total)
	for i := range total {
		shareBytes[i] = make([]byte, len(secret))
	}
	coeffs := make([]byte, threshold)
	defer clear(coeffs)

	for byteIdx, secretByte := range secret {
		coeffs[0] = secretByte
		if _, err := rand.Read(coeffs[1:]); err != nil {
			return nil, fmt.Errorf("wallet: sample GF(256) polynomial: %w", err)
		}
		for sIdx := range total {
			x := byte(sIdx + 1)
			shareBytes[sIdx][byteIdx] = evalGF256Poly(coeffs, x)
		}
	}

	out := make([]string, total)
	for sIdx := range total {
		x := sIdx + 1
		hdr := fmt.Sprintf("%s:%s:%d:%d:", recoverySharePrefix, netTag, x, threshold)
		chk := core.DSHA256(append([]byte(hdr), shareBytes[sIdx]...))[:4]
		payload := append(append([]byte(nil), shareBytes[sIdx]...), chk...)
		out[sIdx] = hdr + hex.EncodeToString(payload)
		clear(shareBytes[sIdx])
	}
	return out, nil
}

// CombineRecoverySeed reconstructs a secret from `>= threshold` Shamir GF(256) shares, strictly enforcing
// checksum integrity and network isolation (returning core.ErrCrossNetworkWIF on network mismatch).
func CombineRecoverySeed(shares []string, expectedNetwork string) ([]byte, error) {
	if len(shares) < 2 {
		return nil, errors.New("wallet: at least 2 recovery shares are required")
	}
	wantNet := ""
	if strings.TrimSpace(expectedNetwork) != "" {
		wantNet = protocol.SpecForNetwork(expectedNetwork).Short
	}

	type parsedShare struct {
		x    byte
		data []byte
	}
	var parsed []parsedShare
	seenIdx := make(map[byte]int)
	var threshold int
	var shareNet string
	var secretLen int

	for _, raw := range shares {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		parts := strings.Split(s, ":")
		if len(parts) != 5 || parts[0] != recoverySharePrefix {
			return nil, errors.New("wallet: malformed recovery share format")
		}
		netTag := parts[1]
		if wantNet != "" && wantNet != "mem" && netTag != "mem" && netTag != wantNet {
			return nil, fmt.Errorf("%w: recovery share network %q does not match target network %q", protocol.ErrCrossNetworkWIF, netTag, wantNet)
		}
		if shareNet == "" {
			shareNet = netTag
		} else if shareNet != netTag {
			return nil, fmt.Errorf("%w: mixed networks (%q vs %q) in recovery shares", protocol.ErrCrossNetworkWIF, shareNet, netTag)
		}
		xInt, xErr := strconv.Atoi(parts[2])
		tInt, tErr := strconv.Atoi(parts[3])
		if xErr != nil || tErr != nil || xInt < 1 || xInt > 255 || tInt < 2 || tInt > 16 {
			return nil, errors.New("wallet: invalid share index or threshold")
		}
		if threshold == 0 {
			threshold = tInt
		} else if threshold != tInt {
			return nil, errors.New("wallet: mismatched threshold across recovery shares")
		}
		bodyWithChk, hErr := hex.DecodeString(parts[4])
		if hErr != nil || len(bodyWithChk) < 5 {
			return nil, errors.New("wallet: invalid hex payload in recovery share")
		}
		body := bodyWithChk[:len(bodyWithChk)-4]
		gotChk := bodyWithChk[len(bodyWithChk)-4:]
		hdr := fmt.Sprintf("%s:%s:%d:%d:", recoverySharePrefix, netTag, xInt, tInt)
		wantChk := core.DSHA256(append([]byte(hdr), body...))[:4]
		if !core.EqualBytes(gotChk, wantChk) {
			return nil, errors.New("wallet: recovery share checksum mismatch (corrupted share)")
		}
		if secretLen == 0 {
			secretLen = len(body)
		} else if secretLen != len(body) {
			return nil, errors.New("wallet: mismatched payload length across recovery shares")
		}
		xb := byte(xInt)
		if prevIdx, exists := seenIdx[xb]; exists {
			if !bytes.Equal(parsed[prevIdx].data, body) {
				return nil, fmt.Errorf("wallet: conflicting duplicate recovery share index %d", xb)
			}
			continue
		}
		seenIdx[xb] = len(parsed)
		parsed = append(parsed, parsedShare{x: xb, data: body})
	}
	if len(parsed) < threshold {
		return nil, fmt.Errorf("wallet: insufficient unique shares: got %d, require threshold %d", len(parsed), threshold)
	}
	used := parsed[:threshold]
	secret := make([]byte, secretLen)
	for byteIdx := range secretLen {
		// Lagrange interpolation at x = 0 in GF(256).
		var accum byte
		for i := range threshold {
			num := byte(1)
			den := byte(1)
			xi := used[i].x
			for j := range threshold {
				if i == j {
					continue
				}
				xj := used[j].x
				num = gf256Mul(num, xj)
				den = gf256Mul(den, gf256Add(xi, xj))
			}
			basis := gf256Mul(num, gf256Inv(den))
			accum = gf256Add(accum, gf256Mul(used[i].data[byteIdx], basis))
		}
		secret[byteIdx] = accum
	}
	return secret, nil
}

// SplitIdentityFile reads <walletDir>/identity.json without leaking raw *ec.PrivateKey outside internal/wallet
// and returns Shamir GF(256) threshold shares tagged with network ("main" vs "test").
func SplitIdentityFile(walletDir, network string, threshold, total int) (string, []string, error) {
	idPath := filepath.Join(walletDir, "identity.json")
	priv, err := loadIdentityFile(idPath)
	if err != nil {
		return "", nil, err
	}
	defer zeroECKey(priv)
	pubHex := hex.EncodeToString(priv.PubKey().Compressed())
	rawSeed := priv.Serialize()
	defer clear(rawSeed)
	shares, err := SplitRecoverySeed(rawSeed, threshold, total, network)
	if err != nil {
		return "", nil, err
	}
	return pubHex, shares, nil
}

// RestoreIdentityFromShares reconstructs a 32-byte secp256k1 root key from Shamir GF(256) shares,
// enforces target network match, and atomically writes <walletDir>/identity.json (refusing to clobber
// an existing different root key unless overwrite is true).
func RestoreIdentityFromShares(walletDir, network string, shares []string, overwrite bool) (string, error) {
	rawSeed, err := CombineRecoverySeed(shares, network)
	if err != nil {
		return "", err
	}
	defer clear(rawSeed)
	if len(rawSeed) != 32 {
		return "", fmt.Errorf("wallet: expected 32-byte secp256k1 root seed, got %d bytes", len(rawSeed))
	}
	priv, pub := ec.PrivateKeyFromBytes(rawSeed)
	if priv == nil || pub == nil {
		return "", errors.New("wallet: failed to reconstruct secp256k1 key from shares")
	}
	defer zeroECKey(priv)
	pubHex := hex.EncodeToString(pub.Compressed())

	if err := os.MkdirAll(walletDir, 0o700); err != nil {
		return "", fmt.Errorf("wallet: mkdir %s: %w", walletDir, err)
	}
	idPath := filepath.Join(walletDir, "identity.json")
	if existing, lErr := loadIdentityFile(idPath); lErr == nil && existing != nil {
		exPub := hex.EncodeToString(existing.PubKey().Compressed())
		zeroECKey(existing)
		if exPub == pubHex {
			return pubHex, nil
		}
		if !overwrite {
			return "", fmt.Errorf("wallet: %s already contains a different identity (%s); pass --overwrite to replace", idPath, exPub)
		}
	}
	mainnet := protocol.NormalizeNetwork(network) == "main"
	doc := identityFile{WIF: EncodeWIFForNetwork(priv, mainnet)}
	rawJSON, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "", err
	}
	defer clear(rawJSON)
	tmpPath := idPath + ".recover.tmp"
	if err := os.WriteFile(tmpPath, rawJSON, 0o600); err != nil {
		return "", err
	}
	_ = hardenFileACL(tmpPath)
	if err := os.Rename(tmpPath, idPath); err != nil {
		_ = os.Remove(tmpPath)
		return "", err
	}
	_ = hardenFileACL(idPath)
	return pubHex, nil
}
