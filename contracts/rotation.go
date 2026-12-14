package contracts

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"

	"github.com/kryptokrates/nektar-core/core"
)

// DefaultDeprecationHorizonSec is the default 1-year deprecation horizon delta_i (§19 Eq. 1118) when rotating keys.
const DefaultDeprecationHorizonSec int64 = 365 * 24 * 3600

// RotationCert is an anchored dual-signed key-rotation certificate C_U^(i) (§19):
// both P_U^(i-1) (`PrevPubHex`) and P_U^(i) (`NewPubHex`) sign the transition digest,
// proving mutual handover authorization and preventing unilateral rogue key hijacking.
type RotationCert struct {
	Epoch                 uint64 `json:"epoch"`
	PrevPubHex            string `json:"prevPubHex"`                      // 33-byte compressed pubkey hex P_U^(i-1)
	NewPubHex             string `json:"newPubHex"`                       // 33-byte compressed pubkey hex P_U^(i)
	Timestamp             int64  `json:"timestamp"`                       // t_i unix seconds
	DeprecationHorizonSec int64  `json:"deprecationHorizonSec,omitempty"` // delta_i validity horizon in seconds (§19 Eq. 1118)
	PrevSigHex            string `json:"prevSigHex"`                      // DER ECDSA signature under PrevPubHex
	NewSigHex             string `json:"newSigHex"`                       // DER ECDSA signature under NewPubHex
	AnchorTxID            string `json:"anchorTxid,omitempty"`
}

// RotationCertDigest computes the canonical domain-separated 32-byte digest signed by both keys (§19).
func RotationCertDigest(epoch uint64, prevPubHex, newPubHex string, timestamp int64) ([]byte, error) {
	return RotationCertDigestWithHorizon(epoch, prevPubHex, newPubHex, timestamp, 0)
}

// RotationCertDigestWithHorizon computes the dual-signed digest for a RotationCert, committing
// DeprecationHorizonSec under TagRotationCertV2 whenever horizonSec > 0.
func RotationCertDigestWithHorizon(epoch uint64, prevPubHex, newPubHex string, timestamp, horizonSec int64) ([]byte, error) {
	if epoch == 0 {
		return nil, errors.New("contracts: rotation cert epoch must be >= 1")
	}
	if timestamp <= 0 {
		return nil, errors.New("contracts: rotation cert timestamp must be > 0")
	}
	if horizonSec < 0 {
		return nil, errors.New("contracts: rotation cert deprecationHorizonSec must be >= 0")
	}
	_, prevRaw, err := core.ParseStrictCompressedPubKey(strings.TrimSpace(prevPubHex))
	if err != nil {
		return nil, fmt.Errorf("contracts: invalid prevPubHex: %w", err)
	}
	_, newRaw, err := core.ParseStrictCompressedPubKey(strings.TrimSpace(newPubHex))
	if err != nil {
		return nil, fmt.Errorf("contracts: invalid newPubHex: %w", err)
	}
	if strings.EqualFold(strings.TrimSpace(prevPubHex), strings.TrimSpace(newPubHex)) {
		return nil, errors.New("contracts: rotation cert newPubHex must differ from prevPubHex")
	}
	if horizonSec > 0 {
		return core.DSHA256(core.Concat(
			core.TagRotationCertV2,
			core.U64LE(epoch),
			prevRaw,
			newRaw,
			core.U64LE(uint64(timestamp)),
			core.U64LE(uint64(horizonSec)),
		)), nil
	}
	return core.DSHA256(core.Concat(
		core.TagRotationCertV1,
		core.U64LE(epoch),
		prevRaw,
		newRaw,
		core.U64LE(uint64(timestamp)),
	)), nil
}

// RotationCertSpec specifies the parameters for SignRotationCertWithHorizon.
type RotationCertSpec struct {
	Epoch                 uint64
	PrevPubHex            string
	NewPubHex             string
	Timestamp             int64
	DeprecationHorizonSec int64
}

// SignRotationCertWithHorizon constructs and dual-signs a RotationCert with an explicit deprecation horizon delta_i.
func SignRotationCertWithHorizon(
	spec RotationCertSpec,
	signPrev func(digest []byte) ([]byte, error),
	signNew func(digest []byte) ([]byte, error),
) (*RotationCert, error) {
	if signPrev == nil || signNew == nil {
		return nil, errors.New("contracts: both prev and new signers are required for dual-signed RotationCert")
	}
	digest, err := RotationCertDigestWithHorizon(spec.Epoch, spec.PrevPubHex, spec.NewPubHex, spec.Timestamp, spec.DeprecationHorizonSec)
	if err != nil {
		return nil, err
	}
	prevSig, err := signPrev(digest)
	if err != nil || len(prevSig) == 0 {
		return nil, fmt.Errorf("contracts: sign rotation cert with prev key: %w", err)
	}
	newSig, err := signNew(digest)
	if err != nil || len(newSig) == 0 {
		return nil, fmt.Errorf("contracts: sign rotation cert with new key: %w", err)
	}
	cert := &RotationCert{
		Epoch:                 spec.Epoch,
		PrevPubHex:            strings.ToLower(strings.TrimSpace(spec.PrevPubHex)),
		NewPubHex:             strings.ToLower(strings.TrimSpace(spec.NewPubHex)),
		Timestamp:             spec.Timestamp,
		DeprecationHorizonSec: spec.DeprecationHorizonSec,
		PrevSigHex:            hex.EncodeToString(prevSig),
		NewSigHex:             hex.EncodeToString(newSig),
	}
	if err := VerifyRotationCert(*cert); err != nil {
		return nil, err
	}
	return cert, nil
}

// SignRotationCert constructs and dual-signs a RotationCert using caller-provided digest signers
// for P_U^(i-1) and P_U^(i) (so raw private keys never cross custody boundaries).
func SignRotationCert(
	epoch uint64,
	prevPubHex, newPubHex string,
	timestamp int64,
	signPrev func(digest []byte) ([]byte, error),
	signNew func(digest []byte) ([]byte, error),
) (*RotationCert, error) {
	return SignRotationCertWithHorizon(RotationCertSpec{
		Epoch:      epoch,
		PrevPubHex: prevPubHex,
		NewPubHex:  newPubHex,
		Timestamp:  timestamp,
	}, signPrev, signNew)
}

// SignRotationCertKeys is a convenience helper inside the contracts key-custody boundary for signing with *ec.PrivateKey.
func SignRotationCertKeys(epoch uint64, prevKey, newKey *ec.PrivateKey, timestamp int64) (*RotationCert, error) {
	return SignRotationCertKeysWithHorizon(epoch, prevKey, newKey, timestamp, 0)
}

// SignRotationCertKeysWithHorizon signs a RotationCert with an explicit deprecation horizon delta_i inside contracts.
func SignRotationCertKeysWithHorizon(epoch uint64, prevKey, newKey *ec.PrivateKey, timestamp, horizonSec int64) (*RotationCert, error) {
	if prevKey == nil || newKey == nil {
		return nil, errors.New("contracts: nil key in SignRotationCertKeysWithHorizon")
	}
	return SignRotationCertWithHorizon(
		RotationCertSpec{
			Epoch:                 epoch,
			PrevPubHex:            hex.EncodeToString(prevKey.PubKey().Compressed()),
			NewPubHex:             hex.EncodeToString(newKey.PubKey().Compressed()),
			Timestamp:             timestamp,
			DeprecationHorizonSec: horizonSec,
		},
		func(d []byte) ([]byte, error) {
			s, err := prevKey.Sign(d)
			if err != nil {
				return nil, err
			}
			return s.Serialize(), nil
		},
		func(d []byte) ([]byte, error) {
			s, err := newKey.Sign(d)
			if err != nil {
				return nil, err
			}
			return s.Serialize(), nil
		},
	)
}

// VerifyRotationCert verifies both the outgoing (`PrevSigHex`) and incoming (`NewSigHex`) strict DER ECDSA signatures (§19).
func VerifyRotationCert(cert RotationCert) error {
	digest, err := RotationCertDigestWithHorizon(cert.Epoch, cert.PrevPubHex, cert.NewPubHex, cert.Timestamp, cert.DeprecationHorizonSec)
	if err != nil {
		return err
	}
	prevSig, err := hex.DecodeString(strings.TrimSpace(cert.PrevSigHex))
	if err != nil {
		return errors.New("contracts: invalid prevSigHex")
	}
	newSig, err := hex.DecodeString(strings.TrimSpace(cert.NewSigHex))
	if err != nil {
		return errors.New("contracts: invalid newSigHex")
	}
	if err := core.FastVerifyStrictBytes(strings.ToLower(strings.TrimSpace(cert.PrevPubHex)), prevSig, digest); err != nil {
		return fmt.Errorf("contracts: outgoing key signature invalid: %w", err)
	}
	if err := core.FastVerifyStrictBytes(strings.ToLower(strings.TrimSpace(cert.NewPubHex)), newSig, digest); err != nil {
		return fmt.Errorf("contracts: incoming key signature invalid: %w", err)
	}
	return nil
}

// VerifyRotationCertChain verifies an ordered chain C_U^(1)..C_U^(k) rooted at genesisPubHex (§19)
// and returns the active public key hex at the tip of the chain.
func VerifyRotationCertChain(genesisPubHex string, certs []RotationCert) (string, error) {
	return VerifyRotationCertChainAt(genesisPubHex, certs, 0)
}

// VerifyRotationCertChainAt verifies an ordered chain C_U^(1)..C_U^(k) rooted at genesisPubHex
// and enforces deprecation horizons delta_i: each intermediate handover must occur before t_i + delta_i,
// and when useTimeUnix > 0, the active tip key must satisfy t_k <= useTimeUnix <= t_k + delta_k (§19 Eq. 1118).
func VerifyRotationCertChainAt(genesisPubHex string, certs []RotationCert, useTimeUnix int64) (string, error) {
	if _, _, err := core.ParseStrictCompressedPubKey(strings.TrimSpace(genesisPubHex)); err != nil {
		return "", fmt.Errorf("contracts: invalid genesisPubHex: %w", err)
	}
	curPub := strings.ToLower(strings.TrimSpace(genesisPubHex))
	var prevTime int64
	var prevDeadline int64
	for i, c := range certs {
		wantEpoch := uint64(i + 1)
		if c.Epoch != wantEpoch {
			return "", fmt.Errorf("contracts: rotation cert %d epoch = %d, want %d", i, c.Epoch, wantEpoch)
		}
		if !strings.EqualFold(c.PrevPubHex, curPub) {
			return "", fmt.Errorf("contracts: rotation cert %d prevPub %s != current %s", i, c.PrevPubHex, curPub)
		}
		if c.Timestamp < prevTime {
			return "", fmt.Errorf("contracts: rotation cert %d non-monotonic timestamp %d < %d", i, c.Timestamp, prevTime)
		}
		if prevDeadline > 0 && c.Timestamp > prevDeadline {
			return "", fmt.Errorf("contracts: rotation cert %d timestamp %d exceeds prior key deprecation deadline %d", i, c.Timestamp, prevDeadline)
		}
		if err := VerifyRotationCert(c); err != nil {
			return "", fmt.Errorf("contracts: rotation cert %d invalid: %w", i, err)
		}
		curPub = strings.ToLower(strings.TrimSpace(c.NewPubHex))
		prevTime = c.Timestamp
		if c.DeprecationHorizonSec > 0 {
			prevDeadline = c.Timestamp + c.DeprecationHorizonSec
		} else {
			prevDeadline = 0
		}
	}
	if useTimeUnix > 0 && len(certs) > 0 {
		tip := certs[len(certs)-1]
		if useTimeUnix < tip.Timestamp {
			return "", fmt.Errorf("contracts: usage timestamp %d precedes key activation timestamp %d", useTimeUnix, tip.Timestamp)
		}
		if prevDeadline > 0 && useTimeUnix > prevDeadline {
			return "", fmt.Errorf("contracts: usage timestamp %d exceeds key deprecation horizon deadline %d", useTimeUnix, prevDeadline)
		}
	}
	return curPub, nil
}
