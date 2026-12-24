package core

import (
	"encoding/hex"
	"errors"
	"strings"

	"github.com/lightwebinc/bcommon/cbor"
)

func decodeTransitionV3Pairs(m map[uint64]cbor.Value, tr *TransitionRecord) error {
	var err error
	for _, fld := range []struct {
		key uint64
		dst *string
	}{{13, &tr.FromPhase}, {15, &tr.Symbol}, {17, &tr.ToPhase}, {19, &tr.SignerPub}, {21, &tr.SignatureHex}} {
		if *fld.dst, err = cborOptionalText(m, fld.key); err != nil {
			return err
		}
	}
	return nil
}

func appendTransitionV3Pairs(m cbor.Map, v uint64, tr TransitionRecord) cbor.Map {
	if v >= 2 || tr.FromPhase != "" || tr.Symbol != "" || tr.ToPhase != "" {
		m = append(m, cbor.Pair{Key: uint64(13), Val: tr.FromPhase}, cbor.Pair{Key: uint64(15), Val: tr.Symbol}, cbor.Pair{Key: uint64(17), Val: tr.ToPhase})
	}
	if v >= 3 || tr.SignerPub != "" || tr.SignatureHex != "" {
		if tr.SignerPub != "" {
			m = append(m, cbor.Pair{Key: uint64(19), Val: tr.SignerPub})
		}
		if tr.SignatureHex != "" {
			m = append(m, cbor.Pair{Key: uint64(21), Val: tr.SignatureHex})
		}
	}
	return m
}

var (
	errTransitionSignerMismatch = errors.New("transition: signerPub mismatch")
	errTransitionSigMissing     = errors.New("transition: missing signerPub or signatureHex")
)

func equalFoldTrim(a, b string) bool {
	return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
}

// ComputeLeafV3 computes the domain-separated v3 Merkle leaf binding fragment content AND
// governance/epistemic metadata (RecordClass, Level, Public, Tainted, Distilled, DeltaPatchHash).
// Existing v1/v2 anchored rows continue verifying under ComputeLeaf.
func ComputeLeafV3(f Fragment) []byte {
	hdp := f.HDP
	if len(hdp) == 0 {
		hdp = ComputeHDPV2(f.Data, f.Provenance)
	}
	boolByte := func(b bool) []byte {
		if b {
			return []byte{1}
		}
		return []byte{0}
	}
	return SHA256(Concat(
		TagLeafV3,
		pad32(hdp),
		ComputeEH(f.Ciphertext),
		pad32(f.MPERoot),
		pad32(f.ContentSHA256),
		pad32(f.CommitHash),
		pad32(f.TransitionHash),
		Field([]byte(NormalizeRecordClass(f.RecordClass))),
		U32LE(uint32(max(f.Level, 0))), // #nosec G115 -- clearance level clamped 0..100
		boolByte(f.Public),
		boolByte(f.Tainted),
		boolByte(f.Distilled),
		pad32(f.DeltaPatchHash),
	))
}

// ComputeTransitionSigningDigest computes the domain-separated digest signed by TransitionRecord v3+.
func ComputeTransitionSigningDigest(tr TransitionRecord) ([]byte, error) {
	unsigned := tr
	unsigned.SignatureHex = ""
	unsigned.Hash = nil
	body, err := unsigned.cborBody()
	if err != nil {
		return nil, err
	}
	return HashCBOR([]byte("nektar:transition-sig:v3"), body)
}

// SignTransitionRecord stamps SignerPub and a strict ECDSA signature onto a TransitionRecord.
func SignTransitionRecord(tr *TransitionRecord, signerPubHex string, signFn func(digest []byte) ([]byte, error)) error {
	if tr == nil || signFn == nil {
		return nil
	}
	tr.SignerPub = signerPubHex
	dig, err := ComputeTransitionSigningDigest(*tr)
	if err != nil {
		return err
	}
	sig, err := signFn(dig)
	if err != nil {
		return err
	}
	if len(sig) == 0 {
		return errTransitionSigMissing
	}
	tr.SignatureHex = hex.EncodeToString(sig)
	return nil
}

// VerifyTransitionSignature verifies tr.SignatureHex against tr.SignerPub (or expectedPubHex).
func VerifyTransitionSignature(tr TransitionRecord, expectedPubHex string) error {
	pub := tr.SignerPub
	if expectedPubHex != "" {
		if !equalFoldTrim(pub, expectedPubHex) {
			return errTransitionSignerMismatch
		}
		pub = expectedPubHex
	}
	if pub == "" || tr.SignatureHex == "" {
		return errTransitionSigMissing
	}
	dig, err := ComputeTransitionSigningDigest(tr)
	if err != nil {
		return err
	}
	return FastVerifyStrictHex(pub, tr.SignatureHex, dig)
}
