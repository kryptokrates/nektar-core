package core

import (
	"encoding/hex"
	"errors"
	"strings"

	"github.com/lightwebinc/bcommon/cbor"
)

func decodeTransitionExtraPairs(m map[uint64]cbor.Value, tr *TransitionRecord) error {
	var err error
	for _, fld := range []struct {
		key uint64
		dst *string
	}{{13, &tr.FromPhase}, {15, &tr.Symbol}, {17, &tr.ToPhase}, {19, &tr.SignerPub}, {21, &tr.SignatureHex}} {
		if *fld.dst, err = cborOptionalText(m, fld.key); err != nil {
			return err
		}
	}
	if v, ok := m[23]; ok {
		sv, okU := v.(uint64)
		if !okU {
			return errors.New("transition: cbor field 23 expected uint64")
		}
		tr.StateVersion = sv
	}
	return nil
}

func appendTransitionExtraPairs(m cbor.Map, tr TransitionRecord) cbor.Map {
	if tr.FromPhase != "" || tr.Symbol != "" || tr.ToPhase != "" {
		m = append(m, cbor.Pair{Key: uint64(13), Val: tr.FromPhase}, cbor.Pair{Key: uint64(15), Val: tr.Symbol}, cbor.Pair{Key: uint64(17), Val: tr.ToPhase})
	}
	if tr.SignerPub != "" {
		m = append(m, cbor.Pair{Key: uint64(19), Val: tr.SignerPub})
	}
	if tr.SignatureHex != "" {
		m = append(m, cbor.Pair{Key: uint64(21), Val: tr.SignatureHex})
	}
	if tr.StateVersion > 0 {
		m = append(m, cbor.Pair{Key: uint64(23), Val: tr.StateVersion})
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

// ComputeTransitionSigningDigest computes the domain-separated digest signed by TransitionRecord.
func ComputeTransitionSigningDigest(tr TransitionRecord) ([]byte, error) {
	unsigned := tr
	unsigned.SignatureHex = ""
	unsigned.Hash = nil
	body, err := unsigned.cborBody()
	if err != nil {
		return nil, err
	}
	return HashCBOR([]byte("nektar:transition-sig"), body)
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

// LeafFormatFingerprint returns a deterministic non-branching digest identifying the active
// ComputeLeaf preimage layout so diagnostics can distinguish pre-cutover unanchored DBs from tamper.
func LeafFormatFingerprint() string {
	return ToHex(SHA256(Concat(
		[]byte("nektar:leaf-format:"),
		TagLeaf,
		[]byte("hdp|eh|mpe|content|commit|transition|recordClass|level|public|tainted|distilled|deltaPatchHash"),
	)))
}
