// Package artifactsig verifies Nektar domain-separated artifact signatures (BRC-100 / BRC-43
// protocol [1, "nektar"], key "artifact", counterparty anyone) without importing the LightBSV
// overlay stack or go-sdk/wallet (which transitively links stretchr/testify, testing, yaml, and httptest).
// It is the single implementation used by internal/bstack (VerifyArtifactRaw) and the
// SQLite-free offline receipt verifier (internal/verifycore, including its js/wasm browser build).
package artifactsig

import (
	"errors"

	"github.com/kryptokrates/nektar-core/core"
)

const (
	// ProtocolName is the BRC-43 protocol name for Nektar artifact signatures.
	ProtocolName = "nektar"
	// KeyID is the BRC-43 key identifier for Nektar artifact signatures.
	KeyID = "artifact"
	// Originator is the BRC-100 originator label used for verification calls.
	Originator = "nektar"
	// brc43InvoiceNumber is the canonical BRC-43 invoice number for [1, "nektar"] key "artifact".
	brc43InvoiceNumber = "1-" + ProtocolName + "-" + KeyID
)

// VerifyRaw verifies sigHex over DSHA256(tag || canonCBOR) by pubHex, accepting either a direct
// identity-key signature or a BRC-42 derived artifact-key signature (counterparty anyone).
func VerifyRaw(pubHex, sigHex string, tag, canonCBOR []byte) error {
	if len(tag) == 0 || len(canonCBOR) == 0 {
		return errors.New("bstack: domain tag and canonical CBOR required")
	}
	digest := core.DSHA256(core.Concat(tag, canonCBOR))
	if err := core.FastVerifyStrictHex(pubHex, sigHex, digest); err == nil {
		return nil
	} else if errors.Is(err, core.ErrNonCanonicalPubKey) || errors.Is(err, core.ErrNonCanonicalDER) || errors.Is(err, core.ErrHighSSignature) {
		return err
	}
	derivedPubHex, err := core.DeriveBRC42AnyoneChildPubKeyHex(pubHex, brc43InvoiceNumber)
	if err != nil {
		return err
	}
	// BRC-100 VerifySignature hashes Data (here digest) once with SHA-256 before ECDSA Verify.
	if err := core.FastVerifyStrictHex(derivedPubHex, sigHex, core.SHA256(digest)); err != nil {
		return errors.New("bstack: artifact signature invalid")
	}
	return nil
}
