//go:build libsecp256k1 && cgo

package signer

// CryptoBackend identifies the opt-in CGO libsecp256k1 backend slot confined strictly to nektar-signer.
// Operators enabling this tag must supply audited system bitcoin-core/libsecp256k1 headers and
// differential parity verification against core.ScalarMultConstTime before production use.
func CryptoBackend() string {
	return "libsecp256k1-cgo-seam-unlinked"
}
