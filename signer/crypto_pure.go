//go:build !libsecp256k1 || !cgo

package signer

// CryptoBackend identifies the active secp256k1 implementation used by nektar-signer.
// Default builds are 100% pure-Go CGO_ENABLED=0 using core/ec_consttime.go + dsecp.
// Opt-in CGO libsecp256k1 linkage is isolated strictly to nektar-signer (build tag: libsecp256k1).
func CryptoBackend() string {
	return "pure-go-consttime"
}
