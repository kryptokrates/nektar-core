// Package signer implements the isolated §7 custody broker (arXiv:2506.13246) holding the
// wallet master key, Locked Vault decryption, KeyRing minting, and BSV signing outside
// nektar-memory's address space.
package signer

// KeySealProvider wraps/unwraps signer master key material using OS or hardware protection.
// TPM 2.0, YubiKey, or Secure Enclave providers plug directly into this interface.
type KeySealProvider interface {
	Kind() string
	Seal(purpose, plaintext []byte) ([]byte, error)
	Unseal(purpose, ciphertext []byte) ([]byte, error)
}
