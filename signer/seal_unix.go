//go:build !windows && !darwin

package signer

// NewOSKeySealProvider loads a passphrase-derived key (NEKTAR_SIGNER_PASSPHRASE) or an owner-only
// 0600 wrap key file inside dataDir (honestly labeled in Kind() — plug Linux TPM 2.0 / YubiKey via KeySealProvider).
func NewOSKeySealProvider(dataDir string) (KeySealProvider, error) {
	return newPassphraseOrFileSealProvider(dataDir)
}
