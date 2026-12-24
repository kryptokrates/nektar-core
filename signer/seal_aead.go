//go:build !windows

package signer

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/sysutil"
)

type symmetricSealProvider struct {
	kind string
	key  [32]byte
}

func newSymmetricSealProvider(kind string, raw []byte) (KeySealProvider, error) {
	if len(raw) != 32 {
		return nil, errors.New("signer: base seal key must be 32 bytes")
	}
	p := &symmetricSealProvider{kind: kind}
	copy(p.key[:], raw)
	return p, nil
}

func newPassphraseOrFileSealProvider(dataDir string) (KeySealProvider, error) {
	if pass := os.Getenv("NEKTAR_SIGNER_PASSPHRASE"); pass != "" {
		k, err := hkdf.Key(sha256.New, []byte(pass), []byte("nektar-signer-v1"), "wrap-key", 32)
		if err != nil {
			return nil, err
		}
		defer core.ZeroBytes(k)
		return newSymmetricSealProvider("passphrase-hkdf", k)
	}
	if dataDir == "" {
		return nil, errors.New("signer: dataDir required when NEKTAR_SIGNER_PASSPHRASE is unset")
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	kp := filepath.Join(dataDir, "signer-wrap.key")
	raw, err := os.ReadFile(kp)
	if errors.Is(err, os.ErrNotExist) {
		raw = make([]byte, 32)
		if _, rErr := rand.Read(raw); rErr != nil {
			return nil, rErr
		}
		if wErr := os.WriteFile(kp, raw, 0o600); wErr != nil {
			return nil, wErr
		}
		_ = sysutil.HardenSecretFileACL(kp)
	} else if err != nil {
		return nil, err
	}
	defer core.ZeroBytes(raw)
	if len(raw) != 32 {
		return nil, errors.New("signer: corrupt signer-wrap.key length")
	}
	return newSymmetricSealProvider("file-key-0600", raw)
}

func (p *symmetricSealProvider) Kind() string { return p.kind }

func derivePurposeKey(baseKey, purpose []byte) ([]byte, error) {
	if len(baseKey) != 32 {
		return nil, errors.New("signer: base seal key must be 32 bytes")
	}
	return hkdf.Key(sha256.New, baseKey, nil, "nektar:signer:seal:"+string(purpose), 32)
}

func (p *symmetricSealProvider) Seal(purpose, plaintext []byte) ([]byte, error) {
	dk, err := derivePurposeKey(p.key[:], purpose)
	if err != nil {
		return nil, err
	}
	defer core.ZeroBytes(dk)
	blk, err := aes.NewCipher(dk)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return aead.Seal(nonce, nonce, plaintext, purpose), nil
}

func (p *symmetricSealProvider) Unseal(purpose, ciphertext []byte) ([]byte, error) {
	dk, err := derivePurposeKey(p.key[:], purpose)
	if err != nil {
		return nil, err
	}
	defer core.ZeroBytes(dk)
	blk, err := aes.NewCipher(dk)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	ns := aead.NonceSize()
	if len(ciphertext) < ns {
		return nil, errors.New("signer: truncated sealed blob")
	}
	return aead.Open(nil, ciphertext[:ns], ciphertext[ns:], purpose)
}
