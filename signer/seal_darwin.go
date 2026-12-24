//go:build darwin

package signer

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/kryptokrates/nektar-core/core"
)

// NewOSKeySealProvider binds the signer wrap key into the macOS Keychain via /usr/bin/security
// (Kind() == "macos-keychain"). When NEKTAR_SIGNER_PASSPHRASE is set, NEKTAR_SIGNER_KEY_SEAL=file
// is requested, or a headless runner lacks an unlocked Keychain (unless NEKTAR_SIGNER_KEY_SEAL=keychain
// is forced), it falls back cleanly with honest Kind() reporting ("passphrase-hkdf" or "file-key-0600").
func NewOSKeySealProvider(dataDir string) (KeySealProvider, error) {
	mode := strings.ToLower(strings.TrimSpace(os.Getenv("NEKTAR_SIGNER_KEY_SEAL")))
	if os.Getenv("NEKTAR_SIGNER_PASSPHRASE") != "" || mode == "file" || mode == "passphrase" {
		return newPassphraseOrFileSealProvider(dataDir)
	}
	absDir, err := filepath.Abs(dataDir)
	if err != nil {
		absDir = dataDir
	}
	sum := sha256.Sum256([]byte(absDir))
	acct := hex.EncodeToString(sum[:8])
	raw, err := loadOrCreateMacKeychainKey("nektar-signer-wrap-v1", acct)
	if err != nil {
		if mode == "keychain" {
			return nil, fmt.Errorf("signer: macos-keychain required but unavailable: %w", err)
		}
		return newPassphraseOrFileSealProvider(dataDir)
	}
	defer core.ZeroBytes(raw)
	return newSymmetricSealProvider("macos-keychain", raw)
}

func loadOrCreateMacKeychainKey(service, account string) ([]byte, error) {
	out, err := exec.Command("/usr/bin/security", "find-generic-password", "-s", service, "-a", account, "-w").Output() // #nosec G204 -- constant binary + hex account
	if err == nil {
		raw, dErr := hex.DecodeString(strings.TrimSpace(string(out)))
		if dErr == nil && len(raw) == 32 {
			return raw, nil
		}
		return nil, errors.New("corrupt macos keychain key entry")
	}
	raw := make([]byte, 32)
	if _, rErr := rand.Read(raw); rErr != nil {
		return nil, rErr
	}
	val := hex.EncodeToString(raw)
	if addErr := exec.Command("/usr/bin/security", "add-generic-password", "-U", "-s", service, "-a", account, "-w", val).Run(); addErr != nil { // #nosec G204 -- constant binary + hex key
		core.ZeroBytes(raw)
		return nil, addErr
	}
	return raw, nil
}
