package wallet

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	sighash "github.com/bsv-blockchain/go-sdk/transaction/sighash"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
)

// agentIdentityPayload is the on-disk schema for a standalone self-custodied agent identity file.
// Raw private keys never leave internal/wallet: external callers receive only sdkwallet.Interface
// and the compressed 66-hex public identity key.
type agentIdentityPayload struct {
	Version     int    `json:"version"`
	WIF         string `json:"wif"`
	IdentityPub string `json:"identityPub"`
}

// CreateAgentIdentityFile atomically generates a fresh self-custodied secp256k1 identity file
// at `path` (0600 + hardened OS ACL) and returns ONLY the lowercase compressed public key hex.
// Fails if `path` already exists so an agent's existing keypair is never clobbered accidentally.
func CreateAgentIdentityFile(path string, mainnet bool) (string, error) {
	clean := strings.TrimSpace(path)
	if clean == "" {
		return "", errors.New("wallet: agent identity output path is required")
	}
	if dir := filepath.Dir(clean); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return "", fmt.Errorf("wallet: mkdir %s: %w", dir, err)
		}
	}
	priv, err := ec.NewPrivateKey()
	if err != nil {
		return "", fmt.Errorf("wallet: generate agent identity key: %w", err)
	}
	defer zeroECKey(priv)

	pubHex := hex.EncodeToString(priv.PubKey().Compressed())
	payload := agentIdentityPayload{
		Version:     1,
		WIF:         EncodeWIFForNetwork(priv, mainnet),
		IdentityPub: pubHex,
	}
	raw, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return "", err
	}
	defer clear(raw)

	fd, err := os.OpenFile(clean, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", fmt.Errorf("wallet: create %s: %w", clean, err)
	}
	_, wErr := fd.Write(raw)
	sErr := fd.Sync()
	cErr := fd.Close()
	if wErr != nil || sErr != nil || cErr != nil {
		_ = os.Remove(clean)
		if wErr != nil {
			return "", fmt.Errorf("wallet: write %s: %w", clean, wErr)
		}
		if sErr != nil {
			return "", fmt.Errorf("wallet: sync %s: %w", clean, sErr)
		}
		return "", fmt.Errorf("wallet: close %s: %w", clean, cErr)
	}
	if err := hardenFileACL(clean); err != nil {
		return "", fmt.Errorf("wallet: harden ACL on %s: %w", clean, err)
	}
	return pubHex, nil
}

// OpenAgentProtoWallet loads a standalone agent identity file and returns a BRC-100
// sdkwallet.Interface (CompletedProtoWallet) plus its compressed 66-hex public identity key.
// Suitable for BRC-103/104 mutual authentication and BRC-78/169 `bbox` KeyRing unsealing
// without exposing raw private keys outside internal/wallet.
func OpenAgentProtoWallet(identityPath string) (sdkwallet.Interface, string, error) {
	clean := strings.TrimSpace(identityPath)
	if clean == "" {
		return nil, "", errors.New("wallet: agent identity path is required")
	}
	raw, err := os.ReadFile(clean)
	if err != nil {
		return nil, "", fmt.Errorf("wallet: read %s: %w", clean, err)
	}
	defer clear(raw)
	if err := hardenFileACL(clean); err != nil {
		return nil, "", fmt.Errorf("wallet: harden ACL on %s: %w", clean, err)
	}
	var payload agentIdentityPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, "", fmt.Errorf("wallet: parse %s: %w", clean, err)
	}
	if strings.TrimSpace(payload.WIF) == "" {
		return nil, "", fmt.Errorf("wallet: %s missing wif", clean)
	}
	priv, err := ec.PrivateKeyFromWif(strings.TrimSpace(payload.WIF))
	if err != nil {
		return nil, "", fmt.Errorf("wallet: decode wif in %s: %w", clean, err)
	}
	pubHex := hex.EncodeToString(priv.PubKey().Compressed())
	if payload.IdentityPub != "" && !strings.EqualFold(strings.TrimSpace(payload.IdentityPub), pubHex) {
		zeroECKey(priv)
		return nil, "", fmt.Errorf("wallet: identityPub mismatch in %s", clean)
	}
	pw, err := sdkwallet.NewCompletedProtoWallet(priv)
	if err != nil {
		zeroECKey(priv)
		return nil, "", fmt.Errorf("wallet: init BRC-100 ProtoWallet: %w", err)
	}
	return pw, pubHex, nil
}

var agentSecpHalfN = new(big.Int).Rsh(ec.S256().N, 1)

// SignAgentIdentitySighash signs a 32-byte BIP-143 sighash using the agent's own self-custodied
// identity file and returns (canonicalLowSDERWithAllForkID, compressedPub33, error).
// Raw private key bytes never escape internal/wallet.
func SignAgentIdentitySighash(identityPath string, sighash32 []byte) ([]byte, []byte, error) {
	if len(sighash32) != 32 {
		return nil, nil, fmt.Errorf("wallet: sighash must be 32 bytes, got %d", len(sighash32))
	}
	clean := strings.TrimSpace(identityPath)
	if clean == "" {
		return nil, nil, errors.New("wallet: agent identity path is required")
	}
	raw, err := os.ReadFile(filepath.Clean(clean)) // #nosec G304 -- explicit CLI agent identity path
	if err != nil {
		return nil, nil, fmt.Errorf("wallet: read %s: %w", clean, err)
	}
	defer clear(raw)
	if err := hardenFileACL(clean); err != nil {
		return nil, nil, fmt.Errorf("wallet: harden ACL on %s: %w", clean, err)
	}
	var payload agentIdentityPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, nil, fmt.Errorf("wallet: parse %s: %w", clean, err)
	}
	priv, err := ec.PrivateKeyFromWif(strings.TrimSpace(payload.WIF))
	if err != nil {
		return nil, nil, fmt.Errorf("wallet: decode wif in %s: %w", clean, err)
	}
	defer zeroECKey(priv)
	sig, err := priv.Sign(sighash32)
	if err != nil {
		return nil, nil, fmt.Errorf("wallet: sign agent sighash: %w", err)
	}
	if sig.S.Cmp(agentSecpHalfN) > 0 {
		sig.S = new(big.Int).Sub(ec.S256().N, sig.S)
	}
	sigWithFlag := append(sig.Serialize(), byte(sighash.AllForkID))
	return sigWithFlag, priv.PubKey().Compressed(), nil
}

