package wallet

import (
	"errors"
	"strings"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
)

// DeriveSigningBRC29PayeePubKey derives the unique BRC-29 payee public key when a buyer addressed
// a BRC-29 payment to this node's provenance SigningPubKey (`[1, "nektar provenance"]`, `"default"`)
// rather than its root IdentityPubHex. Raw private key derivation stays strictly confined to package wallet.
func (e *Engine) DeriveSigningBRC29PayeePubKey(senderPubHex, keyID string) (*ec.PublicKey, error) {
	if e == nil {
		return nil, errors.New("wallet: nil engine")
	}
	e.keyMu.RLock()
	rk := e.rootKey
	e.keyMu.RUnlock()
	if rk == nil {
		return nil, errors.New("wallet: root key unavailable")
	}
	senderPub, err := ec.PublicKeyFromString(strings.ToLower(strings.TrimSpace(senderPubHex)))
	if err != nil {
		return nil, err
	}
	rootKD := sdkwallet.NewKeyDeriver(rk)
	provPriv, err := rootKD.DerivePrivateKey(
		sdkwallet.Protocol{SecurityLevel: sdkwallet.SecurityLevelEveryApp, Protocol: "nektar provenance"},
		"default",
		sdkwallet.Counterparty{Type: sdkwallet.CounterpartyTypeSelf},
	)
	if err != nil {
		return nil, err
	}
	provKD := sdkwallet.NewKeyDeriver(provPriv)
	return provKD.DerivePublicKey(
		sdkwallet.Protocol{SecurityLevel: sdkwallet.SecurityLevelEveryAppAndCounterparty, Protocol: "3241645161d8"},
		strings.TrimSpace(keyID),
		sdkwallet.Counterparty{Type: sdkwallet.CounterpartyTypeOther, Counterparty: senderPub},
		true,
	)
}
