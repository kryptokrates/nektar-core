package chain

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/bsv-blockchain/go-sdk/transaction"

	nwallet "github.com/kryptokrates/nektar-core/wallet"
)

// SendMany sends BSV to multiple P2PKH or BRC-29 recipients in one atomic transaction.
func (p *Port) SendMany(ctx context.Context, recipients []nwallet.SendArgs, desc string, labels []string, overrideGuard bool) (*nwallet.SendManyResult, error) {
	if p == nil || p.engine == nil {
		return nil, errors.New("chain: built-in wallet engine unavailable")
	}
	return p.engine.SendMany(ctx, recipients, desc, labels, overrideGuard)
}

// Send pays to a P2PKH address or BRC-100 identity key (BRC-29) via the built-in wallet engine.
func (p *Port) Send(ctx context.Context, args nwallet.SendArgs) (*nwallet.SendResult, error) {
	if p == nil || p.engine == nil {
		return nil, errors.New("chain: built-in wallet engine unavailable")
	}
	return p.engine.Send(ctx, args)
}

// SendToAddress builds, signs, SpendGuard-checks, and broadcasts a payment to a BSV P2PKH address.
func (p *Port) SendToAddress(ctx context.Context, address string, sats uint64) (*transaction.Transaction, string, error) {
	if sats == 0 {
		return nil, "", errors.New("chain: send amount must be > 0")
	}
	sendMeta := nwallet.ActionSendBSV(sats)
	res, err := p.Send(ctx, nwallet.SendArgs{
		ToAddress:   address,
		Satoshis:    sats,
		Description: sendMeta.Description,
		Labels:      sendMeta.Labels,
	})
	if err != nil {
		return nil, "", err
	}
	return res.Tx, res.TxID, nil
}

func randomBRC29Nonce() (string, string, error) {
	var pre, suf [16]byte
	if _, err := rand.Read(pre[:]); err != nil {
		return "", "", fmt.Errorf("chain: crypto/rand failed: %w", err)
	}
	if _, err := rand.Read(suf[:]); err != nil {
		return "", "", fmt.Errorf("chain: crypto/rand failed: %w", err)
	}
	return base64.StdEncoding.EncodeToString(pre[:]), base64.StdEncoding.EncodeToString(suf[:]), nil
}
