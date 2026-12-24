package wallet

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/template/p2pkh"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/guard"

	"github.com/kryptokrates/nektar-core/protocol"
)

type sendDestination struct {
	lockScript *script.Script
	prefixB64  string
	suffixB64  string
	senderHex  string
}

// Send sends BSV to a P2PKH address OR a BRC-100 identity public key (BRC-29 via lightwebinc/bcommon/bwallet.Signer).
func (e *Engine) Send(ctx context.Context, args SendArgs) (*SendResult, error) {
	if args.Satoshis == 0 {
		return nil, fmt.Errorf("%w: send satoshis must be > 0", ErrInvalidArgs)
	}
	if (args.ToAddress == "" && args.ToIdentityKey == "") || (args.ToAddress != "" && args.ToIdentityKey != "") {
		return nil, fmt.Errorf("%w: specify exactly one of toAddress or toIdentityKey", ErrInvalidArgs)
	}

	dest, err := e.resolveSendDestination(ctx, args)
	if err != nil {
		return nil, err
	}

	desc := strings.TrimSpace(args.Description)
	if desc == "" {
		desc = "nektar wallet send"
	}
	if args.OverrideGuard {
		ctx = WithOverrideGuard(ctx)
	} else {
		ctx = withExternalSpend(ctx, args.Satoshis)
	}

	noSend := args.NoSend
	acceptDelayed := args.AcceptDelayed
	randomize := false
	actionOutputs := make([]sdkwallet.CreateActionOutput, 0, 1+len(args.ExtraOutputs))
	actionOutputs = append(actionOutputs, sdkwallet.CreateActionOutput{
		LockingScript:     *dest.lockScript,
		Satoshis:          args.Satoshis,
		OutputDescription: desc,
	})
	for _, eo := range args.ExtraOutputs {
		if eo == nil || eo.LockingScript == nil {
			continue
		}
		actionOutputs = append(actionOutputs, sdkwallet.CreateActionOutput{
			LockingScript:     *eo.LockingScript,
			Satoshis:          eo.Satoshis,
			OutputDescription: desc + " (meta)",
		})
	}
	caRes, err := e.CreateAction(ctx, sdkwallet.CreateActionArgs{
		Description: desc,
		Labels:      args.Labels,
		Outputs:     actionOutputs,
		Options: &sdkwallet.CreateActionOptions{
			NoSend:                 &noSend,
			AcceptDelayedBroadcast: &acceptDelayed,
			RandomizeOutputs:       &randomize,
		},
	}, e.cfg.Originator)
	if err != nil {
		return nil, err
	}

	txid := caRes.Txid.String()
	parsed := e.parseOrLoadSendTx(ctx, txid, caRes.Tx)
	outIdx, inputCount, feeSats := inspectSendTx(parsed, dest.lockScript, args.Satoshis)
	if feeSats == 0 {
		feeSats = e.TxFeeSats(ctx, txid)
	}
	return &SendResult{
		TxID:              txid,
		Satoshis:          args.Satoshis,
		FeeSats:           feeSats,
		InputCount:        inputCount,
		BEEF:              caRes.Tx,
		BEEFHex:           hex.EncodeToString(caRes.Tx),
		Tx:                parsed,
		DerivationPrefix:  dest.prefixB64,
		DerivationSuffix:  dest.suffixB64,
		SenderIdentityKey: dest.senderHex,
		OutputIndex:       outIdx,
	}, nil
}

// SendManyOutput describes one resolved recipient output inside a batched SendMany transaction.
type SendManyOutput struct {
	Satoshis          uint64 `json:"satoshis"`
	OutputIndex       uint32 `json:"outputIndex"`
	DerivationPrefix  string `json:"derivationPrefix,omitempty"`
	DerivationSuffix  string `json:"derivationSuffix,omitempty"`
	SenderIdentityKey string `json:"senderIdentityKey,omitempty"`
}

// SendManyResult summarizes a single atomic multi-output payment transaction.
type SendManyResult struct {
	TxID       string                   `json:"txid"`
	TotalSats  uint64                   `json:"totalSats"`
	FeeSats    uint64                   `json:"feeSats"`
	InputCount int                      `json:"inputCount"`
	BEEF       []byte                   `json:"-"`
	BEEFHex    string                   `json:"beefHex,omitempty"`
	Tx         *transaction.Transaction `json:"-"`
	Outputs    []SendManyOutput         `json:"outputs"`
}

// SendMany sends BSV to multiple P2PKH or BRC-29 recipients in ONE atomic CreateAction transaction,
// eliminating N-1 serial broadcasts, fees, and UTXO depth increments during multi-node funding.
func (e *Engine) SendMany(ctx context.Context, recipients []SendArgs, desc string, labels []string, overrideGuard bool) (*SendManyResult, error) {
	if len(recipients) == 0 {
		return nil, fmt.Errorf("%w: at least one recipient is required", ErrInvalidArgs)
	}
	actionOutputs := make([]sdkwallet.CreateActionOutput, 0, len(recipients))
	dests := make([]*sendDestination, len(recipients))
	var totalSats uint64
	for i, r := range recipients {
		if r.Satoshis == 0 {
			return nil, fmt.Errorf("%w: recipient %d satoshis must be > 0", ErrInvalidArgs, i)
		}
		if (r.ToAddress == "" && r.ToIdentityKey == "") || (r.ToAddress != "" && r.ToIdentityKey != "") {
			return nil, fmt.Errorf("%w: recipient %d must specify exactly one of toAddress or toIdentityKey", ErrInvalidArgs, i)
		}
		d, err := e.resolveSendDestination(ctx, r)
		if err != nil {
			return nil, fmt.Errorf("recipient %d: %w", i, err)
		}
		dests[i] = d
		totalSats += r.Satoshis
		outDesc := strings.TrimSpace(r.Description)
		if outDesc == "" {
			outDesc = "nektar batch send"
		}
		actionOutputs = append(actionOutputs, sdkwallet.CreateActionOutput{
			LockingScript:     *d.lockScript,
			Satoshis:          r.Satoshis,
			OutputDescription: outDesc,
		})
	}
	if strings.TrimSpace(desc) == "" {
		desc = fmt.Sprintf("nektar batch send (%d outputs)", len(recipients))
	}
	if overrideGuard {
		ctx = WithOverrideGuard(ctx)
	} else {
		ctx = withExternalSpend(ctx, totalSats)
	}
	noSend := false
	randomize := false
	caRes, err := e.CreateAction(ctx, sdkwallet.CreateActionArgs{
		Description: desc,
		Labels:      labels,
		Outputs:     actionOutputs,
		Options: &sdkwallet.CreateActionOptions{
			NoSend:           &noSend,
			RandomizeOutputs: &randomize,
		},
	}, e.cfg.Originator)
	if err != nil {
		return nil, err
	}
	txid := caRes.Txid.String()
	parsed := e.parseOrLoadSendTx(ctx, txid, caRes.Tx)
	feeSats := e.TxFeeSats(ctx, txid)
	inCount := 0
	if parsed != nil {
		inCount = len(parsed.Inputs)
		if feeSats == 0 {
			feeSats = ComputeTxFee(parsed)
		}
	}
	outs := make([]SendManyOutput, len(recipients))
	for i, r := range recipients {
		outs[i] = SendManyOutput{
			Satoshis:          r.Satoshis,
			OutputIndex:       uint32(i),
			DerivationPrefix:  dests[i].prefixB64,
			DerivationSuffix:  dests[i].suffixB64,
			SenderIdentityKey: dests[i].senderHex,
		}
	}
	return &SendManyResult{
		TxID:       txid,
		TotalSats:  totalSats,
		FeeSats:    feeSats,
		InputCount: inCount,
		BEEF:       caRes.Tx,
		BEEFHex:    hex.EncodeToString(caRes.Tx),
		Tx:         parsed,
		Outputs:    outs,
	}, nil
}

func (e *Engine) resolveSendDestination(ctx context.Context, args SendArgs) (*sendDestination, error) {
	if args.ToAddress != "" {
		addr, aErr := script.NewAddressFromString(strings.TrimSpace(args.ToAddress))
		if aErr != nil {
			return nil, fmt.Errorf("%w: invalid address %q: %w", ErrInvalidArgs, args.ToAddress, aErr)
		}
		if cErr := protocol.ValidateAddressForNetwork(args.ToAddress, e.cfg.Mainnet); cErr != nil {
			return nil, cErr
		}
		lockScript, err := p2pkh.Lock(addr)
		if err != nil {
			return nil, err
		}
		return &sendDestination{lockScript: lockScript}, nil
	}
	prefixB64, err := ensureBRC29Nonce(args.DerivationPrefix)
	if err != nil {
		return nil, err
	}
	suffixB64, err := ensureBRC29Nonce(args.DerivationSuffix)
	if err != nil {
		return nil, err
	}
	recipHex := strings.TrimSpace(args.ToIdentityKey)
	if _, pErr := guard.ParsePubKeyHex(recipHex); pErr != nil {
		return nil, fmt.Errorf("%w: invalid toIdentityKey: %w", ErrInvalidArgs, pErr)
	}
	lockScript, err := e.signer.PaymentDestination(ctx, recipHex, prefixB64, suffixB64)
	if err != nil {
		return nil, fmt.Errorf("wallet: derive BRC-29 payment script: %w", err)
	}
	return &sendDestination{
		lockScript: lockScript,
		prefixB64:  prefixB64,
		suffixB64:  suffixB64,
		senderHex:  e.IdentityPubHex(),
	}, nil
}

func ensureBRC29Nonce(raw string) (string, error) {
	if s := strings.TrimSpace(raw); s != "" {
		return s, nil
	}
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", fmt.Errorf("wallet: crypto/rand failed: %w", err)
	}
	return base64.StdEncoding.EncodeToString(buf[:]), nil
}

func (e *Engine) parseOrLoadSendTx(ctx context.Context, txid string, beef []byte) *transaction.Transaction {
	if len(beef) > 0 {
		if _, parsed, _, err := guard.ParseBEEF(beef, guard.DefaultBound); err == nil && parsed != nil {
			return parsed
		}
	}
	parsed, _ := e.LoadParsedTx(ctx, txid)
	return parsed
}

func inspectSendTx(parsed *transaction.Transaction, lockScript *script.Script, sats uint64) (uint32, int, uint64) {
	if parsed == nil {
		return 0, 0, 0
	}
	outIdx := uint32(0)
	for idx, o := range parsed.Outputs {
		if o.LockingScript != nil && string(*o.LockingScript) == string(*lockScript) && o.Satoshis == sats {
			outIdx = uint32(idx)
			break
		}
	}
	return outIdx, len(parsed.Inputs), ComputeTxFee(parsed)
}
