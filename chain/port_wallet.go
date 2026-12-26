package chain

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/kryptokrates/nektar-core/core"
	nwallet "github.com/kryptokrates/nektar-core/wallet"
)

func (p *Port) FundAddress() (string, error) {
	if p.engine != nil {
		return p.engine.FundAddress(), nil
	}
	return p.signer.FundAddress(p.mainnet)
}

// FeeRateSatPerKB returns the current fee rate in sat/kB (live Arcade policy or static fallback).
func (p *Port) FeeRateSatPerKB(ctx context.Context) uint64 {
	if p.engine != nil {
		return p.engine.FeeRateSatPerKB(ctx)
	}
	if p.feeSource != nil {
		fCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		if f, err := p.feeSource.Fees(fCtx); err == nil && !f.Rate.IsZero() && f.Rate.Bytes > 0 {
			return (f.Rate.Sats*1000 + f.Rate.Bytes - 1) / f.Rate.Bytes
		}
	}
	return 100
}

// Balance returns structured confirmed / unproven / reserved / per-basket telemetry from the built-in wallet.
func (p *Port) Balance(ctx context.Context) (nwallet.BalanceBreakdown, error) {
	if p == nil || p.engine == nil {
		return nwallet.BalanceBreakdown{}, errors.New("chain: built-in wallet not initialized")
	}
	return p.engine.Balance(ctx)
}

// BalanceChecked returns total spendable satoshis and propagates any DB/RPC/timeout error
// distinctly from a true zero balance.
func (p *Port) BalanceChecked(ctx context.Context) (uint64, error) {
	bal, err := p.Balance(ctx)
	if err != nil {
		return 0, err
	}
	return bal.SpendableSats, nil
}

// BalanceSats returns total spendable satoshis (best-effort; prefer BalanceChecked when errors matter).
func (p *Port) BalanceSats() uint64 {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	sats, err := p.BalanceChecked(ctx)
	if err != nil {
		return 0
	}
	return sats
}

// UTXOCount returns total spendable UTXOs (best-effort).
func (p *Port) UTXOCount() int {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	bal, err := p.Balance(ctx)
	if err != nil {
		return 0
	}
	return bal.SpendableCount
}

// Sweep sweeps 100% of spendable funds to a P2PKH address or BRC-100 identity key.
func (p *Port) Sweep(ctx context.Context, args nwallet.SweepArgs) (*nwallet.SweepResult, error) {
	if p == nil || p.engine == nil {
		return nil, errors.New("chain: built-in wallet engine unavailable")
	}
	return p.engine.Sweep(ctx, args)
}

// Consolidate merges fragmented small UTXOs into clean reserve outputs.
func (p *Port) Consolidate(ctx context.Context, args nwallet.ConsolidateArgs) (*nwallet.ConsolidateResult, error) {
	if p == nil || p.engine == nil {
		return nil, errors.New("chain: built-in wallet engine unavailable")
	}
	return p.engine.Consolidate(ctx, args)
}

// ImportBEEF verifies and imports a BEEF/AtomicBEEF payment into the built-in wallet.
func (p *Port) ImportBEEF(ctx context.Context, beefBytes []byte) (*nwallet.ImportResult, error) {
	if p == nil || p.engine == nil {
		return nil, errors.New("chain: built-in wallet engine unavailable")
	}
	return p.engine.ImportBEEF(ctx, beefBytes)
}

// ImportTxID fetches, SPV-verifies, and imports a mined txid into the built-in wallet.
func (p *Port) ImportTxID(ctx context.Context, txid string) (*nwallet.ImportResult, error) {
	if p == nil || p.engine == nil {
		return nil, errors.New("chain: built-in wallet engine unavailable")
	}
	return p.engine.ImportTxID(ctx, txid)
}

// BRC100Wallet returns the built-in BRC-100 sdkwallet.Interface for protocol-derived signing and encryption.
func (p *Port) BRC100Wallet() sdkwallet.Interface {
	return p.WalletInterface()
}

// MarketSigner returns a unified BRC-100 MarketSigner backed by the built-in wallet's identity key.
func (p *Port) MarketSigner() *nwallet.MarketSigner {
	if p == nil || p.engine == nil {
		return nil
	}
	return p.engine.MarketSigner()
}

// SignBRC29PayeeDigest signs a 32-byte deal/box receipt digest with the built-in wallet's derived BRC-29
// payee key for (senderPubHex, prefix, suffix), returning (derivedPayeePubHex, sigDERHex).
func (p *Port) SignBRC29PayeeDigest(ctx context.Context, senderPubHex, prefix, suffix string, digest32 []byte) (string, string, error) {
	if p == nil || len(digest32) != 32 {
		return "", "", errors.New("chain: SignBRC29PayeeDigest requires non-nil port and 32-byte digest")
	}
	p.walletMu.RLock()
	eng := p.engine
	w := p.wallet
	p.walletMu.RUnlock()
	if eng != nil {
		return eng.SignBRC29PayeeDigest(senderPubHex, prefix, suffix, digest32)
	}
	if w == nil {
		return "", "", errors.New("chain: BRC-29 payee proof signing requires an active BRC-100 wallet")
	}
	senderPub, err := ec.PublicKeyFromString(strings.ToLower(strings.TrimSpace(senderPubHex)))
	if err != nil {
		return "", "", fmt.Errorf("chain: invalid BRC-29 sender pubkey: %w", err)
	}
	proto := sdkwallet.Protocol{
		SecurityLevel: sdkwallet.SecurityLevelEveryAppAndCounterparty,
		Protocol:      "3241645161d8",
	}
	keyID := prefix + " " + suffix
	cp := sdkwallet.Counterparty{
		Type:         sdkwallet.CounterpartyTypeOther,
		Counterparty: senderPub,
	}
	forSelf := true
	pubRes, err := w.GetPublicKey(ctx, sdkwallet.GetPublicKeyArgs{
		ProtocolID:   proto,
		KeyID:        keyID,
		Counterparty: cp,
		ForSelf:      &forSelf,
	}, Originator)
	if err != nil || pubRes == nil || pubRes.PublicKey == nil {
		if err == nil {
			err = errors.New("empty derived public key")
		}
		return "", "", fmt.Errorf("chain: BRC-29 payee GetPublicKey: %w", err)
	}
	sigRes, err := w.CreateSignature(ctx, sdkwallet.CreateSignatureArgs{
		ProtocolID:         proto,
		KeyID:              keyID,
		Counterparty:       cp,
		HashToDirectlySign: digest32,
	}, Originator)
	if err != nil || sigRes == nil || sigRes.Signature == nil {
		if err == nil {
			err = errors.New("empty signature")
		}
		return "", "", fmt.Errorf("chain: BRC-29 payee CreateSignature: %w", err)
	}
	return hex.EncodeToString(pubRes.PublicKey.Compressed()), hex.EncodeToString(sigRes.Signature.Serialize()), nil
}

// ProveBRC29PaymentOwnership generates a non-secret Chaum-Pedersen DLEQ proof that this buyer
// paid sellerPubHex under BRC-29 (prefix, suffix), enabling unilateral Hostage-Receipt fault proofs.
func (p *Port) ProveBRC29PaymentOwnership(_ context.Context, sellerPubHex, prefix, suffix string) (core.BRC29DLEQProof, error) {
	if p == nil || p.engine == nil {
		return core.BRC29DLEQProof{}, errors.New("chain: BRC-29 DLEQ ownership proof requires embedded wallet")
	}
	return p.engine.ProveBRC29PaymentOwnership(sellerPubHex, prefix, suffix)
}

// DeriveSigningBRC29PayeePubKey derives the BRC-29 payee public key when addressed to SigningPubKeyHex.
func (p *Port) DeriveSigningBRC29PayeePubKey(senderPubHex, keyID string) (*ec.PublicKey, error) {
	if p == nil || p.engine == nil {
		return nil, errors.New("chain: embedded wallet unavailable")
	}
	return p.engine.DeriveSigningBRC29PayeePubKey(senderPubHex, keyID)
}

// InspectLegacyTables inspects the embedded wallet.sqlite for orphaned legacy GORM bsv_* tables
// without modifying the database.
func (p *Port) InspectLegacyTables(ctx context.Context) (nwallet.LegacyTablesReport, error) {
	if p == nil || p.engine == nil {
		return nwallet.LegacyTablesReport{}, nil
	}
	return p.engine.InspectLegacyTables(ctx)
}

// PruneLegacyBSVTables creates a timestamped wallet.sqlite backup, verifies active wallet_outputs/wallet_txs
// exist, drops only allowlisted orphaned legacy GORM bsv_* tables, and runs VACUUM.
func (p *Port) PruneLegacyBSVTables(ctx context.Context) (nwallet.LegacyTablesReport, error) {
	if p == nil || p.engine == nil {
		return nwallet.LegacyTablesReport{}, errors.New("chain: prune-legacy requires embedded wallet mode")
	}
	return p.engine.PruneLegacyBSVTables(ctx)
}
