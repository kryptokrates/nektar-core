package chain

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/transaction"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/guard"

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

// Balance returns structured confirmed / unproven / reserved / per-basket telemetry in both embedded and client modes.
func (p *Port) Balance(ctx context.Context) (nwallet.BalanceBreakdown, error) {
	if p.engine != nil {
		return p.engine.Balance(ctx)
	}
	// Client mode: request full transaction BEEF via ListOutputs so ConfirmedSats ONLY counts
	// outputs backed by a BUMP verified against our witnessed ChainTracker (never trusting bare spendable flags).
	// Note: BSV Desktop forbids third-party apps from listing its internal "default" basket (400 Bad Request),
	// so fall back gracefully to Nektar's app basket ("nektar funding").
	if p.wallet == nil {
		return nwallet.BalanceBreakdown{}, errors.New("chain: client wallet not initialized")
	}
	res, err := p.listClientOutputs(ctx)
	if err != nil {
		return nwallet.BalanceBreakdown{}, err
	}
	var beef *transaction.Beef
	if len(res.BEEF) > 0 {
		if parsedBeef, _, _, pErr := guard.ParseBEEF(res.BEEF, guard.DefaultBound); pErr == nil {
			beef = parsedBeef
		}
	}
	verifiedMined := make(map[string]bool)

	var b nwallet.BalanceBreakdown
	for _, o := range res.Outputs {
		b.UTXOCount++
		b.TotalSats += o.Satoshis
		if !o.Spendable {
			b.ReservedSats += o.Satoshis
			continue
		}
		b.SpendableCount++
		b.SpendableSats += o.Satoshis
		if p.isClientTxConfirmed(ctx, beef, verifiedMined, o.Outpoint.Txid.String()) {
			b.ConfirmedSats += o.Satoshis
		} else {
			b.UnprovenSats += o.Satoshis
		}
		b.DefaultCount++
		b.DefaultSats += o.Satoshis
	}
	return b, nil
}

func (p *Port) listClientOutputs(ctx context.Context) (*sdkwallet.ListOutputsResult, error) {
	limit := uint32(1000)
	var res *sdkwallet.ListOutputsResult
	var err error
	for _, basket := range []string{nwallet.BasketDefault, NektarWalletProfile.FundBasket} {
		res, err = p.wallet.ListOutputs(ctx, sdkwallet.ListOutputsArgs{
			Basket:  basket,
			Include: sdkwallet.OutputIncludeEntireTransactions,
			Limit:   &limit,
		}, Originator)
		if err == nil {
			return res, nil
		}
		// Some remote wallets refuse entire transactions on large baskets; retry metadata-only and
		// report all spendable outputs honestly as UnprovenSats (never ConfirmedSats).
		res, err = p.wallet.ListOutputs(ctx, sdkwallet.ListOutputsArgs{
			Basket: basket,
			Limit:  &limit,
		}, Originator)
		if err == nil {
			return res, nil
		}
	}
	return nil, err
}

func (p *Port) isClientTxConfirmed(ctx context.Context, beef *transaction.Beef, verifiedMined map[string]bool, txid string) bool {
	if txid == "" || beef == nil || p.tracker == nil {
		return false
	}
	if v, ok := verifiedMined[txid]; ok {
		return v
	}
	tx := beef.FindTransaction(txid)
	if tx == nil || tx.MerklePath == nil {
		verifiedMined[txid] = false
		return false
	}
	txHash, hErr := chainhash.NewHashFromHex(txid)
	if hErr != nil {
		verifiedMined[txid] = false
		return false
	}
	root, rErr := tx.MerklePath.ComputeRoot(txHash)
	if rErr != nil || root == nil {
		verifiedMined[txid] = false
		return false
	}
	valid, vErr := p.tracker.IsValidRootForHeight(ctx, root, tx.MerklePath.BlockHeight)
	ok := vErr == nil && valid
	verifiedMined[txid] = ok
	return ok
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

// Sweep sweeps 100% of spendable funds in embedded mode to a P2PKH address or BRC-100 identity key.
func (p *Port) Sweep(ctx context.Context, args nwallet.SweepArgs) (*nwallet.SweepResult, error) {
	if p.engine == nil {
		return nil, errors.New("chain: sweep is supported in embedded wallet mode (manage funds directly in BSV Desktop in client mode)")
	}
	return p.engine.Sweep(ctx, args)
}

// Consolidate merges fragmented small UTXOs into clean reserve outputs (embedded mode).
func (p *Port) Consolidate(ctx context.Context, args nwallet.ConsolidateArgs) (*nwallet.ConsolidateResult, error) {
	if p.engine == nil {
		return nil, errors.New("chain: consolidate is supported in embedded wallet mode")
	}
	return p.engine.Consolidate(ctx, args)
}

// ImportBEEF verifies and imports a BEEF/AtomicBEEF payment into the embedded wallet.
func (p *Port) ImportBEEF(ctx context.Context, beefBytes []byte) (*nwallet.ImportResult, error) {
	if p.engine == nil {
		return nil, errors.New("chain: import BEEF is supported in embedded wallet mode")
	}
	return p.engine.ImportBEEF(ctx, beefBytes)
}

// ImportTxID fetches, SPV-verifies, and imports a mined txid into the embedded wallet.
func (p *Port) ImportTxID(ctx context.Context, txid string) (*nwallet.ImportResult, error) {
	if p.engine == nil {
		return nil, errors.New("chain: import txid is supported in embedded wallet mode")
	}
	return p.engine.ImportTxID(ctx, txid)
}

// FundFromDesktop performs 1-click BRC-29 funding from local BSV Desktop / BRC-100 wire into Nektar.
func (p *Port) FundFromDesktop(ctx context.Context, wireURL string, sats uint64) (*nwallet.DesktopFundResult, error) {
	if p.isOffline() {
		return nil, core.ErrOfflineMode
	}
	if p.guard != nil {
		if err := p.guard.CheckEmergencyHalt(); err != nil {
			return nil, err
		}
	}
	if p.engine == nil {
		return nil, errors.New("chain: fund-from-desktop is for embedded wallet mode (already using client wallet)")
	}
	if wireURL == "" {
		wireURL = p.wireURL
	}
	return nwallet.FundFromWireWallet(ctx, wireURL, sats, p.engine)
}

// SweepToDesktop sweeps 100% of spendable funds from Nektar into local BSV Desktop via BRC-29 + InternalizeAction.
func (p *Port) SweepToDesktop(ctx context.Context, wireURL string, overrideGuard bool) (*nwallet.DesktopSweepResult, error) {
	if p.isOffline() {
		return nil, core.ErrOfflineMode
	}
	if p.guard != nil {
		if err := p.guard.CheckEmergencyHalt(); err != nil {
			return nil, err
		}
	}
	if p.engine == nil {
		return nil, errors.New("chain: sweep-to-desktop is for embedded wallet mode")
	}
	if wireURL == "" {
		wireURL = p.wireURL
	}
	return nwallet.SweepToWireWallet(ctx, wireURL, p.engine, overrideGuard)
}

// BRC100Wallet returns the BRC-100 sdkwallet.Interface (embedded engine or guarded loopback BSV Desktop wirewallet)
// for protocol-derived signing and encryption (bsecret, borg, bdns, bweb) without exposing raw private keys.
func (p *Port) BRC100Wallet() sdkwallet.Interface {
	return p.guardedWalletInterface()
}

// MarketSigner returns a unified BRC-100 MarketSigner backed by the embedded wallet's identity key
// (or nil in client mode where raw identity signing is delegated or falls back to protected local key).
func (p *Port) MarketSigner() *nwallet.MarketSigner {
	if p == nil || p.engine == nil {
		return nil
	}
	return p.engine.MarketSigner()
}

// SignBRC29PayeeDigest signs a 32-byte deal/box receipt digest with the wallet's derived BRC-29
// payee key for (senderPubHex, prefix, suffix), returning (derivedPayeePubHex, sigDERHex).
// Works in both embedded mode and BRC-100 client mode (BSV Desktop) without exposing raw private keys.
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

// InspectLegacyTables inspects the embedded wallet.sqlite for orphaned legacy GORM bsv_* tables
// without modifying the database. Returns an empty report in client wallet mode.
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
