package chain

import (
	"context"
	"fmt"

	"github.com/bsv-blockchain/go-sdk/transaction"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/guard"

	"github.com/kryptokrates/nektar-core/core"
	nwallet "github.com/kryptokrates/nektar-core/wallet"
)

// guardedClientWallet wraps an external BRC-100 client wallet (e.g. BSV Desktop) so every
// CreateAction / SignAction call via Port.WalletInterface() or Port.BRC100Wallet() enforces
// offline mode, SpendGuard emergency KILL / corrupt-journal halt, and daily spend reservations.
type guardedClientWallet struct {
	sdkwallet.Interface
	port *Port
}

func (p *Port) isOffline() bool {
	if p == nil || p.network == "memory" {
		return false
	}
	return core.IsOfflineMode(p.dataDir)
}

func (p *Port) guardedWalletInterface() sdkwallet.Interface {
	if p == nil {
		return nil
	}
	p.walletMu.RLock()
	eng := p.engine
	w := p.wallet
	p.walletMu.RUnlock()
	if w == nil {
		return nil
	}
	if eng != nil {
		return w
	}
	if _, already := w.(*guardedClientWallet); already {
		return w
	}
	return &guardedClientWallet{Interface: w, port: p}
}

func (g *guardedClientWallet) CreateAction(
	ctx context.Context,
	args sdkwallet.CreateActionArgs,
	originator string,
) (*sdkwallet.CreateActionResult, error) {
	if g == nil || g.Interface == nil || g.port == nil {
		return nil, fmt.Errorf("chain: client wallet unavailable")
	}
	if g.port.isOffline() {
		return nil, core.ErrOfflineMode
	}
	if g.port.guard != nil {
		if err := g.port.guard.CheckEmergencyHalt(); err != nil {
			return nil, err
		}
	}
	var outTotal uint64
	for _, o := range args.Outputs {
		outTotal += o.Satoshis
	}
	override := nwallet.IsOverrideGuard(ctx)
	resID, estFee, err := g.port.reserveClientSpend(ctx, outTotal, len(args.Outputs), 0, override)
	if err != nil {
		return nil, err
	}
	res, cErr := g.Interface.CreateAction(ctx, args, originator)
	if cErr != nil {
		if resID != "" && !nwallet.IsUncertainBroadcastError(cErr) {
			g.port.guard.CancelReservation(resID)
		}
		return nil, cErr
	}
	txid := ""
	var parsedTx *transaction.Transaction
	if res != nil {
		txid = res.Txid.String()
		if len(res.Tx) > 0 {
			_, parsedTx, _, _ = guard.ParseBEEF(res.Tx, guard.DefaultBound)
		}
	}
	if _, commitErr := g.port.commitClientSpend(resID, txid, outTotal, estFee, parsedTx, override); commitErr != nil {
		return nil, commitErr
	}
	return res, nil
}

func (g *guardedClientWallet) SignAction(
	ctx context.Context,
	args sdkwallet.SignActionArgs,
	originator string,
) (*sdkwallet.SignActionResult, error) {
	if g == nil || g.Interface == nil || g.port == nil {
		return nil, fmt.Errorf("chain: client wallet unavailable")
	}
	if g.port.isOffline() {
		return nil, core.ErrOfflineMode
	}
	if g.port.guard != nil {
		if err := g.port.guard.CheckEmergencyHalt(); err != nil {
			return nil, err
		}
	}
	return g.Interface.SignAction(ctx, args, originator)
}
