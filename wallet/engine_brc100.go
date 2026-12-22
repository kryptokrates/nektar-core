package wallet

import (
	"context"
	"errors"
	"fmt"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/bwallet"
	"github.com/lightwebinc/bcommon/purse"
	"time"
)

type scriptAlias = script.Script

var (
	incomingRelaySem     = make(chan struct{}, 64)
	outgoingBroadcastSem = make(chan struct{}, 128)
)

type reservedUTXO struct {
	ID                int64                    `json:"id"`
	TxID              string                   `json:"txid"`
	Vout              uint32                   `json:"vout"`
	Satoshis          uint64                   `json:"satoshis"`
	LockingScript     []byte                   `json:"lockingScript"`
	Basket            string                   `json:"basket"`
	KeyKind           string                   `json:"keyKind"`
	DerivationPrefix  string                   `json:"derivationPrefix,omitempty"`
	DerivationSuffix  string                   `json:"derivationSuffix,omitempty"`
	SenderIdentityKey string                   `json:"senderIdentityKey,omitempty"`
	UnprovenDepth     int                      `json:"unprovenDepth"`
	UTXOStatus        string                   `json:"utxoStatus"`
	SourceTx          *transaction.Transaction `json:"-"`
}

type pendingExternalInput struct {
	TxID                  string `json:"txid"`
	Vout                  uint32 `json:"vout"`
	Satoshis              uint64 `json:"satoshis"`
	LockingScript         []byte `json:"lockingScript"`
	UnlockingScript       []byte `json:"unlockingScript,omitempty"`
	UnlockingScriptLength uint32 `json:"unlockingScriptLength"`
	SequenceNumber        uint32 `json:"sequenceNumber"`
}

type pendingPlannedOutput struct {
	LockingScript      []byte   `json:"lockingScript"`
	Satoshis           uint64   `json:"satoshis"`
	Basket             string   `json:"basket"`
	KeyKind            string   `json:"keyKind"`
	Tags               []string `json:"tags,omitempty"`
	CustomInstructions string   `json:"customInstructions,omitempty"`
	OutputDescription  string   `json:"outputDescription,omitempty"`
	IsChange           bool     `json:"isChange,omitempty"`
}

type pendingActionMeta struct {
	ExternalInputs []pendingExternalInput `json:"externalInputs,omitempty"`
	WalletInputs   []reservedUTXO         `json:"walletInputs,omitempty"`
	Outputs        []pendingPlannedOutput `json:"outputs"`
	LockTime       uint32                 `json:"lockTime"`
	Version        uint32                 `json:"version"`
	FeeSats        uint64                 `json:"feeSats"`
	ExternalSpend  uint64                 `json:"externalSpend"`
}

// -----------------------------------------------------------------------------
// BRC-100 Metadata, Auth & Chain Height
// -----------------------------------------------------------------------------

func (e *Engine) GetNetwork(_ context.Context, _ any, _ string) (*sdkwallet.GetNetworkResult, error) {
	net := sdkwallet.NetworkTestnet
	if e.cfg.Mainnet {
		net = sdkwallet.NetworkMainnet
	}
	return &sdkwallet.GetNetworkResult{Network: net}, nil
}

func (e *Engine) GetVersion(_ context.Context, _ any, _ string) (*sdkwallet.GetVersionResult, error) {
	v := e.cfg.Profile.Version
	if v == "" {
		v = WalletVersion
	}
	return &sdkwallet.GetVersionResult{Version: v}, nil
}

func (e *Engine) IsAuthenticated(_ context.Context, _ any, _ string) (*sdkwallet.AuthenticatedResult, error) {
	return &sdkwallet.AuthenticatedResult{Authenticated: true}, nil
}

func (e *Engine) WaitForAuthentication(_ context.Context, _ any, _ string) (*sdkwallet.AuthenticatedResult, error) {
	return &sdkwallet.AuthenticatedResult{Authenticated: true}, nil
}

func (e *Engine) GetHeight(ctx context.Context, _ any, _ string) (*sdkwallet.GetHeightResult, error) {
	h, err := e.svc.CurrentHeight(ctx)
	if err != nil {
		return nil, err
	}
	return &sdkwallet.GetHeightResult{Height: h}, nil
}

func (e *Engine) GetHeaderForHeight(ctx context.Context, args sdkwallet.GetHeaderArgs, _ string) (*sdkwallet.GetHeaderResult, error) {
	if e.cfg.HeaderBytes != nil {
		raw, err := e.cfg.HeaderBytes(ctx, args.Height)
		if err != nil {
			return nil, err
		}
		if len(raw) == blockHeaderBytesLen {
			return &sdkwallet.GetHeaderResult{Header: raw}, nil
		}
	}
	return nil, fmt.Errorf("%w: raw header unavailable for height %d", ErrNoChain, args.Height)
}

// -----------------------------------------------------------------------------
// BRC-100 Certificates & Discovery (Minimal Pure-Go Compliance)
// -----------------------------------------------------------------------------

func (e *Engine) AcquireCertificate(_ context.Context, _ sdkwallet.AcquireCertificateArgs, _ string) (*sdkwallet.Certificate, error) {
	return nil, fmt.Errorf("%w: AcquireCertificate not supported", bwallet.ErrNotSupported)
}

func (e *Engine) ListCertificates(_ context.Context, _ sdkwallet.ListCertificatesArgs, _ string) (*sdkwallet.ListCertificatesResult, error) {
	return &sdkwallet.ListCertificatesResult{TotalCertificates: 0, Certificates: []sdkwallet.CertificateResult{}}, nil
}

func (e *Engine) ProveCertificate(_ context.Context, _ sdkwallet.ProveCertificateArgs, _ string) (*sdkwallet.ProveCertificateResult, error) {
	return nil, fmt.Errorf("%w: ProveCertificate not supported", bwallet.ErrNotSupported)
}

func (e *Engine) RelinquishCertificate(_ context.Context, _ sdkwallet.RelinquishCertificateArgs, _ string) (*sdkwallet.RelinquishCertificateResult, error) {
	return &sdkwallet.RelinquishCertificateResult{Relinquished: true}, nil
}

func (e *Engine) DiscoverByIdentityKey(_ context.Context, _ sdkwallet.DiscoverByIdentityKeyArgs, _ string) (*sdkwallet.DiscoverCertificatesResult, error) {
	return &sdkwallet.DiscoverCertificatesResult{TotalCertificates: 0, Certificates: []sdkwallet.IdentityCertificate{}}, nil
}

func (e *Engine) DiscoverByAttributes(_ context.Context, _ sdkwallet.DiscoverByAttributesArgs, _ string) (*sdkwallet.DiscoverCertificatesResult, error) {
	return &sdkwallet.DiscoverCertificatesResult{TotalCertificates: 0, Certificates: []sdkwallet.IdentityCertificate{}}, nil
}

// -----------------------------------------------------------------------------
// Single Guarded Broadcast Chokepoint (RCA-S3)
// -----------------------------------------------------------------------------

func (e *Engine) broadcastGuarded(ctx context.Context, tx *transaction.Transaction, feeSats, externalSpend uint64) (*transaction.MerklePath, uint32, error) {
	if tx == nil {
		return nil, 0, ErrInvalidArgs
	}
	if !e.svc.hasBroadcaster() {
		return nil, 0, ErrNoSettler
	}
	txid := tx.TxID().String()

	if !isIncomingInternalize(ctx) && e.cfg.SpendGuard != nil {
		if sgErr := e.cfg.SpendGuard(txid, feeSats, externalSpend, isOverrideGuard(ctx)); sgErr != nil {
			return nil, 0, fmt.Errorf("%w: %w", ErrSpendRejected, sgErr)
		}
	}

	// Hydrate unmined ancestors so Settler / testchain receives full SourceTransactions.
	hydrateInputs(tx, nil, e.txCache, e.svc.dbLoader(ctx), 0, e.svc.maxDepth())

	if isAsyncBroadcast(ctx) && e.cfg.Broadcast == nil && e.cfg.Broadcaster != nil {
		e.dispatchAsyncBroadcast(txid, tx)
		return tx.MerklePath, 0, nil
	}

	var bErr error
	if e.cfg.Broadcast != nil {
		// Also broadcast unmined ancestors first in topological order (bcommon/purse.Unmined).
		for _, anc := range purse.Unmined(tx) {
			_ = e.cfg.Broadcast(ctx, anc)
		}
		bErr = e.cfg.Broadcast(ctx, tx)
	} else if e.cfg.Broadcaster != nil {
		for _, anc := range purse.Unmined(tx) {
			_ = e.cfg.Broadcaster.Broadcast(ctx, anc)
		}
		bErr = e.cfg.Broadcaster.Broadcast(ctx, tx)
	}

	if bErr != nil && !IsAlreadyKnownBroadcastError(bErr) {
		if IsUncertainBroadcastError(bErr) {
			return nil, 0, fmt.Errorf("wallet: broadcast %s: %w: %w", txid, ErrBroadcastUnknown, bErr)
		}
		return nil, 0, fmt.Errorf("wallet: broadcast %s: %w", txid, bErr)
	}
	var h uint32
	if tx.MerklePath != nil {
		h = tx.MerklePath.BlockHeight
	}
	return tx.MerklePath, h, nil
}

// BatchBroadcaster is an optional extension implemented by Broadcasters that support multi-tx
// batch submission (e.g. ARC POST /v1/txs) for independent parent-sealed txpipe waves.
type BatchBroadcaster interface {
	BroadcastBatch(ctx context.Context, txs []*transaction.Transaction) []error
}

func (e *Engine) initTxPipe() {
	if e == nil || e.cfg.Broadcast != nil || e.cfg.Broadcaster == nil {
		return
	}
	var sendBatch func(ctx context.Context, batch []txPipeItem) error
	if bb, ok := e.cfg.Broadcaster.(BatchBroadcaster); ok {
		sendBatch = func(ctx context.Context, batch []txPipeItem) error {
			txs := make([]*transaction.Transaction, 0, len(batch))
			for _, it := range batch {
				if it.tx != nil {
					txs = append(txs, it.tx)
				}
			}
			if len(txs) == 0 {
				return nil
			}
			var errs []error
			for _, bErr := range bb.BroadcastBatch(ctx, txs) {
				if bErr != nil && !IsAlreadyKnownBroadcastError(bErr) {
					errs = append(errs, bErr)
				}
			}
			return errors.Join(errs...)
		}
	}
	e.txPipe = newTxPipeBatcher(txPipeConfig{
		SendBatch: sendBatch,
		SendSingle: func(ctx context.Context, tx *transaction.Transaction) error {
			return e.cfg.Broadcaster.Broadcast(ctx, tx)
		},
		OnFail: func(ctx context.Context, txid string, err error) {
			e.logf("wallet: txpipe async broadcast %s failed: %v", txid, err)
			if mErr := e.MarkSubmissionUnknown(ctx, txid); mErr != nil {
				e.logf("wallet: mark submission unknown %s: %v", txid, mErr)
			}
		},
	})
}

func (e *Engine) dispatchAsyncBroadcast(txid string, tx *transaction.Transaction) {
	if e.txPipe != nil && e.txPipe.Submit(txid, tx) {
		return
	}
	select {
	case outgoingBroadcastSem <- struct{}{}:
		e.bgWG.Add(1)
		go func() {
			defer e.bgWG.Done()
			defer func() { <-outgoingBroadcastSem }()
			bCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			for _, anc := range purse.Unmined(tx) {
				_ = e.cfg.Broadcaster.Broadcast(bCtx, anc)
			}
			if err := e.cfg.Broadcaster.Broadcast(bCtx, tx); err != nil && !IsAlreadyKnownBroadcastError(err) {
				e.logf("wallet: async broadcast %s failed: %v", txid, err)
				if mErr := e.MarkSubmissionUnknown(bCtx, txid); mErr != nil {
					e.logf("wallet: mark submission unknown %s: %v", txid, mErr)
				}
			}
		}()
	default:
		// Pool saturated: submit synchronously (including unmined ancestors) rather than dropping broadcast.
		bCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		for _, anc := range purse.Unmined(tx) {
			_ = e.cfg.Broadcaster.Broadcast(bCtx, anc)
		}
		if err := e.cfg.Broadcaster.Broadcast(bCtx, tx); err != nil && !IsAlreadyKnownBroadcastError(err) {
			if mErr := e.MarkSubmissionUnknown(bCtx, txid); mErr != nil {
				e.logf("wallet: mark submission unknown %s: %v", txid, mErr)
			}
		}
	}
}

func (e *Engine) relayIncomingAsync(tx *transaction.Transaction) {
	if tx == nil || tx.MerklePath != nil || e.cfg.Broadcast != nil || e.cfg.Broadcaster == nil {
		return
	}
	select {
	case incomingRelaySem <- struct{}{}:
		e.bgWG.Add(1)
		go func() {
			defer e.bgWG.Done()
			defer func() { <-incomingRelaySem }()
			rCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			for _, anc := range purse.Unmined(tx) {
				_ = e.cfg.Broadcaster.Broadcast(rCtx, anc)
			}
			_ = e.cfg.Broadcaster.Broadcast(rCtx, tx)
		}()
	default:
	}
}
