package wallet

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/spv"
	"github.com/bsv-blockchain/go-sdk/transaction"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/bwallet"
	"github.com/lightwebinc/bcommon/carrier"
	"github.com/lightwebinc/bcommon/chainview"
	"github.com/lightwebinc/bcommon/guard"
	"github.com/lightwebinc/bcommon/purse"
	bcpushdrop "github.com/lightwebinc/bcommon/pushdrop"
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
	BroadcastBatch(ctx context.Context, txs []*transaction.Transaction) error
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
			return bb.BroadcastBatch(ctx, txs)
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
		go func() {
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
		// Pool saturated: submit synchronously rather than dropping broadcast.
		bCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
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
		go func() {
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

// -----------------------------------------------------------------------------
// UTXO Selection, Reservation & Signing via lightwebinc/bcommon/bwallet.Signer
// -----------------------------------------------------------------------------

func carrierFundingDerivationForScript(rawScript []byte) (bcpushdrop.Derivation, bool) {
	if len(rawScript) == 0 {
		return bcpushdrop.Derivation{}, false
	}
	sc := script.Script(rawScript)
	for _, entry := range []struct {
		tag   []byte
		deriv bcpushdrop.Derivation
	}{
		{[]byte{'n', 'k', 0x02}, bcpushdrop.Derivation{Protocol: sdkwallet.Protocol{SecurityLevel: sdkwallet.SecurityLevelEveryApp, Protocol: "nektar"}, KeyID: "record"}},
		{[]byte{'b', 'f', 0x02}, bcpushdrop.Derivation{Protocol: sdkwallet.Protocol{SecurityLevel: sdkwallet.SecurityLevelEveryApp, Protocol: "bfinger"}, KeyID: "record"}},
		{[]byte{'b', 'l', 0x02}, bcpushdrop.Derivation{Protocol: sdkwallet.Protocol{SecurityLevel: sdkwallet.SecurityLevelEveryApp, Protocol: "blogs"}, KeyID: "batch"}},
		{[]byte{'b', 'b', 0x02}, bcpushdrop.Derivation{Protocol: sdkwallet.Protocol{SecurityLevel: sdkwallet.SecurityLevelEveryApp, Protocol: "bbox message"}, KeyID: "envelope"}},
	} {
		if _, ok := carrier.DecodeFunding(&sc, entry.tag); ok {
			return entry.deriv, true
		}
		if _, err := bcpushdrop.DecodeTagged(&sc, entry.tag, 1); err == nil {
			return entry.deriv, true
		}
	}
	return bcpushdrop.Derivation{}, false
}

func (e *Engine) unlockerForUTXO(u reservedUTXO) (transaction.UnlockingScriptTemplate, error) {
	if u.Basket == BasketCarriers {
		if deriv, ok := carrierFundingDerivationForScript(u.LockingScript); ok {
			return deriv.Unlocker(context.Background(), e, e.cfg.Originator), nil
		}
	}
	if u.KeyKind == KeyKindBRC29 {
		d := &bwallet.Derivation{
			SecurityLevel:   int(bwallet.PaymentProtocol.SecurityLevel),
			Protocol:        bwallet.PaymentProtocol.Protocol,
			KeyID:           bwallet.PaymentKeyID(u.DerivationPrefix, u.DerivationSuffix),
			CounterpartyHex: u.SenderIdentityKey,
			OwnerHex:        e.IdentityPubHex(),
		}
		return e.signer.DerivedUnlocker(d), nil
	}
	return e.signer.FundUnlocker(), nil
}

// reserveWalletUTXOs atomically creates a wallet_txs placeholder row and reserves enough spendable UTXOs
// to cover targetSats, preferring proven fuel -> reserve -> default -> funding UTXOs.
func (e *Engine) reserveWalletUTXOs(
	ctx context.Context,
	ref string,
	desc string,
	labels []string,
	targetSats uint64,
	preferredBaskets []string,
) (int64, []reservedUTXO, uint64, error) {
	tip := e.currentTipBestEffort(ctx)
	maxDepth := e.svc.maxDepth()

	e.utxoMu.Lock()
	defer e.utxoMu.Unlock()

	dbTx, err := e.sqlDB.BeginTx(ctx, nil)
	if err != nil {
		return 0, nil, 0, err
	}
	defer func() { _ = dbTx.Rollback() }()

	now := time.Now().Unix()
	labelsJSON, _ := json.Marshal(NormalizeActionLabels(labels...))
	txRes, err := dbTx.ExecContext(ctx, `
		INSERT INTO wallet_txs (txid, reference, status, is_outgoing, description, labels_json, created_at, updated_at)
		VALUES ('', ?, ?, 1, ?, ?, ?, ?)`,
		ref, StatusUnsigned, desc, string(labelsJSON), now, now,
	)
	if err != nil {
		return 0, nil, 0, err
	}
	txRowID, err := txRes.LastInsertId()
	if err != nil {
		return 0, nil, 0, err
	}

	if targetSats == 0 {
		if err := dbTx.Commit(); err != nil {
			return 0, nil, 0, err
		}
		return txRowID, nil, 0, nil
	}

	baskets := preferredBaskets
	if len(baskets) == 0 {
		baskets = []string{BasketFuel, BasketReserve, BasketDefault, BasketFunding}
	}

	rows, err := dbTx.QueryContext(ctx, `
		SELECT o.id, o.txid, o.vout, o.satoshis, o.locking_script, o.basket, o.key_kind,
		       o.derivation_prefix, o.derivation_suffix, o.sender_identity_key,
		       o.utxo_status, o.is_coinbase, o.block_height, o.unproven_depth
		FROM wallet_outputs o
		LEFT JOIN wallet_txs owner ON owner.id = o.tx_row_id
		WHERE o.spendable = 1
		  AND o.reserved_by_tx_id = 0
		  AND o.spent_by_tx_id = 0
		  AND o.satoshis > 0
		  AND o.basket IN ('fuel','reserve','default','nektar fund','nektar funding')
		  AND (o.tx_row_id = 0 OR owner.status NOT IN (`+sqlNonSpendableParentStatuses+`))`,
	)
	if err != nil {
		return 0, nil, 0, err
	}
	defer func() { _ = rows.Close() }()
	var cands []reservedUTXO
	for rows.Next() {
		var u reservedUTXO
		var isCB int
		var blkH uint32
		if sErr := rows.Scan(
			&u.ID, &u.TxID, &u.Vout, &u.Satoshis, &u.LockingScript, &u.Basket, &u.KeyKind,
			&u.DerivationPrefix, &u.DerivationSuffix, &u.SenderIdentityKey,
			&u.UTXOStatus, &isCB, &blkH, &u.UnprovenDepth,
		); sErr != nil {
			return 0, nil, 0, sErr
		}
		if e.isInFlightLocked(u.ID) {
			continue
		}
		if !slices.Contains(baskets, u.Basket) && (u.Basket != BasketFundingLegacy || !slices.Contains(baskets, BasketFunding)) {
			continue
		}
		if isCB != 0 && tip > 0 && uint64(blkH)+bwallet.CoinbaseMaturity > uint64(tip) {
			continue
		}
		if u.UTXOStatus != "mined" && u.UnprovenDepth >= maxDepth {
			continue
		}
		cands = append(cands, u)
	}
	if rErr := rows.Err(); rErr != nil {
		return 0, nil, 0, rErr
	}
	_ = rows.Close()

	selected, selSum := pickBestUTXOs(cands, targetSats, baskets)
	if selSum < targetSats {
		return 0, nil, 0, fmt.Errorf("%w: need %d sats, spendable %d sats", ErrInsufficient, targetSats, selSum)
	}

	for _, u := range selected {
		if _, uErr := dbTx.ExecContext(ctx, `UPDATE wallet_outputs SET reserved_by_tx_id = ? WHERE id = ?`, txRowID, u.ID); uErr != nil {
			return 0, nil, 0, uErr
		}
	}
	if err := dbTx.Commit(); err != nil {
		return 0, nil, 0, err
	}
	for _, u := range selected {
		e.deletePoolCoinByIDLocked(u.ID)
	}
	return txRowID, selected, selSum, nil
}

// reserveWalletUTXOsWithWait mirrors LightBSV producer.Payer.Take: when a single-coin wallet cannot
// immediately cover targetSats ONLY because another in-flight CreateAction(NoSend) on a sibling goroutine
// transiently holds a short-lived reservation whose change output will cover targetSats once broadcast,
// it waits briefly for that reservation to commit rather than failing immediately with ErrInsufficient.
func (e *Engine) reserveWalletUTXOsWithWait(
	ctx context.Context,
	ref string,
	desc string,
	labels []string,
	targetSats uint64,
	preferredBaskets []string,
) (int64, []reservedUTXO, uint64, error) {
	wait := 4 * time.Millisecond
	const maxAttempts = 40
	for attempt := range maxAttempts {
		txRowID, ins, sum, err := e.reserveWalletUTXOs(ctx, ref, desc, labels, targetSats, preferredBaskets)
		if err == nil || !errors.Is(err, ErrInsufficient) || attempt == maxAttempts-1 {
			return txRowID, ins, sum, err
		}
		if e.reservedSpendingPoolSats(ctx) == 0 {
			return 0, nil, 0, err
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return 0, nil, 0, ctx.Err()
		case <-timer.C:
		}
		if wait < 150*time.Millisecond {
			wait *= 2
		}
	}
	return e.reserveWalletUTXOs(ctx, ref, desc, labels, targetSats, preferredBaskets)
}

func (e *Engine) reservedSpendingPoolSats(ctx context.Context) uint64 {
	e.utxoMu.Lock()
	memSum := e.pool.inFlightSum
	e.utxoMu.Unlock()
	if memSum > 0 {
		return memSum
	}
	if e.readDB == nil {
		return 0
	}
	var sum int64
	_ = e.readDB.QueryRowContext(ctx, `
		SELECT COALESCE(SUM(o.satoshis), 0)
		FROM wallet_outputs o
		LEFT JOIN wallet_txs owner ON owner.id = o.tx_row_id
		WHERE o.spendable = 1
		  AND o.spent_by_tx_id = 0
		  AND o.basket IN ('fuel','reserve','default','nektar fund','nektar funding')
		  AND (o.reserved_by_tx_id != 0 OR owner.status = 'nosend')`,
	).Scan(&sum)
	if sum <= 0 {
		return 0
	}
	return uint64(sum)
}

func basketRank(basket string, order []string) int {
	for i, b := range order {
		if b == basket {
			return i
		}
	}
	return len(order)
}

// pickBestUTXOs chooses a single fitting proven UTXO first (minimizing tx size & BEEF size),
// then a small set of proven UTXOs (keeping resulting child depth at 1 instead of chaining deep
// unproven ancestry that can depth-cap both sender change and recipient wallets), then a single
// shallowest-depth unproven UTXO, and finally shallowest-then-largest multi-input accumulation.
func pickBestUTXOs(cands []reservedUTXO, target uint64, order []string) ([]reservedUTXO, uint64) {
	if len(cands) == 0 {
		return nil, 0
	}
	// 1. Single proven coin >= target (preferring basket order, then smallest fitting).
	bestIdx := -1
	for i, c := range cands {
		if c.UTXOStatus != "mined" || c.Satoshis < target {
			continue
		}
		if bestIdx < 0 ||
			basketRank(c.Basket, order) < basketRank(cands[bestIdx].Basket, order) ||
			(basketRank(c.Basket, order) == basketRank(cands[bestIdx].Basket, order) && c.Satoshis < cands[bestIdx].Satoshis) {
			bestIdx = i
		}
	}
	if bestIdx >= 0 {
		return []reservedUTXO{cands[bestIdx]}, cands[bestIdx].Satoshis
	}
	// 1b. Up to 8 proven coins >= target (largest-first) so confirmed depth-0 liquidity is always
	// preferred over chaining a single deep unproven UTXO toward MaxUnprovenDepth.
	var minedOnly []reservedUTXO
	for _, c := range cands {
		if c.UTXOStatus == "mined" {
			minedOnly = append(minedOnly, c)
		}
	}
	if len(minedOnly) >= 2 {
		slices.SortStableFunc(minedOnly, func(a, b reservedUTXO) int {
			if a.Satoshis != b.Satoshis {
				if a.Satoshis > b.Satoshis {
					return -1
				}
				return 1
			}
			return int(a.ID - b.ID)
		})
		const maxProvenCombine = 8
		var mOut []reservedUTXO
		var mSum uint64
		for i := 0; i < len(minedOnly) && i < maxProvenCombine; i++ {
			mOut = append(mOut, minedOnly[i])
			mSum += minedOnly[i].Satoshis
			if mSum >= target {
				return mOut, mSum
			}
		}
	}
	// 2. Single unproven coin >= target (shallowest depth first, then smallest fitting).
	for i, c := range cands {
		if c.Satoshis < target {
			continue
		}
		if bestIdx < 0 ||
			c.UnprovenDepth < cands[bestIdx].UnprovenDepth ||
			(c.UnprovenDepth == cands[bestIdx].UnprovenDepth && c.Satoshis < cands[bestIdx].Satoshis) {
			bestIdx = i
		}
	}
	if bestIdx >= 0 {
		return []reservedUTXO{cands[bestIdx]}, cands[bestIdx].Satoshis
	}
	// 3. Multi-input accumulation: proven first, then shallowest unproven depth, then largest satoshis.
	sorted := slices.Clone(cands)
	slices.SortStableFunc(sorted, func(a, b reservedUTXO) int {
		aMined := a.UTXOStatus == "mined"
		bMined := b.UTXOStatus == "mined"
		if aMined != bMined {
			if aMined {
				return -1
			}
			return 1
		}
		if !aMined && a.UnprovenDepth != b.UnprovenDepth {
			if a.UnprovenDepth < b.UnprovenDepth {
				return -1
			}
			return 1
		}
		if a.Satoshis != b.Satoshis {
			if a.Satoshis > b.Satoshis {
				return -1
			}
			return 1
		}
		return int(a.ID - b.ID)
	})
	var out []reservedUTXO
	var sum uint64
	for _, c := range sorted {
		out = append(out, c)
		sum += c.Satoshis
		if sum >= target {
			break
		}
	}
	return out, sum
}

func (e *Engine) attachReservedParents(ctx context.Context, utxos []reservedUTXO) error {
	for i := range utxos {
		tx, err := e.LoadParsedTx(ctx, utxos[i].TxID)
		if err != nil || tx == nil {
			// Fallback: fetch from Chain if configured.
			if b, bErr := e.svc.GetBEEF(ctx, utxos[i].TxID, nil); bErr == nil && b != nil {
				tx = b.FindTransaction(utxos[i].TxID)
			}
		}
		if tx == nil {
			return fmt.Errorf("wallet: parent transaction %s missing for UTXO %s:%d", utxos[i].TxID, utxos[i].TxID, utxos[i].Vout)
		}
		utxos[i].SourceTx = tx
	}
	return nil
}

func (e *Engine) releaseTxReservation(ctx context.Context, txRowID int64) {
	if e.sqlDB == nil || txRowID <= 0 {
		return
	}
	dbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	e.utxoMu.Lock()
	defer e.utxoMu.Unlock()
	_, _ = e.sqlDB.ExecContext(dbCtx, `UPDATE wallet_outputs SET reserved_by_tx_id = 0 WHERE reserved_by_tx_id = ?`, txRowID)
	_, _ = e.sqlDB.ExecContext(dbCtx, `DELETE FROM wallet_outputs WHERE tx_row_id = ?`, txRowID)
	_, _ = e.sqlDB.ExecContext(dbCtx, `DELETE FROM wallet_txs WHERE id = ?`, txRowID)
	e.invalidatePoolLocked()
}

// -----------------------------------------------------------------------------
// BRC-100 CreateAction, SignAction, AbortAction
// -----------------------------------------------------------------------------

func (e *Engine) CreateAction(ctx context.Context, args sdkwallet.CreateActionArgs, _ string) (*sdkwallet.CreateActionResult, error) {
	signAndProc := true
	noSend := false
	acceptDelayed := e.profile.DefaultAcceptDelayed
	if args.Options != nil {
		if args.Options.SignAndProcess != nil {
			signAndProc = *args.Options.SignAndProcess
		}
		if args.Options.NoSend != nil {
			noSend = *args.Options.NoSend
		}
		if args.Options.AcceptDelayedBroadcast != nil {
			acceptDelayed = *args.Options.AcceptDelayedBroadcast
		}
	}

	extInputs, inBeef, extSum, extraScriptBytes, err := e.parseExternalActionInputs(args)
	if err != nil {
		return nil, err
	}

	plannedOuts, outSum, extOutSum := buildPlannedOutputs(args.Outputs, e.fundScript)
	plannedOutBytes := plannedOutputsWireBytes(plannedOuts)
	// Fast-fail genuinely empty 0-sat wallets before calling remote ARC /policy fee discovery
	// (shaves 2-4s off cold-start probes), while allowing concurrent callers to proceed into
	// reserveWalletUTXOsWithWait whenever sibling goroutines transiently hold in-flight UTXOs.
	if extSum <= outSum {
		if bal, bErr := e.Balance(ctx); bErr == nil && bal.SpendableSats == 0 && e.reservedSpendingPoolSats(ctx) == 0 {
			return nil, ErrInsufficient
		}
	}
	fees := e.activeFees(ctx)

	estWalletIns := 1
	if extSum > outSum {
		estWalletIns = 0
	}
	estBytes := 12 + extraScriptBytes + estWalletIns*149 + plannedOutBytes + 34
	estFee, fErr := fees.For(estBytes)
	if fErr != nil {
		return nil, fErr
	}

	var needFromWallet uint64
	if outSum+estFee > extSum {
		needFromWallet = (outSum + estFee) - extSum
	}

	ref := randomActionRef()
	var txRowID int64
	var walletIns []reservedUTXO
	var walletSum uint64
	rollback := func() {
		if txRowID > 0 {
			e.releaseTxReservation(ctx, txRowID)
		} else {
			e.releaseMemoryUTXOs(walletIns)
		}
	}

	if signAndProc {
		walletIns, walletSum, err = e.reserveMemoryUTXOsWithWait(ctx, needFromWallet, nil)
	} else {
		txRowID, walletIns, walletSum, err = e.reserveWalletUTXOsWithWait(ctx, ref, args.Description, args.Labels, needFromWallet, nil)
	}
	if err != nil {
		return nil, err
	}

	// Re-check multi-input fee bump up to 3 times if combining multiple small UTXOs raises fee above reserved sum.
	for range 3 {
		actualEstBytes := 12 + extraScriptBytes + len(walletIns)*149 + plannedOutBytes + 34
		actualEstFee, fErr := fees.For(actualEstBytes)
		if fErr != nil {
			rollback()
			return nil, fErr
		}
		if extSum+walletSum >= outSum+actualEstFee {
			break
		}
		rollback()
		need2 := (outSum + actualEstFee) - extSum
		if signAndProc {
			walletIns, walletSum, err = e.reserveMemoryUTXOsWithWait(ctx, need2, nil)
		} else {
			txRowID, walletIns, walletSum, err = e.reserveWalletUTXOsWithWait(ctx, ref, args.Description, args.Labels, need2, nil)
		}
		if err != nil {
			return nil, err
		}
	}

	if err := e.attachReservedParents(ctx, walletIns); err != nil {
		rollback()
		return nil, err
	}

	version := uint32(1)
	if args.Version != nil && *args.Version > 0 {
		version = *args.Version
	}
	var lockTime uint32
	if args.LockTime != nil {
		lockTime = *args.LockTime
	}

	hint := externalSpendFromCtx(ctx)
	extSpend := extOutSum
	if hint.set {
		if !hint.sweepAll {
			extSpend = hint.sats
		}
	}

	if !signAndProc {
		return e.buildTwoPhaseUnsignedAction(ctx, txRowID, ref, extInputs, inBeef, walletIns, plannedOuts, version, lockTime, extSpend, fees)
	}

	return e.finishSignedAction(ctx, txRowID, ref, args.Description, args.Labels, extInputs, inBeef, walletIns, plannedOuts, version, lockTime, extSpend, fees, noSend, acceptDelayed)
}

func (e *Engine) parseExternalActionInputs(args sdkwallet.CreateActionArgs) ([]pendingExternalInput, *transaction.Beef, uint64, int, error) {
	if len(args.Inputs) == 0 {
		return nil, nil, 0, 0, nil
	}
	if len(args.InputBEEF) == 0 {
		return nil, nil, 0, 0, fmt.Errorf("%w: InputBEEF required when CreateAction specifies external Inputs", ErrInvalidArgs)
	}
	inBeef, _, _, err := guard.ParseBEEF(args.InputBEEF, guard.DefaultBound)
	if err != nil || inBeef == nil {
		return nil, nil, 0, 0, fmt.Errorf("%w: invalid InputBEEF: %w", ErrInvalidArgs, err)
	}
	out := make([]pendingExternalInput, 0, len(args.Inputs))
	var sum uint64
	var extraBytes int
	for i, in := range args.Inputs {
		srcID := in.Outpoint.Txid.String()
		srcTx := inBeef.FindTransaction(srcID)
		if srcTx == nil || int(in.Outpoint.Index) >= len(srcTx.Outputs) || srcTx.Outputs[in.Outpoint.Index] == nil {
			return nil, nil, 0, 0, fmt.Errorf("%w: external input %d (%s.%d) missing from InputBEEF", ErrInvalidArgs, i, srcID, in.Outpoint.Index)
		}
		prevOut := srcTx.Outputs[in.Outpoint.Index]
		seq := uint32(transaction.DefaultSequenceNumber)
		if in.SequenceNumber != nil {
			seq = *in.SequenceNumber
		}
		uLen := in.UnlockingScriptLength
		if len(in.UnlockingScript) > 0 {
			uLen = uint32(len(in.UnlockingScript))
		} else if uLen == 0 {
			uLen = 108
		}
		extraBytes += 41 + int(uLen)
		sum += prevOut.Satoshis
		out = append(out, pendingExternalInput{
			TxID:                  srcID,
			Vout:                  in.Outpoint.Index,
			Satoshis:              prevOut.Satoshis,
			LockingScript:         append([]byte(nil), (*prevOut.LockingScript)...),
			UnlockingScript:       append([]byte(nil), in.UnlockingScript...),
			UnlockingScriptLength: uLen,
			SequenceNumber:        seq,
		})
	}
	return out, inBeef, sum, extraBytes, nil
}

func buildPlannedOutputs(outs []sdkwallet.CreateActionOutput, fundScript *script.Script) ([]pendingPlannedOutput, uint64, uint64) {
	planned := make([]pendingPlannedOutput, 0, len(outs)+1)
	var outSum, extOutSum uint64
	fundBytes := []byte(*fundScript)
	for _, o := range outs {
		basket := strings.TrimSpace(o.Basket)
		keyKind := KeyKindCustom
		if bytes.Equal(o.LockingScript, fundBytes) {
			keyKind = KeyKindFund
			if basket == "" {
				basket = BasketDefault
			}
		}
		outSum += o.Satoshis
		if !IsSpendingBasket(basket) {
			extOutSum += o.Satoshis
		}
		planned = append(planned, pendingPlannedOutput{
			LockingScript:      append([]byte(nil), o.LockingScript...),
			Satoshis:           o.Satoshis,
			Basket:             basket,
			KeyKind:            keyKind,
			Tags:               NormalizeActionLabels(o.Tags...),
			CustomInstructions: o.CustomInstructions,
			OutputDescription:  o.OutputDescription,
		})
	}
	return planned, outSum, extOutSum
}

func varIntWireLen(n int) int {
	switch {
	case n < 0xfd:
		return 1
	case n <= 0xffff:
		return 3
	case n <= 0xffffffff:
		return 5
	default:
		return 9
	}
}

func plannedOutputsWireBytes(outs []pendingPlannedOutput) int {
	total := 0
	for _, po := range outs {
		total += 8 + varIntWireLen(len(po.LockingScript)) + len(po.LockingScript)
	}
	return total
}

func (e *Engine) buildTwoPhaseUnsignedAction(
	ctx context.Context,
	txRowID int64,
	ref string,
	extInputs []pendingExternalInput,
	inBeef *transaction.Beef,
	walletIns []reservedUTXO,
	plannedOuts []pendingPlannedOutput,
	version, lockTime uint32,
	extSpend uint64,
	fees interface{ For(int) (uint64, error) },
) (*sdkwallet.CreateActionResult, error) {
	var inSum, outSum uint64
	var extBytes int
	for _, ei := range extInputs {
		inSum += ei.Satoshis
		extBytes += 41 + int(ei.UnlockingScriptLength)
	}
	for _, wi := range walletIns {
		inSum += wi.Satoshis
	}
	for _, po := range plannedOuts {
		outSum += po.Satoshis
	}

	dust := DefaultNetworkFees.Dust
	estSizeWithChange := 10 + extBytes + len(walletIns)*149 + plannedOutputsWireBytes(plannedOuts) + 34
	feeSats, err := fees.For(estSizeWithChange)
	if err != nil {
		e.releaseTxReservation(ctx, txRowID)
		return nil, err
	}
	if inSum < outSum+feeSats {
		e.releaseTxReservation(ctx, txRowID)
		return nil, fmt.Errorf("%w: inputs %d < outputs %d + fee %d", ErrInsufficient, inSum, outSum, feeSats)
	}

	outsWithChange := slices.Clone(plannedOuts)
	if rest := inSum - outSum - feeSats; rest >= dust {
		outsWithChange = append(outsWithChange, pendingPlannedOutput{
			LockingScript: append([]byte(nil), (*e.fundScript)...),
			Satoshis:      rest,
			Basket:        BasketDefault,
			KeyKind:       KeyKindFund,
			IsChange:      true,
		})
	} else {
		feeSats = inSum - outSum
	}

	tx := e.assembleUnsignedSkeleton(extInputs, inBeef, walletIns, outsWithChange, version, lockTime)
	signableBEEF, err := SafeAtomicBEEF(tx)
	if err != nil {
		e.releaseTxReservation(ctx, txRowID)
		return nil, fmt.Errorf("wallet: encode signable BEEF: %w", err)
	}

	meta := pendingActionMeta{
		ExternalInputs: extInputs,
		WalletInputs:   walletIns,
		Outputs:        outsWithChange,
		LockTime:       lockTime,
		Version:        version,
		FeeSats:        feeSats,
		ExternalSpend:  extSpend,
	}
	metaBytes, _ := json.Marshal(meta)

	var rawInBeef []byte
	if inBeef != nil {
		rawInBeef, _ = inBeef.Bytes()
	}

	e.utxoMu.Lock()
	_, uErr := e.sqlDB.ExecContext(ctx, `
		UPDATE wallet_txs
		SET pending_json = ?, atomic_beef = ?, fee_sats = ?, external_spend = ?, version = ?, lock_time = ?, updated_at = ?
		WHERE id = ?`,
		string(metaBytes), rawInBeef, feeSats, extSpend, version, lockTime, time.Now().Unix(), txRowID,
	)
	e.utxoMu.Unlock()
	if uErr != nil {
		e.releaseTxReservation(ctx, txRowID)
		return nil, uErr
	}

	return &sdkwallet.CreateActionResult{
		SignableTransaction: &sdkwallet.SignableTransaction{
			Reference: []byte(ref),
			Tx:        signableBEEF,
		},
	}, nil
}

func (e *Engine) assembleUnsignedSkeleton(
	extInputs []pendingExternalInput,
	inBeef *transaction.Beef,
	walletIns []reservedUTXO,
	outs []pendingPlannedOutput,
	version, lockTime uint32,
) *transaction.Transaction {
	tx := transaction.NewTransaction()
	tx.Version = version
	tx.LockTime = lockTime
	for _, ei := range extInputs {
		var srcTx *transaction.Transaction
		if inBeef != nil {
			srcTx = inBeef.FindTransaction(ei.TxID)
		}
		h, _ := chainhash.NewHashFromHex(ei.TxID)
		var us *script.Script
		if len(ei.UnlockingScript) > 0 {
			s := script.Script(append([]byte(nil), ei.UnlockingScript...))
			us = &s
		}
		tx.AddInput(&transaction.TransactionInput{
			SourceTXID:        h,
			SourceTxOutIndex:  ei.Vout,
			SourceTransaction: srcTx,
			UnlockingScript:   us,
			SequenceNumber:    ei.SequenceNumber,
		})
	}
	for _, wi := range walletIns {
		h, _ := chainhash.NewHashFromHex(wi.TxID)
		tx.AddInput(&transaction.TransactionInput{
			SourceTXID:        h,
			SourceTxOutIndex:  wi.Vout,
			SourceTransaction: wi.SourceTx,
			SequenceNumber:    transaction.DefaultSequenceNumber,
		})
	}
	for _, po := range outs {
		ls := script.Script(append([]byte(nil), po.LockingScript...))
		tx.AddOutput(&transaction.TransactionOutput{
			Satoshis:      po.Satoshis,
			LockingScript: &ls,
		})
	}
	return tx
}

func (e *Engine) finishSignedAction(
	ctx context.Context,
	txRowID int64,
	ref, desc string,
	labels []string,
	extInputs []pendingExternalInput,
	inBeef *transaction.Beef,
	walletIns []reservedUTXO,
	plannedOuts []pendingPlannedOutput,
	version, lockTime uint32,
	extSpend uint64,
	fees interface{ For(int) (uint64, error) },
	noSend, acceptDelayed bool,
) (*sdkwallet.CreateActionResult, error) {
	release := func() {
		if txRowID > 0 {
			e.releaseTxReservation(ctx, txRowID)
		} else {
			e.releaseMemoryUTXOs(walletIns)
		}
	}
	commitFn := func(tx *transaction.Transaction, storedBeef []byte, finalOuts []pendingPlannedOutput, st string, feeSats uint64, mp *transaction.MerklePath, height uint32) error {
		if txRowID > 0 {
			return e.commitActionTx(ctx, txRowID, tx, storedBeef, walletIns, finalOuts, st, feeSats, extSpend, mp, height)
		}
		return e.commitSinglePassActionTx(ctx, ref, desc, labels, extInputs, tx, storedBeef, walletIns, finalOuts, st, feeSats, extSpend, mp, height)
	}

	tx, finalOuts, feeSats, err := e.buildAndSignIterative(extInputs, inBeef, walletIns, plannedOuts, version, lockTime, fees)
	if err != nil {
		release()
		return nil, err
	}
	if err := chronicleVerifyAllInputs(tx); err != nil {
		release()
		return nil, err
	}

	txidHash := tx.TxID()
	txid := txidHash.String()
	beef, bErr := SafeAtomicBEEF(tx)
	if bErr != nil {
		release()
		return nil, bErr
	}

	if noSend {
		if err := commitFn(tx, beef, finalOuts, StatusNoSend, feeSats, nil, 0); err != nil {
			release()
			return nil, err
		}
		e.txCache.Put(txid, tx)
		return &sdkwallet.CreateActionResult{Txid: *txidHash, Tx: beef}, nil
	}

	if acceptDelayed {
		if err := commitFn(tx, beef, finalOuts, StatusSending, feeSats, nil, 0); err != nil {
			release()
			return nil, err
		}
		e.txCache.Put(txid, tx)
		return &sdkwallet.CreateActionResult{Txid: *txidHash, Tx: beef}, nil
	}

	mp, height, sendErr := e.broadcastGuarded(ctx, tx, feeSats, extSpend)
	if sendErr != nil {
		if errors.Is(sendErr, ErrSpendRejected) {
			release()
			return nil, sendErr
		}
		// Broadcast outcome uncertain or post-submit error: persist as submission_unknown so inputs stay locked!
		if cErr := commitFn(tx, beef, finalOuts, StatusSubmissionUnknown, feeSats, nil, 0); cErr != nil {
			release()
		}
		e.txCache.Put(txid, tx)
		return nil, sendErr
	}

	st := StatusUnproven
	storedBeef := beef
	if mp != nil {
		st = StatusCompleted
		tx.MerklePath = mp
		if mb, mErr := SafeAtomicBEEF(tx); mErr == nil {
			storedBeef = mb
		}
	}
	if err := commitFn(tx, storedBeef, finalOuts, st, feeSats, mp, height); err != nil {
		release()
		return nil, err
	}
	e.txCache.Put(txid, tx)
	e.fuel.Wake()
	return &sdkwallet.CreateActionResult{Txid: *txidHash, Tx: beef}, nil
}

// buildAndSignIterative mirrors bcommon/mint's exact iterative fee loop while supporting mixed
// external covenant inputs + multiple wallet inputs (signed via bwallet.Signer unlockers outside SQLite locks).
func (e *Engine) buildAndSignIterative(
	extInputs []pendingExternalInput,
	inBeef *transaction.Beef,
	walletIns []reservedUTXO,
	plannedOuts []pendingPlannedOutput,
	version, lockTime uint32,
	fees interface{ For(int) (uint64, error) },
) (*transaction.Transaction, []pendingPlannedOutput, uint64, error) {
	var inSum, outSum uint64
	for _, ei := range extInputs {
		inSum += ei.Satoshis
	}
	for _, wi := range walletIns {
		inSum += wi.Satoshis
	}
	for _, po := range plannedOuts {
		outSum += po.Satoshis
	}
	unlockers := make([]transaction.UnlockingScriptTemplate, len(walletIns))
	for i, wi := range walletIns {
		u, err := e.unlockerForUTXO(wi)
		if err != nil {
			return nil, nil, 0, err
		}
		unlockers[i] = u
	}

	fee, err := fees.For(0)
	if err != nil {
		return nil, nil, 0, err
	}
	dust := DefaultNetworkFees.Dust

	freePoolCoins := e.freeSpendableCoinCount()
	for range 6 {
		if inSum < outSum+fee {
			return nil, nil, 0, fmt.Errorf("%w: inputs %d < outputs %d + fee %d", ErrInsufficient, inSum, outSum, fee)
		}
		outs := slices.Clone(plannedOuts)
		if rest := inSum - outSum - fee; rest >= dust {
			outs = append(outs, e.planSplitChangeOutputs(rest, dust, freePoolCoins, len(plannedOuts))...)
		}
		tx := transaction.NewTransaction()
		tx.Version = version
		tx.LockTime = lockTime
		for _, ei := range extInputs {
			var srcTx *transaction.Transaction
			if inBeef != nil {
				srcTx = inBeef.FindTransaction(ei.TxID)
			}
			h, _ := chainhash.NewHashFromHex(ei.TxID)
			s := script.Script(append([]byte(nil), ei.UnlockingScript...))
			tx.AddInput(&transaction.TransactionInput{
				SourceTXID:        h,
				SourceTxOutIndex:  ei.Vout,
				SourceTransaction: srcTx,
				UnlockingScript:   &s,
				SequenceNumber:    ei.SequenceNumber,
			})
		}
		for i, wi := range walletIns {
			tx.AddInputFromTx(wi.SourceTx, wi.Vout, unlockers[i])
		}
		for _, po := range outs {
			ls := script.Script(append([]byte(nil), po.LockingScript...))
			tx.AddOutput(&transaction.TransactionOutput{
				Satoshis:      po.Satoshis,
				LockingScript: &ls,
			})
		}
		if err := e.signWalletInputsOnly(tx, len(extInputs), unlockers); err != nil {
			return nil, nil, 0, err
		}
		need, err := fees.For(tx.Size())
		if err != nil {
			return nil, nil, 0, err
		}
		actualFee := inSum - tx.TotalOutputSatoshis()
		if need <= actualFee {
			return tx, outs, actualFee, nil
		}
		fee, err = fees.For(tx.Size() + 2*len(tx.Inputs))
		if err != nil {
			return nil, nil, 0, err
		}
	}
	return nil, nil, 0, errors.New("wallet: fee calculation did not converge")
}

func (e *Engine) signWalletInputsOnly(tx *transaction.Transaction, offset int, unlockers []transaction.UnlockingScriptTemplate) error {
	for i, u := range unlockers {
		idx := offset + i
		us, err := u.Sign(tx, uint32(idx))
		if err != nil {
			return fmt.Errorf("wallet: sign input %d: %w", idx, err)
		}
		tx.Inputs[idx].UnlockingScript = us
	}
	return nil
}

func (e *Engine) commitActionTx(
	ctx context.Context,
	txRowID int64,
	tx *transaction.Transaction,
	beef []byte,
	walletIns []reservedUTXO,
	outs []pendingPlannedOutput,
	status string,
	feeSats, extSpend uint64,
	mp *transaction.MerklePath,
	height uint32,
) error {
	txid := tx.TxID().String()
	maxInDepth := 0
	for _, wi := range walletIns {
		if wi.UTXOStatus != "mined" && wi.UnprovenDepth+1 > maxInDepth {
			maxInDepth = wi.UnprovenDepth + 1
		}
	}
	if mp == nil && maxInDepth == 0 {
		maxInDepth = 1
	}
	if mp != nil {
		maxInDepth = 0
	}

	e.utxoMu.Lock()
	defer e.utxoMu.Unlock()

	// Detach caller cancellation so an already-broadcast transaction NEVER fails to commit
	// its spent inputs and change outputs into wallet.sqlite (which would strand change sats).
	dbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	ctx = dbCtx

	dbTx, err := e.sqlDB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = dbTx.Rollback() }()

	now := time.Now().Unix()
	var bumpBytes []byte
	if mp != nil {
		bumpBytes = mp.Bytes()
		if height == 0 {
			height = mp.BlockHeight
		}
	}

	if _, err := dbTx.ExecContext(ctx, `
		UPDATE wallet_txs
		SET txid = ?, status = ?, satoshis = ?, external_spend = ?, fee_sats = ?,
		    raw_tx = ?, atomic_beef = ?, pending_json = '', bump = ?, block_height = ?,
		    version = ?, lock_time = ?, updated_at = ?
		WHERE id = ?`,
		txid, status, -int64(extSpend+feeSats), extSpend, feeSats,
		tx.Bytes(), beef, bumpBytes, height, tx.Version, tx.LockTime, now, txRowID,
	); err != nil {
		return err
	}

	switch status {
	case StatusNoSend, StatusSending:
		// Keep inputs reserved (spendable=1, reserved_by_tx_id=txRowID) until broadcast completes.
	default:
		// Completed, unproven, or submission_unknown: mark wallet inputs spent!
		for _, wi := range walletIns {
			if _, err := dbTx.ExecContext(ctx, `
				UPDATE wallet_outputs
				SET spendable = 0, reserved_by_tx_id = 0, spent_by_tx_id = ?
				WHERE id = ?`, txRowID, wi.ID); err != nil {
				return err
			}
		}
		for _, in := range tx.Inputs {
			if in != nil && in.SourceTXID != nil {
				_, _ = dbTx.ExecContext(ctx, `
					UPDATE wallet_outputs
					SET spendable = 0, reserved_by_tx_id = 0, spent_by_tx_id = ?
					WHERE txid = ? AND vout = ? AND id NOT IN (SELECT id FROM wallet_outputs WHERE tx_row_id = ?)`,
					txRowID, in.SourceTXID.String(), in.SourceTxOutIndex, txRowID,
				)
			}
		}
	}

	outSpendable := 0
	if status == StatusCompleted || status == StatusUnproven {
		outSpendable = 1
	}
	utxoSt := "unproven"
	if status == StatusCompleted {
		utxoSt = "mined"
	}

	for vout, po := range outs {
		if po.Basket == "" && po.KeyKind == KeyKindCustom {
			// External recipient output (not tracked in a wallet basket).
			continue
		}
		sp := outSpendable
		if po.Satoshis == 0 {
			sp = 0
		}
		tagsJSON, _ := json.Marshal(po.Tags)
		if _, err := dbTx.ExecContext(ctx, `
			INSERT INTO wallet_outputs (
				tx_row_id, txid, vout, satoshis, locking_script, basket, spendable,
				utxo_status, key_kind, tags_json, custom_instructions, output_description,
				block_height, unproven_depth, created_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(txid, vout) DO UPDATE SET
				tx_row_id = excluded.tx_row_id,
				spendable = excluded.spendable,
				utxo_status = excluded.utxo_status,
				block_height = excluded.block_height`,
			txRowID, txid, uint32(vout), po.Satoshis, po.LockingScript, po.Basket, sp,
			utxoSt, po.KeyKind, string(tagsJSON), po.CustomInstructions, po.OutputDescription,
			height, maxInDepth, now,
		); err != nil {
			return err
		}
	}

	if err := dbTx.Commit(); err != nil {
		return err
	}
	e.invalidatePoolLocked()
	return nil
}

func (e *Engine) SignAction(ctx context.Context, args sdkwallet.SignActionArgs, _ string) (*sdkwallet.SignActionResult, error) {
	ref := string(args.Reference)
	if ref == "" {
		return nil, fmt.Errorf("%w: SignAction requires Reference", ErrInvalidArgs)
	}
	noSend := false
	acceptDelayed := false
	if args.Options != nil {
		if args.Options.NoSend != nil {
			noSend = *args.Options.NoSend
		}
		if args.Options.AcceptDelayedBroadcast != nil {
			acceptDelayed = *args.Options.AcceptDelayedBroadcast
		}
	}

	var txRowID int64
	var status, pendingJSON string
	var rawInBeef []byte
	if err := e.readDB.QueryRowContext(ctx,
		`SELECT id, status, pending_json, atomic_beef FROM wallet_txs WHERE reference = ? LIMIT 1`,
		ref,
	).Scan(&txRowID, &status, &pendingJSON, &rawInBeef); err != nil {
		return nil, fmt.Errorf("wallet: SignAction reference %q not found: %w", ref, err)
	}
	if status != StatusUnsigned || pendingJSON == "" {
		return nil, fmt.Errorf("wallet: SignAction reference %q has status %q (expected unsigned)", ref, status)
	}

	var meta pendingActionMeta
	if err := json.Unmarshal([]byte(pendingJSON), &meta); err != nil {
		return nil, fmt.Errorf("wallet: decode pending action %q: %w", ref, err)
	}
	var inBeef *transaction.Beef
	if len(rawInBeef) > 0 {
		inBeef, _, _, _ = guard.ParseBEEF(rawInBeef, guard.DefaultBound)
	}
	if err := e.attachReservedParents(ctx, meta.WalletInputs); err != nil {
		return nil, err
	}

	for idx, sp := range args.Spends {
		if int(idx) >= len(meta.ExternalInputs) {
			return nil, fmt.Errorf("%w: SignAction spend index %d out of external input range %d", ErrInvalidArgs, idx, len(meta.ExternalInputs))
		}
		meta.ExternalInputs[idx].UnlockingScript = append([]byte(nil), sp.UnlockingScript...)
		if sp.SequenceNumber != nil {
			meta.ExternalInputs[idx].SequenceNumber = *sp.SequenceNumber
		}
	}

	// Build exact transaction preserving exact input & output indices (critical for Rúnar BIP-143 sighashes!).
	tx := e.assembleUnsignedSkeleton(meta.ExternalInputs, inBeef, meta.WalletInputs, meta.Outputs, meta.Version, meta.LockTime)
	unlockers := make([]transaction.UnlockingScriptTemplate, len(meta.WalletInputs))
	for i, wi := range meta.WalletInputs {
		u, err := e.unlockerForUTXO(wi)
		if err != nil {
			return nil, err
		}
		unlockers[i] = u
	}
	if err := e.signWalletInputsOnly(tx, len(meta.ExternalInputs), unlockers); err != nil {
		return nil, err
	}
	if err := chronicleVerifyAllInputs(tx); err != nil {
		return nil, err
	}

	txidHash := tx.TxID()
	txid := txidHash.String()
	feeSats := ComputeTxFee(tx)
	if feeSats == 0 {
		feeSats = meta.FeeSats
	}

	if noSend {
		beef, err := SafeAtomicBEEF(tx)
		if err != nil {
			return nil, err
		}
		if err := e.commitActionTx(ctx, txRowID, tx, beef, meta.WalletInputs, meta.Outputs, StatusNoSend, feeSats, meta.ExternalSpend, nil, 0); err != nil {
			return nil, err
		}
		e.txCache.Put(txid, tx)
		return &sdkwallet.SignActionResult{Txid: *txidHash, Tx: beef}, nil
	}

	if acceptDelayed {
		beef, err := SafeAtomicBEEF(tx)
		if err != nil {
			return nil, err
		}
		if err := e.commitActionTx(ctx, txRowID, tx, beef, meta.WalletInputs, meta.Outputs, StatusSending, feeSats, meta.ExternalSpend, nil, 0); err != nil {
			return nil, err
		}
		e.txCache.Put(txid, tx)
		return &sdkwallet.SignActionResult{Txid: *txidHash, Tx: beef}, nil
	}

	mp, height, bErr := e.broadcastGuarded(ctx, tx, feeSats, meta.ExternalSpend)
	if bErr != nil {
		if _, refused := chainview.RefusedAnswer(bErr); errors.Is(bErr, ErrSpendRejected) || refused {
			e.releaseTxReservation(ctx, txRowID)
			return nil, bErr
		}
		beef, _ := SafeAtomicBEEF(tx)
		_ = e.commitActionTx(ctx, txRowID, tx, beef, meta.WalletInputs, meta.Outputs, StatusSubmissionUnknown, feeSats, meta.ExternalSpend, nil, 0)
		e.txCache.Put(txid, tx)
		return nil, bErr
	}

	st := StatusUnproven
	if mp != nil {
		st = StatusCompleted
		tx.MerklePath = mp
	}
	beef, err := SafeAtomicBEEF(tx)
	if err != nil {
		return nil, err
	}
	if err := e.commitActionTx(ctx, txRowID, tx, beef, meta.WalletInputs, meta.Outputs, st, feeSats, meta.ExternalSpend, mp, height); err != nil {
		return nil, err
	}
	e.txCache.Put(txid, tx)
	e.fuel.Wake()
	return &sdkwallet.SignActionResult{Txid: *txidHash, Tx: beef}, nil
}

func (e *Engine) AbortAction(ctx context.Context, args sdkwallet.AbortActionArgs, _ string) (*sdkwallet.AbortActionResult, error) {
	ref := string(args.Reference)
	if ref == "" {
		return nil, fmt.Errorf("%w: AbortAction requires Reference", ErrInvalidArgs)
	}
	e.utxoMu.Lock()
	defer e.utxoMu.Unlock()

	var rowID int64
	var status, txid string
	if err := e.sqlDB.QueryRowContext(ctx, `SELECT id, status, txid FROM wallet_txs WHERE reference = ? LIMIT 1`, ref).Scan(&rowID, &status, &txid); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return &sdkwallet.AbortActionResult{Aborted: false}, nil
		}
		return nil, err
	}
	if status == StatusCompleted || status == StatusUnproven || status == StatusSubmissionUnknown {
		return nil, fmt.Errorf("wallet: cannot abort %s transaction %s", status, ref)
	}
	dbTx, err := e.sqlDB.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = dbTx.Rollback() }()

	_, _ = dbTx.ExecContext(ctx, `UPDATE wallet_outputs SET reserved_by_tx_id = 0 WHERE reserved_by_tx_id = ?`, rowID)
	_, _ = dbTx.ExecContext(ctx, `DELETE FROM wallet_outputs WHERE tx_row_id = ?`, rowID)
	_, _ = dbTx.ExecContext(ctx, `UPDATE wallet_txs SET status = ?, pending_json = '', updated_at = ? WHERE id = ?`, StatusAborted, time.Now().Unix(), rowID)
	if txid != "" {
		e.txCache.Delete(txid)
	}
	if err := dbTx.Commit(); err != nil {
		return nil, err
	}
	e.invalidatePoolLocked()
	return &sdkwallet.AbortActionResult{Aborted: true}, nil
}

// -----------------------------------------------------------------------------
// BRC-100 InternalizeAction (bcommon/purse + bwallet.Derivation + Basket Insertion)
// -----------------------------------------------------------------------------

type verifiedInternalizeOut struct {
	vout               uint32
	satoshis           uint64
	lockingScript      []byte
	basket             string
	keyKind            string
	prefixB64          string
	suffixB64          string
	senderHex          string
	customInstructions string
	tags               []string
}

func (e *Engine) InternalizeAction(ctx context.Context, args sdkwallet.InternalizeActionArgs, _ string) (*sdkwallet.InternalizeActionResult, error) {
	if len(args.Outputs) == 0 {
		return nil, fmt.Errorf("%w: InternalizeAction requires at least one output", ErrInvalidArgs)
	}
	tx := PreverifiedTxFromCtx(ctx)
	if tx == nil {
		var err error
		_, tx, _, err = guard.ParseBEEF(args.Tx, guard.DefaultBound)
		if err != nil || tx == nil {
			return nil, fmt.Errorf("wallet: invalid InternalizeAction AtomicBEEF: %w", err)
		}
		if e.cfg.Tracker == nil {
			return nil, ErrNoChain
		}
		ok, vErr := spv.Verify(ctx, tx, e.cfg.Tracker, nil)
		if vErr != nil || !ok {
			return nil, fmt.Errorf("wallet: InternalizeAction SPV verification failed: %w", vErr)
		}
	}

	meHex := e.IdentityPubHex()
	verifiedOuts := make([]verifiedInternalizeOut, 0, len(args.Outputs))
	var totalCredited uint64

	for _, io := range args.Outputs {
		if uint64(io.OutputIndex) >= uint64(len(tx.Outputs)) {
			return nil, fmt.Errorf("%w: output index %d out of range", ErrInvalidArgs, io.OutputIndex)
		}
		txOut := tx.Outputs[io.OutputIndex]
		if txOut == nil || txOut.LockingScript == nil {
			return nil, fmt.Errorf("%w: output %d missing locking script", ErrInvalidArgs, io.OutputIndex)
		}
		switch io.Protocol {
		case sdkwallet.InternalizeProtocolWalletPayment:
			if io.PaymentRemittance == nil || io.PaymentRemittance.SenderIdentityKey == nil {
				return nil, fmt.Errorf("%w: wallet payment output %d missing PaymentRemittance", ErrInvalidArgs, io.OutputIndex)
			}
			preB64 := base64.StdEncoding.EncodeToString(io.PaymentRemittance.DerivationPrefix)
			sufB64 := base64.StdEncoding.EncodeToString(io.PaymentRemittance.DerivationSuffix)
			senderHex := hex.EncodeToString(io.PaymentRemittance.SenderIdentityKey.Compressed())
			// Validate via bcommon/purse.Remittance + bwallet.Derivation!
			if _, rErr := purse.Remittance(preB64, sufB64, senderHex); rErr != nil {
				return nil, rErr
			}
			d := &bwallet.Derivation{
				SecurityLevel:   int(bwallet.PaymentProtocol.SecurityLevel),
				Protocol:        bwallet.PaymentProtocol.Protocol,
				KeyID:           bwallet.PaymentKeyID(preB64, sufB64),
				CounterpartyHex: senderHex,
				OwnerHex:        meHex,
			}
			wantScript, dErr := e.signer.DerivedScript(ctx, d)
			if dErr != nil {
				return nil, dErr
			}
			if !bytes.Equal(*txOut.LockingScript, *wantScript) {
				return nil, fmt.Errorf("wallet: output %d locking script does not match BRC-29 derivation", io.OutputIndex)
			}
			totalCredited += txOut.Satoshis
			verifiedOuts = append(verifiedOuts, verifiedInternalizeOut{
				vout:          io.OutputIndex,
				satoshis:      txOut.Satoshis,
				lockingScript: append([]byte(nil), (*txOut.LockingScript)...),
				basket:        BasketDefault,
				keyKind:       KeyKindBRC29,
				prefixB64:     preB64,
				suffixB64:     sufB64,
				senderHex:     senderHex,
			})
		case sdkwallet.InternalizeProtocolBasketInsertion:
			if io.InsertionRemittance == nil || strings.TrimSpace(io.InsertionRemittance.Basket) == "" {
				return nil, fmt.Errorf("%w: basket insertion output %d missing basket name", ErrInvalidArgs, io.OutputIndex)
			}
			basket := strings.TrimSpace(io.InsertionRemittance.Basket)
			if IsSpendingBasket(basket) {
				return nil, fmt.Errorf("%w: basket insertion cannot target spending basket %q", ErrInvalidArgs, basket)
			}
			verifiedOuts = append(verifiedOuts, verifiedInternalizeOut{
				vout:               io.OutputIndex,
				satoshis:           txOut.Satoshis,
				lockingScript:      append([]byte(nil), (*txOut.LockingScript)...),
				basket:             basket,
				keyKind:            KeyKindCustom,
				customInstructions: io.InsertionRemittance.CustomInstructions,
				tags:               NormalizeActionLabels(io.InsertionRemittance.Tags...),
			})
		default:
			return nil, fmt.Errorf("%w: unsupported internalize protocol %q", ErrInvalidArgs, io.Protocol)
		}
	}

	txid := tx.TxID().String()
	if tx.MerklePath == nil && e.cfg.Tracker != nil {
		// Paper 006 / 011: never stall synchronous 0-conf payment internalization on remote
		// Arcade/WoC proof queries; only attach an already-local verified proof here and let
		// background Monitor.CheckForProofs promote once mined.
		if txHash, hErr := chainhash.NewHashFromHex(txid); hErr == nil {
			if mp, _, ok, _ := e.svc.lookupProofLocal(ctx, txid, txHash); ok && mp != nil {
				tx.MerklePath = mp
			}
		}
	}
	if !isAlreadyRelayed(ctx) {
		e.relayIncomingAsync(tx)
	}

	unprovenDepth := 0
	if tx.MerklePath == nil {
		unprovenDepth = countTxAncestryDepth(tx, 1)
	}

	st := StatusUnproven
	utxoSt := "unproven"
	var bumpBytes []byte
	var height uint32
	if tx.MerklePath != nil {
		st = StatusCompleted
		utxoSt = "mined"
		bumpBytes = tx.MerklePath.Bytes()
		height = tx.MerklePath.BlockHeight
	}
	beefBytes := args.Tx
	if len(beefBytes) == 0 {
		beefBytes, _ = SafeAtomicBEEF(tx)
	}

	e.utxoMu.Lock()
	defer e.utxoMu.Unlock()

	// Detach caller cancellation so an already-broadcast transaction NEVER fails to commit
	// its spent inputs and change outputs into wallet.sqlite (which would strand change sats).
	dbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	ctx = dbCtx

	dbTx, err := e.sqlDB.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = dbTx.Rollback() }()

	now := time.Now().Unix()
	labelsJSON, _ := json.Marshal(NormalizeActionLabels(args.Labels...))

	var txRowID int64
	if qErr := dbTx.QueryRowContext(ctx, `SELECT id FROM wallet_txs WHERE txid = ? LIMIT 1`, txid).Scan(&txRowID); qErr != nil {
		res, iErr := dbTx.ExecContext(ctx, `
			INSERT INTO wallet_txs (txid, reference, status, is_outgoing, satoshis, fee_sats, description, labels_json, raw_tx, atomic_beef, bump, block_height, version, lock_time, created_at, updated_at)
			VALUES (?, ?, ?, 0, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			txid, "int-"+txid[:16]+"-"+randomActionRef()[4:12], st, int64(totalCredited), args.Description, string(labelsJSON),
			tx.Bytes(), beefBytes, bumpBytes, height, tx.Version, tx.LockTime, now, now,
		)
		if iErr != nil {
			return nil, iErr
		}
		txRowID, _ = res.LastInsertId()
	}

	var addedInternalized []memPoolCoin
	needPoolInvalidate := false
	for _, vo := range verifiedOuts {
		tagsJSON, _ := json.Marshal(vo.tags)
		oRes, oErr := dbTx.ExecContext(ctx, `
			INSERT INTO wallet_outputs (
				tx_row_id, txid, vout, satoshis, locking_script, basket, spendable,
				utxo_status, key_kind, derivation_prefix, derivation_suffix, sender_identity_key,
				tags_json, custom_instructions, output_description, block_height, unproven_depth, created_at
			) VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(txid, vout) DO UPDATE SET
				spendable = CASE WHEN wallet_outputs.spent_by_tx_id = 0 THEN 1 ELSE 0 END,
				derivation_prefix = CASE WHEN excluded.derivation_prefix != '' THEN excluded.derivation_prefix ELSE wallet_outputs.derivation_prefix END,
				derivation_suffix = CASE WHEN excluded.derivation_suffix != '' THEN excluded.derivation_suffix ELSE wallet_outputs.derivation_suffix END,
				sender_identity_key = CASE WHEN excluded.sender_identity_key != '' THEN excluded.sender_identity_key ELSE wallet_outputs.sender_identity_key END`,
			txRowID, txid, vo.vout, vo.satoshis, vo.lockingScript, vo.basket,
			utxoSt, vo.keyKind, vo.prefixB64, vo.suffixB64, vo.senderHex,
			string(tagsJSON), vo.customInstructions, args.Description, height, unprovenDepth, now,
		)
		if oErr != nil {
			return nil, oErr
		}
		if IsSpendingBasket(vo.basket) && e.pool.loaded {
			if _, existed := e.pool.byOutpoint[poolOutpointKey(txid, vo.vout)]; existed {
				needPoolInvalidate = true
			} else if outID, idErr := oRes.LastInsertId(); idErr == nil && outID > 0 {
				addedInternalized = append(addedInternalized, memPoolCoin{
					ID:                outID,
					TxID:              txid,
					Vout:              vo.vout,
					Satoshis:          vo.satoshis,
					LockingScript:     append([]byte(nil), vo.lockingScript...),
					Basket:            vo.basket,
					KeyKind:           vo.keyKind,
					DerivationPrefix:  vo.prefixB64,
					DerivationSuffix:  vo.suffixB64,
					SenderIdentityKey: vo.senderHex,
					UnprovenDepth:     unprovenDepth,
					UTXOStatus:        utxoSt,
					blockHeight:       height,
				})
			} else {
				needPoolInvalidate = true
			}
		}
	}
	if err := dbTx.Commit(); err != nil {
		return nil, err
	}
	if needPoolInvalidate {
		e.invalidatePoolLocked()
	} else {
		for _, c := range addedInternalized {
			e.putPoolCoinLocked(c)
		}
	}
	e.txCache.Put(txid, tx)
	return &sdkwallet.InternalizeActionResult{Accepted: true}, nil
}

func countTxAncestryDepth(tx *transaction.Transaction, cur int) int {
	if tx == nil || tx.MerklePath != nil || cur > DefaultMaxUnprovenDepth {
		return 0
	}
	best := cur
	for _, in := range tx.Inputs {
		if in != nil && in.SourceTransaction != nil && in.SourceTransaction.MerklePath == nil {
			if d := countTxAncestryDepth(in.SourceTransaction, cur+1); d > best {
				best = d
			}
		}
	}
	return best
}

// -----------------------------------------------------------------------------
// BRC-100 ListOutputs, RelinquishOutput & ListActions
// -----------------------------------------------------------------------------

func (e *Engine) ListOutputs(ctx context.Context, args sdkwallet.ListOutputsArgs, _ string) (*sdkwallet.ListOutputsResult, error) {
	basket := strings.TrimSpace(args.Basket)
	if basket == "" {
		basket = BasketDefault
	}
	limit := 100
	if args.Limit != nil && *args.Limit > 0 {
		limit = int(*args.Limit)
	}
	offset := 0
	if args.Offset != nil && *args.Offset > 0 {
		offset = int(*args.Offset)
	}

	legacyBasket := LegacyBasketAlias(basket)
	rows, err := e.readDB.QueryContext(ctx, `
		SELECT o.txid, o.vout, o.satoshis, o.locking_script, o.spendable, o.reserved_by_tx_id,
		       o.tags_json, o.custom_instructions, COALESCE(t.labels_json, '[]')
		FROM wallet_outputs o
		LEFT JOIN wallet_txs t ON t.id = o.tx_row_id
		WHERE (o.basket = ? OR (? != '' AND o.basket = ?))
		  AND o.spendable = 1
		  AND o.spent_by_tx_id = 0
		  AND (o.tx_row_id = 0 OR t.status NOT IN (`+sqlNonSpendableParentStatuses+`))
		ORDER BY o.id ASC`,
		basket, legacyBasket, legacyBasket,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	incCI := args.IncludeCustomInstructions != nil && *args.IncludeCustomInstructions
	incTags := args.IncludeTags != nil && *args.IncludeTags
	incLabels := args.IncludeLabels != nil && *args.IncludeLabels
	incLS := args.Include == sdkwallet.OutputIncludeLockingScripts || args.Include == sdkwallet.OutputIncludeEntireTransactions
	incBeef := args.Include == sdkwallet.OutputIncludeEntireTransactions

	var matched []sdkwallet.Output
	var matchedTxIDs []string
	seenTx := make(map[string]bool)

	for rows.Next() {
		var txid, tagsJSON, ci, labelsJSON string
		var vout uint32
		var sats uint64
		var ls []byte
		var sp int
		var resBy int64
		if err := rows.Scan(&txid, &vout, &sats, &ls, &sp, &resBy, &tagsJSON, &ci, &labelsJSON); err != nil {
			return nil, err
		}
		var tags []string
		_ = json.Unmarshal([]byte(tagsJSON), &tags)
		if !matchesTags(tags, args.Tags, args.TagQueryMode) {
			continue
		}
		h, hErr := chainhash.NewHashFromHex(txid)
		if hErr != nil {
			continue
		}
		wo := sdkwallet.Output{
			Satoshis:  sats,
			Spendable: sp == 1 && resBy == 0,
			Outpoint:  transaction.Outpoint{Txid: *h, Index: vout},
		}
		if incLS {
			wo.LockingScript = ls
		}
		if incCI {
			wo.CustomInstructions = ci
		}
		if incTags {
			wo.Tags = tags
		}
		if incLabels {
			var lbls []string
			_ = json.Unmarshal([]byte(labelsJSON), &lbls)
			wo.Labels = lbls
		}
		matched = append(matched, wo)
		if incBeef && !seenTx[txid] {
			seenTx[txid] = true
			matchedTxIDs = append(matchedTxIDs, txid)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	total := uint32(len(matched))
	if offset >= len(matched) {
		matched = []sdkwallet.Output{}
	} else {
		end := min(offset+limit, len(matched))
		matched = matched[offset:end]
	}

	out := &sdkwallet.ListOutputsResult{
		TotalOutputs: total,
		Outputs:      matched,
	}
	if incBeef && len(matchedTxIDs) > 0 {
		merged := transaction.NewBeefV2()
		for _, id := range matchedTxIDs {
			if tx, tErr := e.LoadParsedTx(ctx, id); tErr == nil && tx != nil {
				_, _ = merged.MergeTransaction(tx)
			}
		}
		if bBytes, bErr := merged.Bytes(); bErr == nil {
			out.BEEF = bBytes
		}
	}
	return out, nil
}

func matchesTags(have, want []string, mode sdkwallet.QueryMode) bool {
	if len(want) == 0 {
		return true
	}
	if mode == sdkwallet.QueryModeAny {
		for _, w := range want {
			if slices.Contains(have, w) {
				return true
			}
		}
		return false
	}
	for _, w := range want {
		if !slices.Contains(have, w) {
			return false
		}
	}
	return true
}

func (e *Engine) RelinquishOutput(ctx context.Context, args sdkwallet.RelinquishOutputArgs, _ string) (*sdkwallet.RelinquishOutputResult, error) {
	e.utxoMu.Lock()
	defer e.utxoMu.Unlock()

	txid := args.Output.Txid.String()
	q := `UPDATE wallet_outputs SET spendable = 0 WHERE txid = ? AND vout = ?`
	qArgs := []any{txid, args.Output.Index}
	if strings.TrimSpace(args.Basket) != "" {
		q += ` AND basket = ?`
		qArgs = append(qArgs, strings.TrimSpace(args.Basket))
	}
	res, err := e.sqlDB.ExecContext(ctx, q, qArgs...)
	if err != nil {
		return nil, err
	}
	n, _ := res.RowsAffected()
	if n > 0 {
		e.invalidatePoolLocked()
	}
	return &sdkwallet.RelinquishOutputResult{Relinquished: n > 0}, nil
}

func (e *Engine) ListActions(ctx context.Context, args sdkwallet.ListActionsArgs, _ string) (*sdkwallet.ListActionsResult, error) {
	limit := 100
	if args.Limit != nil && *args.Limit > 0 {
		limit = int(*args.Limit)
	}
	offset := 0
	if args.Offset != nil && *args.Offset > 0 {
		offset = int(*args.Offset)
	}

	rows, err := e.readDB.QueryContext(ctx, `
		SELECT id, txid, status, is_outgoing, satoshis, description, labels_json, version, lock_time, raw_tx
		FROM wallet_txs
		ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	incLabels := args.IncludeLabels != nil && *args.IncludeLabels
	incInputs := args.IncludeInputs != nil && *args.IncludeInputs
	incOutputs := args.IncludeOutputs != nil && *args.IncludeOutputs
	incOutLS := args.IncludeOutputLockingScripts != nil && *args.IncludeOutputLockingScripts

	var actions []sdkwallet.Action
	for rows.Next() {
		var rowID, sats int64
		var txid, st, desc, labelsJSON string
		var isOut int
		var ver, lt uint32
		var rawTx []byte
		if err := rows.Scan(&rowID, &txid, &st, &isOut, &sats, &desc, &labelsJSON, &ver, &lt, &rawTx); err != nil {
			return nil, err
		}
		var lbls []string
		_ = json.Unmarshal([]byte(labelsJSON), &lbls)
		if !matchesTags(lbls, args.Labels, args.LabelQueryMode) {
			continue
		}
		var h chainhash.Hash
		if txid != "" {
			if parsedH, hErr := chainhash.NewHashFromHex(txid); hErr == nil && parsedH != nil {
				h = *parsedH
			}
		}
		act := sdkwallet.Action{
			Txid:        h,
			Satoshis:    sats,
			Status:      sdkwallet.ActionStatus(st),
			IsOutgoing:  isOut != 0,
			Description: desc,
			Version:     ver,
			LockTime:    lt,
		}
		if incLabels {
			act.Labels = lbls
		}
		if (incInputs || incOutputs) && len(rawTx) > 0 {
			if parsed, pErr := guard.ParseTransaction(rawTx, guard.DefaultBound); pErr == nil && parsed != nil {
				if incInputs {
					for _, in := range parsed.Inputs {
						if in == nil || in.SourceTXID == nil {
							continue
						}
						act.Inputs = append(act.Inputs, sdkwallet.ActionInput{
							SourceOutpoint: transaction.Outpoint{Txid: *in.SourceTXID, Index: in.SourceTxOutIndex},
							SequenceNumber: in.SequenceNumber,
						})
					}
				}
				if incOutputs {
					for idx, o := range parsed.Outputs {
						if o == nil {
							continue
						}
						ao := sdkwallet.ActionOutput{
							Satoshis:    o.Satoshis,
							OutputIndex: uint32(idx),
							Spendable:   true,
						}
						if incOutLS && o.LockingScript != nil {
							ao.LockingScript = append([]byte(nil), (*o.LockingScript)...)
						}
						act.Outputs = append(act.Outputs, ao)
					}
				}
			}
		}
		_ = rowID
		actions = append(actions, act)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	total := uint32(len(actions))
	if offset >= len(actions) {
		actions = []sdkwallet.Action{}
	} else {
		end := min(offset+limit, len(actions))
		actions = actions[offset:end]
	}
	return &sdkwallet.ListActionsResult{
		TotalActions: total,
		Actions:      actions,
	}, nil
}
