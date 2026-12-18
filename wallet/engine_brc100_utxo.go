package wallet

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/bwallet"
	"github.com/lightwebinc/bcommon/carrier"
	bcpushdrop "github.com/lightwebinc/bcommon/pushdrop"
	"slices"
	"time"
)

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
