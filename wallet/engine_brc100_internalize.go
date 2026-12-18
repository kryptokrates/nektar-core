package wallet

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/spv"
	"github.com/bsv-blockchain/go-sdk/transaction"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/bwallet"
	"github.com/lightwebinc/bcommon/guard"
	"github.com/lightwebinc/bcommon/purse"
	"slices"
	"strings"
	"time"
)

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
