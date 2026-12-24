package hub

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/bsv-blockchain/go-overlay-services/pkg/core/engine"
	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/lightwebinc/bcommon/guard"
)

func (n *Node) assembleGASPObjectBEEF(ctx context.Context, remote *engine.OverlayGASPRemote, rootOp *transaction.Outpoint) ([]byte, *transaction.Transaction, error) {
	tx, err := n.fetchGASPTransactionGraph(ctx, remote, rootOp, rootOp, 0, map[chainhash.Hash]*transaction.Transaction{})
	if err != nil {
		return nil, nil, err
	}
	raw, err := tx.AtomicBEEF(false)
	if err != nil {
		return nil, nil, err
	}
	if _, _, _, gErr := guard.ParseBEEF(raw, guard.DefaultBound); gErr != nil {
		return nil, nil, fmt.Errorf("assembled GASP AtomicBEEF failed guard: %w", gErr)
	}
	return raw, tx, nil
}

func (n *Node) fetchGASPTransactionGraph(
	ctx context.Context,
	remote *engine.OverlayGASPRemote,
	graphID *transaction.Outpoint,
	targetOp *transaction.Outpoint,
	depth int,
	memo map[chainhash.Hash]*transaction.Transaction,
) (*transaction.Transaction, error) {
	if depth > 64 || len(memo) > 1000 {
		return nil, errors.New("GASP ancestry exceeds safety bound")
	}
	if cached, ok := memo[targetOp.Txid]; ok {
		return cached, nil
	}
	// Reuse locally held BEEF blob if we already store this ancestor under any topic!
	if n.oeStore != nil {
		if rawBlob, bErr := n.oeStore.Blobs.Get(ctx, targetOp.Txid); bErr == nil && len(rawBlob) > 0 {
			if _, tx, _, tErr := guard.ParseBEEF(rawBlob, guard.DefaultBound); tErr == nil && tx != nil {
				memo[targetOp.Txid] = tx
				return tx, nil
			}
		}
	}

	node, err := remote.RequestNode(ctx, graphID, targetOp, true)
	if err != nil || node == nil || len(node.RawTx) == 0 {
		return nil, fmt.Errorf("request foreign GASP node %s: %w", targetOp.String(), err)
	}
	if len(node.RawTx) > maxSubmitBodyBytes || len(node.Proof) > 1<<20 {
		return nil, fmt.Errorf("foreign GASP node %s exceeds byte bound", targetOp.String())
	}
	tx, err := parseGuardedForeignGASPNode(node.RawTx, node.Proof)
	if err != nil {
		return nil, fmt.Errorf("parse foreign GASP node %s: %w", targetOp.String(), err)
	}
	if !tx.TxID().Equal(targetOp.Txid) {
		return nil, fmt.Errorf("peer returned mismatched txid %s for %s", tx.TxID().String(), targetOp.Txid.String())
	}
	memo[targetOp.Txid] = tx
	if tx.MerklePath != nil {
		return tx, nil
	}
	for _, in := range tx.Inputs {
		if in == nil || in.SourceTXID == nil {
			continue
		}
		parentOp := &transaction.Outpoint{Txid: *in.SourceTXID, Index: in.SourceTxOutIndex}
		parentTx, fErr := n.fetchGASPTransactionGraph(ctx, remote, graphID, parentOp, depth+1, memo)
		if fErr != nil {
			return nil, fErr
		}
		in.SourceTransaction = parentTx
	}
	return tx, nil
}

// parseGuardedForeignGASPNode frames an untrusted GASP node's (rawTx, binaryBUMP) as a V1 BEEF
// (`0100beef`) and validates it through `bcommon/guard.ParseBEEF` before go-sdk allocates structs.
func parseGuardedForeignGASPNode(rawTx, rawProof []byte) (*transaction.Transaction, error) {
	if len(rawProof) == 0 {
		// Validate standalone unmined rawTx through bcommon/guard.ParseTransaction before go-sdk
		// allocates input/output slices (avoids BEEF missing-previous-tx error on unmined GASP nodes).
		tx, err := guard.ParseTransaction(rawTx, guard.DefaultBound)
		if err != nil || tx == nil {
			return nil, fmt.Errorf("guarded unmined GASP tx parse failed: %w", err)
		}
		if len(tx.Inputs) > 4096 || len(tx.Outputs) > 4096 {
			return nil, errors.New("foreign GASP tx exceeds input/output count cap")
		}
		return tx, nil
	}
	buf := make([]byte, 0, 8+len(rawProof)+len(rawTx))
	buf = binary.LittleEndian.AppendUint32(buf, transaction.BEEF_V1)
	buf = append(buf, 0x01) // nBUMPs = 1
	buf = append(buf, rawProof...)
	buf = append(buf, 0x01) // nTransactions = 1
	buf = append(buf, rawTx...)
	buf = append(buf, 0x01, 0x00) // hasBump = true, bumpIndex = 0
	beef, tx, txid, err := guard.ParseBEEF(buf, guard.DefaultBound)
	if err != nil || tx == nil || txid == nil {
		return nil, fmt.Errorf("guarded BEEF parse failed: %w", err)
	}
	if linked := beef.FindAtomicTransactionByHash(txid); linked != nil {
		return linked, nil
	}
	return tx, nil
}
