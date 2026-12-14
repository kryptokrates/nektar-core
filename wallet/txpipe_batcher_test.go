package wallet

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
)

func makeDummyTxPipeTx(seed byte, parent *transaction.Transaction) *transaction.Transaction {
	tx := transaction.NewTransaction()
	if parent != nil {
		parentHash := parent.TxID()
		tx.Inputs = append(tx.Inputs, &transaction.TransactionInput{
			SourceTXID:       parentHash,
			SourceTxOutIndex: 0,
		})
	}
	ls := script.Script{script.OpFALSE, script.OpRETURN, 1, seed}
	tx.Outputs = append(tx.Outputs, &transaction.TransactionOutput{
		Satoshis:      1,
		LockingScript: &ls,
	})
	return tx
}

func TestTxPipeBatcherSealsParentBeforeChildAndBatchesSiblings(t *testing.T) {
	var (
		mu          sync.Mutex
		batchSizes  []int
		seenOrder   []string
		parentDoneT time.Time
		childStartT time.Time
	)

	parent := makeDummyTxPipeTx(0x01, nil)
	child := makeDummyTxPipeTx(0x02, parent)
	parentID := parent.TxID().String()
	childID := child.TxID().String()

	pipe := newTxPipeBatcher(txPipeConfig{
		QueueSize: 128,
		BatchSize: 32,
		Linger:    25 * time.Millisecond,
		Inflight:  4,
		SendBatch: func(_ context.Context, batch []txPipeItem) error {
			for _, it := range batch {
				if it.txid == childID {
					mu.Lock()
					childStartT = time.Now()
					mu.Unlock()
				}
			}
			for _, it := range batch {
				if it.txid == parentID {
					time.Sleep(30 * time.Millisecond)
				}
			}
			mu.Lock()
			batchSizes = append(batchSizes, len(batch))
			for _, it := range batch {
				seenOrder = append(seenOrder, it.txid)
				if it.txid == parentID {
					parentDoneT = time.Now()
				}
			}
			mu.Unlock()
			return nil
		},
		SendSingle: func(_ context.Context, tx *transaction.Transaction) error {
			id := tx.TxID().String()
			if id == childID {
				mu.Lock()
				childStartT = time.Now()
				mu.Unlock()
			}
			if id == parentID {
				time.Sleep(30 * time.Millisecond)
			}
			mu.Lock()
			batchSizes = append(batchSizes, 1)
			seenOrder = append(seenOrder, id)
			if id == parentID {
				parentDoneT = time.Now()
			}
			mu.Unlock()
			return nil
		},
	})

	// Enqueue 4 independent siblings + parent, then child spending parent in the same linger window!
	for i := byte(10); i < 14; i++ {
		sib := makeDummyTxPipeTx(i, nil)
		if !pipe.Submit(sib.TxID().String(), sib) {
			t.Fatalf("submit sibling %d failed", i)
		}
	}
	if !pipe.Submit(parentID, parent) {
		t.Fatal("submit parent failed")
	}
	if !pipe.Submit(childID, child) {
		t.Fatal("submit child failed")
	}

	pipe.Close(context.Background())

	mu.Lock()
	defer mu.Unlock()
	if len(seenOrder) != 6 {
		t.Fatalf("expected 6 broadcast transactions after Close drain, got %d (%v)", len(seenOrder), seenOrder)
	}
	if len(batchSizes) < 2 || batchSizes[0] != 5 {
		t.Fatalf("expected first batch to coalesce 4 siblings + parent (size 5) and seal before child, got batches=%v", batchSizes)
	}
	parentIdx, childIdx := -1, -1
	for idx, id := range seenOrder {
		if id == parentID {
			parentIdx = idx
		}
		if id == childID {
			childIdx = idx
		}
	}
	if parentIdx < 0 || childIdx < 0 || parentIdx >= childIdx {
		t.Fatalf("expected parent (%d) strictly before child (%d), order=%v", parentIdx, childIdx, seenOrder)
	}
	if parentDoneT.IsZero() || childStartT.IsZero() || childStartT.Before(parentDoneT) {
		t.Fatalf("expected child batch start (%v) after parent batch completion (%v)", childStartT, parentDoneT)
	}
}

func TestTxPipeBatcherRetries429AndMarksPermanentFailure(t *testing.T) {
	var attempts atomic.Int32
	var failedIDs sync.Map

	okTx := makeDummyTxPipeTx(0x31, nil)
	badTx := makeDummyTxPipeTx(0x32, nil)

	pipe := newTxPipeBatcher(txPipeConfig{
		Linger: 5 * time.Millisecond,
		SendSingle: func(_ context.Context, tx *transaction.Transaction) error {
			if tx.TxID().String() == okTx.TxID().String() {
				if attempts.Add(1) == 1 {
					return errors.New("arc: HTTP 429 Too Many Requests")
				}
				return nil
			}
			return errors.New("arc: HTTP 460 malformed script")
		},
		OnFail: func(_ context.Context, txid string, _ error) {
			failedIDs.Store(txid, true)
		},
	})

	if !pipe.Submit(okTx.TxID().String(), okTx) || !pipe.Submit(badTx.TxID().String(), badTx) {
		t.Fatal("Submit failed")
	}
	pipe.Close(context.Background())

	if attempts.Load() != 2 {
		t.Fatalf("expected 429 retry to succeed on attempt 2, got %d attempts", attempts.Load())
	}
	if _, failedOK := failedIDs.Load(okTx.TxID().String()); failedOK {
		t.Fatal("okTx should not have triggered OnFail after successful 429 retry")
	}
	if _, failedBad := failedIDs.Load(badTx.TxID().String()); !failedBad {
		t.Fatal("expected permanently rejected badTx to trigger OnFail(MarkSubmissionUnknown)")
	}
}
