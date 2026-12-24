package bstack

import (
	"strings"
	"testing"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/transaction"
)

func TestAnchorHeadRoundTripMonotonicAndEquivocation(t *testing.T) {
	tag := strings.Repeat("a", 64)
	txA := strings.Repeat("1", 64)
	txB := strings.Repeat("2", 64)
	txC := strings.Repeat("3", 64)
	stateH := strings.Repeat("4", 64)
	mmrH := strings.Repeat("5", 64)
	smtH := strings.Repeat("6", 64)

	mk := func(batchN uint64, txid string) MarketPayload {
		t.Helper()
		p, err := EncodeAnchorHeadPayload(AnchorHeadAd{
			ShardTag:          tag,
			Net:               "reg",
			BatchN:            batchN,
			AnchorTxID:        txid,
			StateHash:         stateH,
			MmrRoot:           mmrH,
			SupersededSMTRoot: smtH,
			BlockHeight:       100 + batchN,
		})
		if err != nil {
			t.Fatalf("EncodeAnchorHeadPayload: %v", err)
		}
		raw, err := EncodePayload(p)
		if err != nil {
			t.Fatalf("EncodePayload: %v", err)
		}
		dec, err := DecodePayload(raw)
		if err != nil {
			t.Fatalf("DecodePayload: %v", err)
		}
		if err := ValidateMarketPayload(dec, "reg", LaneOf("reg", tag), time.Unix(1700000000, 0)); err != nil {
			t.Fatalf("ValidateMarketPayload: %v", err)
		}
		return dec
	}

	ls := NewMarketLookupService(nil, nil)
	addOp := func(idHex string, batchN uint64, anchorTx string) {
		t.Helper()
		h, _ := chainhash.NewHashFromHex(idHex)
		op := transaction.Outpoint{Txid: *h, Index: 0}
		rec := indexedRecord{
			outpoint:   op,
			topic:      LaneOf("reg", tag),
			payload:    mk(batchN, anchorTx),
			admittedAt: int64(1000 + batchN),
		}
		if err := populateIndexedRecord(&rec, rec.payload); err != nil {
			t.Fatalf("populateIndexedRecord: %v", err)
		}
		ls.mu.Lock()
		ls.upsertRecordLocked(op.String(), &rec)
		ls.mu.Unlock()
	}

	addOp(strings.Repeat("b", 64), 2, txB)
	addOp(strings.Repeat("c", 64), 1, txA) // rollback attempt must be ignored
	ls.mu.RLock()
	curKey := ls.byAnchorSlot[tag]
	cur := ls.records[curKey]
	ls.mu.RUnlock()
	if cur.anchorBatchN != 2 || cur.anchorTxID != txB {
		t.Fatalf("expected monotonic head n=2 tx=%s, got n=%d tx=%s", txB, cur.anchorBatchN, cur.anchorTxID)
	}

	// Conflicting tx at same BatchN=2 must record equivocation alert!
	addOp(strings.Repeat("d", 64), 2, txC)
	if eq, ok := ls.HasAnchorEquivocation(tag, 2); !ok || !strings.Contains(eq, txB) || !strings.Contains(eq, txC) {
		t.Fatalf("expected equivocation alert for (%s, 2), got ok=%v eq=%q", tag, ok, eq)
	}

	// Advancing to n=3 replaces the head cleanly.
	addOp(strings.Repeat("e", 64), 3, txC)
	ls.mu.RLock()
	cur = ls.records[ls.byAnchorSlot[tag]]
	ls.mu.RUnlock()
	if cur.anchorBatchN != 3 {
		t.Fatalf("expected advanced head n=3, got n=%d", cur.anchorBatchN)
	}
}
