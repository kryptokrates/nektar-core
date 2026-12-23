package store

import (
	"path/filepath"
	"testing"
	"time"
)

func TestPaymentsLedgerIdempotentSummaryAndOrdering(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "payments.sqlite"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = db.Close() }()

	if ver, err := db.UserVersion(); err != nil || ver != latestStoreUserVersion {
		t.Fatalf("expected user_version=%d, got %d (err=%v)", latestStoreUserVersion, ver, err)
	}

	now := time.Now().UTC().Unix()
	recs := []PaymentRecord{
		{Direction: PaymentDirIn, Sats: 250, Space: "public-faq", OfferID: "off-1", TxID: "TXAA", Kind: PaymentKindAnswer, CreatedAt: now - 60},
		// Duplicate txid+direction+kind+space MUST be ignored idempotently.
		{Direction: PaymentDirIn, Sats: 250, Space: "public-faq", OfferID: "off-1", TxID: "txaa", Kind: PaymentKindAnswer, CreatedAt: now - 59},
		{Direction: PaymentDirIn, Sats: 1000, Space: "community-pool", TxID: "txbb", Kind: PaymentKindPool, CreatedAt: now - 2*86400},
		{Direction: PaymentDirOut, Sats: 140, Space: "personal", TxID: "txcc", Kind: PaymentKindAnchorFee, CreatedAt: now - 30},
		{Direction: PaymentDirOut, Sats: 700, Space: "personal", TxID: "txdd", Kind: PaymentKindAnchorFee, CreatedAt: now - 10*86400},
		// Zero-sat records are no-ops.
		{Direction: PaymentDirOut, Sats: 0, Space: "personal", TxID: "txzero", Kind: PaymentKindAnchorFee, CreatedAt: now},
	}
	for _, r := range recs {
		if err := db.RecordPayment(r); err != nil {
			t.Fatalf("RecordPayment(%+v): %v", r, err)
		}
	}

	list, err := db.ListPayments(10)
	if err != nil {
		t.Fatalf("ListPayments: %v", err)
	}
	if len(list) != 4 {
		t.Fatalf("expected 4 deduped non-zero payments, got %d: %+v", len(list), list)
	}
	if list[0].TxID != "txcc" {
		t.Fatalf("expected newest txcc first, got %+v", list[0])
	}

	sum, err := db.SummarizePayments(now)
	if err != nil {
		t.Fatalf("SummarizePayments: %v", err)
	}
	if sum.TotalIn != 1250 || sum.TotalOut != 840 || sum.CountIn != 2 || sum.CountOut != 2 {
		t.Fatalf("unexpected totals: %+v", sum)
	}
	if sum.TodayIn != 250 || sum.TodayOut != 140 {
		t.Fatalf("unexpected today totals: %+v", sum)
	}
	if sum.RecentDailySpend != 20 { // ceil(140 / 7)
		t.Fatalf("expected RecentDailySpend=20, got %d", sum.RecentDailySpend)
	}
	if len(sum.BySpace) != 2 || sum.BySpace[0].Space != "community-pool" || sum.BySpace[0].Sats != 1000 || sum.BySpace[1].Space != "public-faq" || sum.BySpace[1].Sats != 250 {
		t.Fatalf("unexpected BySpace: %+v", sum.BySpace)
	}
}
