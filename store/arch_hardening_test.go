package store

import (
	"context"
	"testing"
)

func TestForgetFragmentClearsFTSAndV22DropsRetiredTables(t *testing.T) {
	db, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	// Dead fragments_fts table must be dropped by latest migration (never populated in prod).
	var ftsTableCount int
	if err := db.sql.QueryRowContext(context.Background(),
		`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='fragments_fts'`).Scan(&ftsTableCount); err != nil {
		t.Fatalf("check fragments_fts absence: %v", err)
	}
	if ftsTableCount != 0 {
		t.Fatalf("expected retired fragments_fts table to be dropped, found %d", ftsTableCount)
	}
	rec, _, err := db.AppendFragment(FragmentRecord{
		Shard:      "private",
		HDP:        "hdp-fts-1",
		Leaf:       "leaf-fts-1",
		Data:       []byte("uniqueforgottentokenxyz confidential note"),
		Provenance: []byte(`{"test":true}`),
	})
	if err != nil {
		t.Fatalf("AppendFragment: %v", err)
	}
	if err := db.RunRepoTx(func(rtx *RepoTx) error { return rtx.ForgetFragmentRow("private", rec.Seq) }); err != nil {
		t.Fatalf("ForgetFragmentRow: %v", err)
	}
	got, err := db.GetFragment("private", rec.Seq)
	if err != nil {
		t.Fatalf("GetFragment after forget: %v", err)
	}
	if !got.Forgotten || len(got.Data) != 0 {
		t.Fatalf("expected forgotten fragment data shredded, got forgotten=%v len=%d", got.Forgotten, len(got.Data))
	}

	// Verify v22 migration dropped all retired off-spec tables.
	for _, retired := range []string{
		"economics_events",
		"subscriptions",
		"subscription_events",
		"sell_listings",
		"deals",
		"approvals",
		"obligations",
		"pending_sales",
		"unmatched_wants",
		"spend_reservations",
		"muted_sellers",
		"spend_ledger",
		"brc181_allowances",
		"brc181_accepted_envelopes",
	} {
		var n int
		if err := db.sql.QueryRowContext(context.Background(),
			`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, retired).Scan(&n); err != nil {
			t.Fatalf("check retired table %s: %v", retired, err)
		}
		if n != 0 {
			t.Fatalf("expected retired table %q to be dropped in v22, still exists", retired)
		}
	}
}
