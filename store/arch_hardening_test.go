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

	// H-08: ForgetFragmentRow MUST delete the plaintext row from fragments_fts so forgotten notes cannot leak via FTS5.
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
	if _, err := db.sql.ExecContext(context.Background(),
		`INSERT INTO fragments_fts (shard, seq, title, tags, text) VALUES (?, ?, ?, ?, ?)`,
		"private", rec.Seq, "note", "", "uniqueforgottentokenxyz confidential note"); err != nil {
		t.Fatalf("seed fragments_fts: %v", err)
	}
	var countBefore int
	if err := db.sql.QueryRowContext(context.Background(),
		`SELECT COUNT(*) FROM fragments_fts WHERE fragments_fts MATCH 'uniqueforgottentokenxyz'`).Scan(&countBefore); err != nil {
		t.Fatalf("query fragments_fts before forget: %v", err)
	}
	if countBefore != 1 {
		t.Fatalf("expected 1 FTS row before forget, got %d", countBefore)
	}
	if err := db.RunRepoTx(func(rtx *RepoTx) error { return rtx.ForgetFragmentRow("private", rec.Seq) }); err != nil {
		t.Fatalf("ForgetFragmentRow: %v", err)
	}
	var countAfter int
	if err := db.sql.QueryRowContext(context.Background(),
		`SELECT COUNT(*) FROM fragments_fts WHERE fragments_fts MATCH 'uniqueforgottentokenxyz'`).Scan(&countAfter); err != nil {
		t.Fatalf("query fragments_fts after forget: %v", err)
	}
	if countAfter != 0 {
		t.Fatalf("H-08 regression: expected 0 FTS rows after ForgetFragmentRow, got %d", countAfter)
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
