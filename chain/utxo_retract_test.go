package chain

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCheckOutpointSpent_MultiSourceHonestyAndFailClosed(t *testing.T) {
	txid := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	spendingTx := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

	unspentSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer unspentSrv.Close()

	spentSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"txid": spendingTx,
			"vin":  0,
		})
	}))
	defer spentSrv.Close()

	brokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "upstream failure", http.StatusBadGateway)
	}))
	defer brokenSrv.Close()

	ref, err := ParseOutpointRef(txid + ":1")
	if err != nil {
		t.Fatalf("ParseOutpointRef: %v", err)
	}

	ctx := context.Background()

	// 1. Unspent across single honest source.
	st, err := CheckOutpointSpent(ctx, "main", ref, SpendCheckOptions{
		BaseURLs:   []string{unspentSrv.URL},
		HTTPClient: unspentSrv.Client(),
	})
	if err != nil || st.Spent {
		t.Fatalf("expected unspent, got (%+v, %v)", st, err)
	}

	// 2. Multi-source: if source 1 hides spend (returns 404) but source 2 reports valid spending txid,
	// CheckOutpointSpent MUST report Spent=true.
	stSpent, err := CheckOutpointSpent(ctx, "main", ref, SpendCheckOptions{
		BaseURLs:   []string{unspentSrv.URL, spentSrv.URL},
		HTTPClient: spentSrv.Client(),
	})
	if err != nil || !stSpent.Spent || stSpent.SpendingTxID != spendingTx {
		t.Fatalf("expected spent with txid %s, got (%+v, %v)", spendingTx, stSpent, err)
	}

	// 3. Fail-closed when all sources are unreachable/502.
	if _, err := CheckOutpointSpent(ctx, "main", ref, SpendCheckOptions{
		BaseURLs:   []string{brokenSrv.URL},
		HTTPClient: brokenSrv.Client(),
	}); err == nil {
		t.Fatalf("expected error when all spend check sources fail")
	}
}
