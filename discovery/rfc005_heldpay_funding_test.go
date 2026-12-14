package discovery

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/lightwebinc/bcommon/funding"
	"github.com/lightwebinc/bcommon/heldpay"

	"github.com/kryptokrates/nektar-core/chain"
)

func TestRFC005_HeldPayTapAndFundingRoundTrip(t *testing.T) {
	// 1. bcommon/heldpay.Tap catches HTTP 202 ERR_PAYMENT_HELD and retains X-BSV-Payment header.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"code":"` + heldpay.Code + `","error":"awaiting 1 confirmation","description":"awaiting 1 confirmation"}`))
	}))
	defer srv.Close()

	cli, tap := NewHeldPayClient(srv.Client())
	req, err := http.NewRequest(http.MethodPost, srv.URL+"/lookup", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	const wantPayHdr = `{"txid":"deadbeef","amountSats":20}`
	req.Header.Set("X-BSV-Payment", wantPayHdr)
	resp, err := cli.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	_ = resp.Body.Close()

	if got := tap.Payment(); got != wantPayHdr {
		t.Fatalf("tap.Payment() = %q, want %q", got, wantPayHdr)
	}
	if why, held := tap.Held(); !held || why == "" {
		t.Fatalf("expected tap.Held()=true with reason, got held=%v why=%q", held, why)
	}

	// 2. bcommon/funding.KeepBEEF refuses 0-input unmined placeholders (ErrPlaceholder),
	// returns empty once mined, and Rebuild(rawHex, BumpHex, "") round-trips a valid tx + minimal MerklePath.
	placeholderTx := transaction.NewTransaction()
	if err := placeholderTx.AddOpReturnOutput([]byte("nektar-rfc005-placeholder")); err != nil {
		t.Fatalf("AddOpReturnOutput: %v", err)
	}
	if _, err := funding.KeepBEEF(placeholderTx, nil); !errors.Is(err, funding.ErrPlaceholder) {
		t.Fatalf("expected funding.ErrPlaceholder for 0-input unmined tx, got %v", err)
	}

	tx := transaction.NewTransaction()
	if err := tx.AddInputFrom("0101010101010101010101010101010101010101010101010101010101010101", 0, "51", 1000, nil); err != nil {
		t.Fatalf("AddInputFrom: %v", err)
	}
	if err := tx.AddOpReturnOutput([]byte("nektar-rfc005-funding")); err != nil {
		t.Fatalf("AddOpReturnOutput: %v", err)
	}
	isTx := true
	mp := transaction.NewMerklePath(100, [][]*transaction.PathElement{{
		{Offset: 0, Hash: tx.TxID(), Txid: &isTx},
	}})
	keptHex, err := funding.KeepBEEF(tx, mp)
	if err != nil || keptHex != "" {
		t.Fatalf("expected funding.KeepBEEF(mined) == (\"\", nil), got (%q, %v)", keptHex, err)
	}
	bumpHex := funding.BumpHex(mp)
	rebuilt, err := funding.Rebuild(tx.Hex(), bumpHex, "")
	if err != nil || rebuilt == nil {
		t.Fatalf("funding.Rebuild: %v", err)
	}
	if rebuilt.TxID().String() != tx.TxID().String() {
		t.Fatalf("rebuilt txid %s != original %s", rebuilt.TxID().String(), tx.TxID().String())
	}
	if rebuilt.MerklePath == nil || rebuilt.MerklePath.BlockHeight != mp.BlockHeight {
		t.Fatalf("rebuilt MerklePath missing or wrong height: %+v", rebuilt.MerklePath)
	}

	// 3. bcommon/chainview.RefusedAnswer classifies permanent Arcade/RPC refusals vs transient errors.
	if why, refused := chain.ClassifyBroadcastRefusal(errors.New("arcade answered 465: double spend")); !refused || why == "" {
		t.Fatalf("expected ClassifyBroadcastRefusal to classify Arcade 465 refusal, got refused=%v why=%q", refused, why)
	}
	if why, refused := chain.ClassifyBroadcastRefusal(errors.New("rpc error -26: txn-mempool-conflict")); !refused || why == "" {
		t.Fatalf("expected ClassifyBroadcastRefusal to classify RPC -26 refusal, got refused=%v why=%q", refused, why)
	}
	if _, refused := chain.ClassifyBroadcastRefusal(errors.New("rpc error -26: mempool full")); refused {
		t.Fatal("mempool full must remain transient")
	}
	if _, refused := chain.ClassifyBroadcastRefusal(errors.New("context deadline exceeded")); refused {
		t.Fatal("timeout must not be classified as permanent tx refusal")
	}
}
