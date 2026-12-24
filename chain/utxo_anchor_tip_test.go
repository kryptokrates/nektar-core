package chain

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"

	"github.com/kryptokrates/nektar-core/contracts"
	"github.com/kryptokrates/nektar-core/core"
)

func buildSyntheticAnchorTx(t *testing.T, n uint64, size uint64, pubHex string, pkh []byte, nonce byte) (txid, txHex string) {
	t.Helper()
	r := core.DSHA256([]byte{nonce, byte(n), 1})
	rp := core.DSHA256([]byte{nonce, byte(n), 2})
	q := core.DSHA256([]byte{nonce, byte(n), 3})
	mmr := core.DSHA256([]byte{nonce, byte(n), 4})
	lock, err := contracts.EncodeAnchorLockingScript(contracts.AnchorState{
		OwnerPub:  pubHex,
		OwnerPKH:  pkh,
		N:         n,
		Size:      size,
		R:         r,
		Rp:        rp,
		StateHash: q,
		MmrRoot:   mmr,
		Tag:       core.TagRPrime,
		Metanet:   true,
	})
	if err != nil {
		t.Fatalf("EncodeAnchorLockingScript: %v", err)
	}
	tx := transaction.NewTransaction()
	tx.AddOutput(&transaction.TransactionOutput{
		Satoshis:      1,
		LockingScript: lock,
	})
	tx.LockTime = uint32(100 + n)
	raw := tx.Bytes()
	return strings.ToLower(tx.TxID().String()), hex.EncodeToString(raw)
}

func buildPlainP2PKHTx(t *testing.T, lockTime uint32) (txid, txHex string) {
	t.Helper()
	tx := transaction.NewTransaction()
	s := script.Script{0x6a, 0x04, 't', 'e', 's', 't'}
	tx.AddOutput(&transaction.TransactionOutput{Satoshis: 0, LockingScript: &s})
	tx.LockTime = lockTime
	return strings.ToLower(tx.TxID().String()), hex.EncodeToString(tx.Bytes())
}

func TestResolveLatestAnchorUTXO(t *testing.T) {
	priv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	pubHex := hex.EncodeToString(priv.PubKey().Compressed())
	pkh := core.Hash160(priv.PubKey().Compressed())

	tx0, hex0 := buildSyntheticAnchorTx(t, 0, 4, pubHex, pkh, 0x11)
	tx1, hex1 := buildSyntheticAnchorTx(t, 1, 9, pubHex, pkh, 0x22)
	tx2, hex2 := buildSyntheticAnchorTx(t, 2, 15, pubHex, pkh, 0x33)
	closedTx, closedHex := buildPlainP2PKHTx(t, 999)

	txHexMap := map[string]string{
		tx0:      hex0,
		tx1:      hex1,
		tx2:      hex2,
		closedTx: closedHex,
	}
	spentMap := map[string]string{
		tx0: tx1,
		tx1: tx2,
	}

	makeServer := func(spends map[string]string, hexes map[string]string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/tx/"), "/")
			if len(parts) == 2 && parts[1] == "hex" {
				if h, ok := hexes[parts[0]]; ok {
					_, _ = w.Write([]byte(h))
					return
				}
				http.NotFound(w, r)
				return
			}
			if len(parts) == 3 && parts[2] == "spent" {
				if next, ok := spends[parts[0]]; ok {
					_ = json.NewEncoder(w).Encode(map[string]any{"txid": next, "vin": 0})
					return
				}
				http.NotFound(w, r)
				return
			}
			http.NotFound(w, r)
		}))
	}

	// 1. Multi-hop walk tx0 -> tx1 -> tx2 (unspent).
	srv := makeServer(spentMap, txHexMap)
	defer srv.Close()

	res, err := ResolveLatestAnchorUTXO(context.Background(), "main", tx0, 0, SpendCheckOptions{
		BaseURLs: []string{srv.URL}, HTTPClient: srv.Client(),
	}, 8)
	if err != nil {
		t.Fatalf("ResolveLatestAnchorUTXO walk: %v", err)
	}
	if res.TxID != tx2 || !res.Unspent || res.Hops != 2 || res.State == nil || res.State.N != 2 || res.State.Size != 15 {
		t.Fatalf("unexpected tip result: %+v state=%+v", res, res.State)
	}

	// 2. Unspent start returns Hops=0 immediately.
	res0, err := ResolveLatestAnchorUTXO(context.Background(), "main", tx2, 0, SpendCheckOptions{
		BaseURLs: []string{srv.URL}, HTTPClient: srv.Client(),
	}, 8)
	if err != nil || !res0.Unspent || res0.Hops != 0 || res0.State == nil || res0.State.N != 2 {
		t.Fatalf("unexpected unspent start result: res=%+v err=%v", res0, err)
	}

	// 3. maxHops cap stops cleanly with Truncated=true.
	resCap, err := ResolveLatestAnchorUTXO(context.Background(), "main", tx0, 0, SpendCheckOptions{
		BaseURLs: []string{srv.URL}, HTTPClient: srv.Client(),
	}, 1)
	if err != nil || !resCap.Truncated || resCap.TxID != tx1 || resCap.Hops != 1 {
		t.Fatalf("expected truncated at hop 1 (tx1), got res=%+v err=%v", resCap, err)
	}

	// 4. Multi-source disagreement: lying source reports tx0 unspent, honest source reports tx0->tx1->tx2.
	lyingSrv := makeServer(map[string]string{}, txHexMap)
	defer lyingSrv.Close()
	resMulti, err := ResolveLatestAnchorUTXO(context.Background(), "main", tx0, 0, SpendCheckOptions{
		BaseURLs: []string{lyingSrv.URL, srv.URL}, HTTPClient: srv.Client(),
	}, 8)
	if err != nil || resMulti.TxID != tx2 || !resMulti.Unspent {
		t.Fatalf("expected honest source to defeat lying unspent source, got res=%+v err=%v", resMulti, err)
	}

	// 5. Non-NektarAnchor spend boundary stops with ClosedOrReanchored=true.
	closedSrv := makeServer(map[string]string{tx0: closedTx}, txHexMap)
	defer closedSrv.Close()
	resClosed, err := ResolveLatestAnchorUTXO(context.Background(), "main", tx0, 0, SpendCheckOptions{
		BaseURLs: []string{closedSrv.URL}, HTTPClient: closedSrv.Client(),
	}, 8)
	if err != nil || !resClosed.ClosedOrReanchored || resClosed.TxID != closedTx {
		t.Fatalf("expected ClosedOrReanchored at non-anchor tx, got res=%+v err=%v", resClosed, err)
	}

	// 6. Dishonest tx hex (txid mismatch) fails closed.
	spoofSrv := makeServer(map[string]string{}, map[string]string{tx0: hex1})
	defer spoofSrv.Close()
	if _, err := ResolveLatestAnchorUTXO(context.Background(), "main", tx0, 0, SpendCheckOptions{
		BaseURLs: []string{spoofSrv.URL}, HTTPClient: spoofSrv.Client(),
	}, 8); err == nil || !strings.Contains(err.Error(), "txid mismatch") {
		t.Fatalf("expected txid mismatch error on spoofed raw tx, got %v", err)
	}
}
