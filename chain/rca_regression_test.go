package chain

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/lightwebinc/bcommon/headers"
	"github.com/lightwebinc/bcommon/nodeapi"
)

func buildTrivialCovenantFixture(t *testing.T, outSats uint64) (*transaction.Transaction, *transaction.Transaction, *script.Script) {
	t.Helper()
	// Locking script OP_DROP OP_TRUE (0x75 0x51) accepts OP_TRUE (0x51) unlocking script
	// leaving a single clean true element on the stack under Chronicle Script VM (CLEANSTACK).
	lockDropTrue := script.Script{0x75, 0x51}
	opTrue := script.Script{0x51}
	coinbaseSig := script.Script{0x04, 0x01, 0x02, 0x03, 0x04}
	parent := transaction.NewTransaction()
	parent.AddInput(&transaction.TransactionInput{
		SourceTXID:       &chainhash.Hash{},
		SourceTxOutIndex: 0xffffffff,
		UnlockingScript:  &coinbaseSig,
		SequenceNumber:   0xffffffff,
	})
	parent.AddOutput(&transaction.TransactionOutput{
		Satoshis:      outSats + 500,
		LockingScript: &lockDropTrue,
	})
	// Attach a synthetic minimal MerklePath so AtomicBEEF(true) succeeds cleanly in mock.
	parent.MerklePath = &transaction.MerklePath{
		BlockHeight: 10,
		Path: [][]*transaction.PathElement{{{
			Offset: 0,
			Hash:   parent.TxID(),
			Txid:   new(true),
		}}},
	}

	spend := transaction.NewTransaction()
	spend.AddInput(&transaction.TransactionInput{
		SourceTXID:        parent.TxID(),
		SourceTxOutIndex:  0,
		SourceTransaction: parent,
		SequenceNumber:    0xffffffff,
		UnlockingScript:   &opTrue,
	})
	spend.AddOutput(&transaction.TransactionOutput{
		Satoshis:      outSats,
		LockingScript: &lockDropTrue,
	})
	return parent, spend, &opTrue
}

type hostRewriteRT struct {
	target *url.URL
	base   http.RoundTripper
}

func (h hostRewriteRT) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	clone.URL.Scheme = h.target.Scheme
	clone.URL.Host = h.target.Host
	return h.base.RoundTrip(clone)
}

// TestRCA_S2_FindSpendingTxLiveNodeChain proves Port.FindSpendingTx queries nodeChain.Spender +
// TxRaw on live networks, verifies sha256d txid & input linkage, and fails closed on forged raw bytes.
func TestRCA_S2_FindSpendingTxLiveNodeChain(t *testing.T) {
	ctx := context.Background()
	parent, spend, _ := buildTrivialCovenantFixture(t, 1000)
	parentID := parent.TxID().String()
	spendID := spend.TxID().String()
	spendHex := hex.EncodeToString(spend.Bytes())

	var returnForged bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/tx/"+parentID) && strings.HasSuffix(r.URL.Path, "/spent"):
			_ = json.NewEncoder(w).Encode(map[string]any{"txid": spendID, "vin": 0})
		case strings.HasSuffix(r.URL.Path, "/tx/"+spendID+"/hex"):
			if returnForged {
				// Return parent bytes under spendID -> sha256d mismatch!
				_, _ = w.Write([]byte(hex.EncodeToString(parent.Bytes())))
				return
			}
			_, _ = w.Write([]byte(spendHex))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("url.Parse: %v", err)
	}
	cli := &http.Client{Transport: hostRewriteRT{target: u, base: srv.Client().Transport}}
	nc, err := nodeapi.ParseChain("woc:test", nodeapi.ChainOptions{Client: cli, Headers: &stubHeaderWitness{}})
	if err != nil {
		t.Fatalf("nodeapi.ParseChain: %v", err)
	}
	p := &Port{network: "testnet", nodeChain: nc}

	gotTx, vin, found, err := p.FindSpendingTx(ctx, parentID, 0)
	if err != nil || !found || vin != 0 || gotTx == nil || gotTx.TxID().String() != spendID {
		t.Fatalf("FindSpendingTx valid = (%v, %d, %v, %v), want spendTx=%s vin=0 found=true", gotTx, vin, found, err, spendID)
	}

	returnForged = true
	if _, _, found, err := p.FindSpendingTx(ctx, parentID, 0); err == nil || found {
		t.Fatalf("expected fail-closed mismatch error on forged spender raw tx bytes, got found=%v err=%v", found, err)
	}
}

// TestRCA_S5_HeaderAnchorClientDetectsReorg proves HeaderAnchorClient does not stale-cache headers
// across a Spine reorg at height h (delegating TTL caching to WitnessedTracker).
func TestRCA_S5_HeaderAnchorClientDetectsReorg(t *testing.T) {
	ctx := context.Background()
	var rootA, rootB chainhash.Hash
	rootA[0] = 0x11
	rootB[0] = 0x22
	hdrMap := make(map[uint32]*headers.Header)
	var prev chainhash.Hash
	for h := uint32(494); h <= 499; h++ {
		var mr chainhash.Hash
		mr[0] = byte(h)
		hdr := mineStubHeader(h, prev, mr, 1699990000+h*600)
		hdrMap[h] = hdr
		prev = hdr.Hash
	}
	hdrA := mineStubHeader(500, prev, rootA, 1700300000)
	hdrB := mineStubHeader(500, prev, rootB, 1700300060)

	var mu sync.Mutex
	curHdr := hdrA
	encodeHdr := func(w http.ResponseWriter, h *headers.Header) {
		_ = json.NewEncoder(w).Encode(SovereignHeaderJSON{
			Height:     h.Height,
			Hash:       h.Hash.String(),
			PrevHash:   h.Prev.String(),
			MerkleRoot: h.MerkleRoot.String(),
			Version:    h.Version,
			Time:       h.Time,
			Bits:       h.Bits,
			Nonce:      h.Nonce,
		})
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		h500 := curHdr
		mu.Unlock()
		switch r.URL.Path {
		case "/v1/tip", "/v1/root/500":
			encodeHdr(w, h500)
		default:
			if strings.HasPrefix(r.URL.Path, "/v1/root/") {
				var qh uint32
				if _, err := fmt.Sscanf(strings.TrimPrefix(r.URL.Path, "/v1/root/"), "%d", &qh); err == nil {
					if hdr, ok := hdrMap[qh]; ok {
						encodeHdr(w, hdr)
						return
					}
				}
			}
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := NewHeaderAnchorClient(srv.URL, srv.Client())
	h1, err := client.HeaderAt(ctx, 500)
	if err != nil || h1.MerkleRoot != rootA {
		t.Fatalf("initial HeaderAt(500) = (%v, %v), want rootA", h1, err)
	}

	// Warm WitnessedTracker against Spine anchor at height 500 (rootA).
	wt, err := NewWitnessedTracker("regtest", []NamedWitness{{
		Name:   "anchor",
		Origin: srv.URL,
		Kind:   headers.BlockHeadersService,
		Source: client,
	}})
	if err != nil {
		t.Fatalf("NewWitnessedTracker: %v", err)
	}
	var reorgHeight uint32
	wt.OnReorg(func(h uint32, _ []string) { reorgHeight = h })
	if ok, err := wt.IsValidRootForHeight(ctx, &rootA, 500); err != nil || !ok {
		t.Fatalf("initial WitnessedTracker IsValidRootForHeight(rootA) = (%v, %v)", ok, err)
	}

	// Simulate Spine reorg at height 500 -> HeaderAnchorClient sees rootB immediately,
	// and WitnessedTracker re-checks & fires OnReorg(500)!
	mu.Lock()
	curHdr = hdrB
	mu.Unlock()
	h2, err := client.HeaderAt(ctx, 500)
	if err != nil || h2.MerkleRoot != rootB {
		t.Fatalf("post-reorg HeaderAt(500) = (%v, %v), want rootB", h2, err)
	}
	wt.mu.Lock()
	if ce, ok := wt.cache[500]; ok {
		ce.fetchedAt = time.Now().Add(-5 * time.Second)
		wt.cache[500] = ce
	}
	wt.mu.Unlock()
	ok, err := wt.IsValidRootForHeight(ctx, &rootB, 500)
	if err != nil || !ok {
		t.Fatalf("WitnessedTracker post-reorg IsValidRootForHeight(rootB) = (%v, %v)", ok, err)
	}
	if reorgHeight != 500 {
		t.Fatalf("expected WitnessedTracker OnReorg(500) to fire after Spine reorg, got %d", reorgHeight)
	}
}

// TestRatchet_ChainNoDuplicateTransportClassifiers enforces RCA-S4 structurally:
// chain production files must delegate uncertain/already-known broadcast error checks to
// internal/wallet's canonical classifiers instead of duplicating transport token lists.
func TestRatchet_ChainNoDuplicateTransportClassifiers(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	forbidden := []string{`"broken pipe"`, `"connection reset"`, `"already in mempool"`, `"txn-already-known"`}
	for _, ent := range entries {
		name := ent.Name()
		if ent.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(".", name))
		if err != nil {
			t.Fatalf("ReadFile %s: %v", name, err)
		}
		src := string(raw)
		for _, tok := range forbidden {
			if strings.Contains(src, tok) {
				t.Errorf("RCA-S4 ratchet violated: %s duplicates transport/broadcast token %s (use wallet.IsUncertainBroadcastError / IsAlreadyKnownBroadcastError)", name, tok)
			}
		}
	}
}
