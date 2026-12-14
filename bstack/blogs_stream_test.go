package bstack

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/overlay/lookup"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/bwallet"
	"github.com/lightwebinc/bcommon/guard"
	bmodule "github.com/lightwebinc/bcommon/module"
	blogsmod "github.com/lightwebinc/blogs/module"
)

type noopModuleMetrics struct{}

func (noopModuleMetrics) Inc(string, map[string]string, float64) {}
func (noopModuleMetrics) Preset(string, map[string]string)       {}
func (noopModuleMetrics) Gauge(string, func() float64)           {}

type noopModuleHost struct{}

func (noopModuleHost) Log(string, map[string]any) {}
func (noopModuleHost) Metrics() bmodule.Metrics   { return noopModuleMetrics{} }

type alwaysValidTracker struct{}

func (alwaysValidTracker) IsValidRootForHeight(context.Context, *chainhash.Hash, uint32) (bool, error) {
	return true, nil
}
func (alwaysValidTracker) CurrentHeight(context.Context) (uint32, error) { return 100, nil }

func fakeMineTx(tx *transaction.Transaction, height uint32) *transaction.MerklePath {
	txid := *tx.TxID()
	sibling := chainhash.Hash{0xaa, 0xbb, byte(height)}
	isTrue := true
	mp := transaction.NewMerklePath(height, [][]*transaction.PathElement{{
		{Offset: 0, Hash: &sibling},
		{Offset: 1, Hash: &txid, Txid: &isTrue},
	}})
	tx.MerklePath = mp
	return mp
}

func TestBlogsStreamProducerAdmitsBatchesAndChainedAnchorsToUpstreamModule(t *testing.T) {
	ctx := context.Background()
	priv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	pw, err := sdkwallet.NewProtoWallet(sdkwallet.ProtoWalletArgs{
		Type:       sdkwallet.ProtoWalletArgsTypePrivateKey,
		PrivateKey: priv,
	})
	if err != nil {
		t.Fatal(err)
	}
	w := &bwallet.Embedded{ProtoWallet: pw}
	pubHex := hex.EncodeToString(priv.PubKey().Compressed())

	stream := NormalizeBlogsStream("nektar")
	streams, err := blogsmod.ParseStreams(stream + "=open")
	if err != nil {
		t.Fatalf("blogsmod.ParseStreams: %v", err)
	}
	mounted, err := blogsmod.Mount(noopModuleHost{}, &blogsmod.Config{Streams: streams}, nil, nil, alwaysValidTracker{}, nil)
	if err != nil {
		t.Fatalf("blogsmod.Mount: %v", err)
	}
	topic := BlogsTopicPrefix + stream
	tm := mounted.Module.Topics[topic]
	ls := mounted.Module.Lookups[BlogsLookupService]
	if tm == nil || ls == nil {
		t.Fatalf("expected %s and %s mounted", topic, BlogsLookupService)
	}

	// Minimal in-memory coin tracker feeding IdentifyAdmissibleOutputs + OutputAdmittedByTopic + OutputSpent.
	heldCoins := make(map[transaction.Outpoint]*transaction.TransactionOutput)
	submitToBlogs := func(subCtx context.Context, top string, rawBEEF []byte) error {
		beef, tx, txid, pErr := guard.ParseBEEF(rawBEEF, guard.DefaultBound)
		if pErr != nil {
			return pErr
		}
		var prevCoins []uint32
		for i, in := range tx.Inputs {
			if in.SourceTXID == nil {
				continue
			}
			op := transaction.Outpoint{Txid: *in.SourceTXID, Index: in.SourceTxOutIndex}
			if held, ok := heldCoins[op]; ok {
				in.SetSourceTxOutput(held)
				prevCoins = append(prevCoins, uint32(i))
			}
		}
		admit, aErr := tm.IdentifyAdmissibleOutputs(bmodule.WithSubmission(subCtx, rawBEEF), beef, txid, prevCoins)
		if aErr != nil {
			return aErr
		}
		if len(admit.OutputsToAdmit) == 0 {
			t.Fatalf("blogs topic manager %s refused tx %s (admitted 0 outputs)", top, tx.TxID())
		}
		for _, vout := range admit.OutputsToAdmit {
			op := transaction.Outpoint{Txid: *txid, Index: vout}
			out := tx.Outputs[vout]
			heldCoins[op] = out
			if oErr := ls.OutputAdmittedByTopic(subCtx, &bmodule.OutputAdmittedByTopic{
				Mode:          ls.AdmissionMode(),
				Outpoint:      op,
				Topic:         top,
				Satoshis:      out.Satoshis,
				LockingScript: out.LockingScript,
				AtomicBEEF:    rawBEEF,
			}); oErr != nil {
				return oErr
			}
		}
		if sl, ok := ls.(bmodule.SpendListener); ok {
			for idx, in := range tx.Inputs {
				if in.SourceTXID == nil {
					continue
				}
				op := transaction.Outpoint{Txid: *in.SourceTXID, Index: in.SourceTxOutIndex}
				if _, wasHeld := heldCoins[op]; wasHeld {
					delete(heldCoins, op)
					_ = sl.OutputSpent(subCtx, &bmodule.OutputSpent{
						Mode:               ls.SpendNotificationMode(),
						Outpoint:           op,
						Topic:              top,
						SpendingTxid:       txid,
						InputIndex:         uint32(idx),
						UnlockingScript:    in.UnlockingScript,
						SequenceNumber:     in.SequenceNumber,
						SpendingAtomicBEEF: rawBEEF,
					})
				}
			}
		}
		return nil
	}

	var nextHeight uint32 = 101
	var savedState PersistedBlogsStreamState
	var hasSavedState bool
	var savedPostage PersistedCarrierTrees
	var hasSavedPostage bool

	prod, err := NewBlogsStreamProducer(BlogsStreamConfig{
		Stream:         stream,
		IdentityPubHex: pubHex,
		Wallet:         w,
		FundTree: func(_ context.Context, fundLock *script.Script, count int) (*transaction.Transaction, *transaction.MerklePath, uint32, error) {
			tx := transaction.NewTransaction()
			tx.AddInput(&transaction.TransactionInput{
				SourceTXID:       &chainhash.Hash{0x11, byte(nextHeight)},
				SourceTxOutIndex: 0xffffffff,
				UnlockingScript:  &script.Script{0x51},
				SequenceNumber:   0xffffffff,
			})
			for _, out := range BuildCarrierTreeOutputs(fundLock, count, DefaultBlogsFundingSats) {
				tx.AddOutput(out)
			}
			nextHeight++
			mp := fakeMineTx(tx, nextHeight)
			return tx, mp, nextHeight, nil
		},
		SettleAnchor: func(_ context.Context, tx *transaction.Transaction) (*transaction.MerklePath, uint32, error) {
			nextHeight++
			mp := fakeMineTx(tx, nextHeight)
			return mp, nextHeight, nil
		},
		PublishTopic: submitToBlogs,
		LoadState:    func() (PersistedBlogsStreamState, bool) { return savedState, hasSavedState },
		SaveState:    func(s PersistedBlogsStreamState) error { savedState, hasSavedState = s, true; return nil },
		LoadPostage:  func() (PersistedCarrierTrees, bool) { return savedPostage, hasSavedPostage },
		SavePostage:  func(p PersistedCarrierTrees) error { savedPostage, hasSavedPostage = p, true; return nil },
	})
	if err != nil {
		t.Fatalf("NewBlogsStreamProducer: %v", err)
	}

	// Emit 2 batches + Interval 1 anchor!
	b1, err := prod.AppendJSONLine(ctx, map[string]any{"kind": "deal_receipt_v1", "dealId": "d-1", "priceSats": 500})
	if err != nil || b1.Seq != 1 {
		t.Fatalf("AppendJSONLine(1): b1=%+v err=%v", b1, err)
	}
	b2, err := prod.AppendJSONLine(ctx, map[string]any{"kind": "operator_policy_v1", "policyId": "pol-1"})
	if err != nil || b2.Seq != 2 {
		t.Fatalf("AppendJSONLine(2): b2=%+v err=%v", b2, err)
	}
	a1, err := prod.FlushAnchor(ctx)
	if err != nil || a1 == nil || a1.Interval != 1 || a1.First != 1 || a1.Count != 2 {
		t.Fatalf("FlushAnchor(1): a1=%+v err=%v", a1, err)
	}

	// Verify RFC 6962 inclusion proof for both batches under Interval 1!
	p1, err := ProveBlogsBatch(a1.Anchor, a1.Commitments, 1)
	if err != nil || !VerifyBlogsBatch(a1.Anchor, b1.Commitment, 1, p1) {
		t.Fatalf("VerifyBlogsBatch(seq=1) failed: err=%v", err)
	}
	if VerifyBlogsBatch(a1.Anchor, b1.Commitment, 2, p1) {
		t.Fatal("VerifyBlogsBatch accepted seq-1 path for seq-2 position!")
	}

	// Restart producer from persisted state + postage, emit batch 3, and mine Interval 2 spending Interval 1's anchor token!
	prod2, err := NewBlogsStreamProducer(prod.cfg)
	if err != nil {
		t.Fatalf("restart NewBlogsStreamProducer: %v", err)
	}
	b3, err := prod2.AppendJSONLine(ctx, map[string]any{"kind": "deal_receipt_v1", "dealId": "d-2", "priceSats": 1200})
	if err != nil || b3.Seq != 3 {
		t.Fatalf("AppendJSONLine(3): b3=%+v err=%v", b3, err)
	}
	a2, err := prod2.FlushAnchor(ctx)
	if err != nil || a2 == nil || a2.Interval != 2 || a2.First != 3 || a2.Count != 1 {
		t.Fatalf("FlushAnchor(2): a2=%+v err=%v", a2, err)
	}

	// Query upstream `ls_log` to prove batch 3 and interval 2 are indexed in LightBSV blogs!
	qBatch3, _ := json.Marshal(map[string]any{
		"stream":   stream,
		"producer": pubHex,
		"seq":      3,
	})
	ansBatch3, err := ls.Lookup(ctx, &lookup.LookupQuestion{
		Service: BlogsLookupService,
		Query:   qBatch3,
	})
	if err != nil || ansBatch3 == nil || len(ansBatch3.Formulas) != 1 {
		t.Fatalf("ls_log batch lookup expected 1 formula, got ans=%+v err=%v", ansBatch3, err)
	}
	qAnchor2, _ := json.Marshal(map[string]any{
		"stream":   stream,
		"producer": pubHex,
		"interval": 2,
	})
	ansAnchor2, err := ls.Lookup(ctx, &lookup.LookupQuestion{
		Service: BlogsLookupService,
		Query:   qAnchor2,
	})
	if err != nil || ansAnchor2 == nil || len(ansAnchor2.Formulas) != 1 {
		t.Fatalf("ls_log anchor lookup expected 1 formula, got ans=%+v err=%v", ansAnchor2, err)
	}
}

func TestBlogsStreamProducerBatchCoalesceAndCloseDrain(t *testing.T) {
	ctx := context.Background()
	priv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	pw, err := sdkwallet.NewProtoWallet(sdkwallet.ProtoWalletArgs{
		Type:       sdkwallet.ProtoWalletArgsTypePrivateKey,
		PrivateKey: priv,
	})
	if err != nil {
		t.Fatal(err)
	}
	w := &bwallet.Embedded{ProtoWallet: pw}
	pubHex := hex.EncodeToString(priv.PubKey().Compressed())

	var publishedBatches atomic.Int64
	var stateSaves atomic.Int64
	var nextHeight uint32 = 200
	var savedState PersistedBlogsStreamState

	prod, err := NewBlogsStreamProducer(BlogsStreamConfig{
		Stream:               NormalizeBlogsStream("nektar"),
		IdentityPubHex:       pubHex,
		Wallet:               w,
		BatchWindow:          50 * time.Millisecond,
		MaxBatchLines:        16,
		PostageFlushInterval: 100 * time.Millisecond,
		FundTree: func(_ context.Context, fundLock *script.Script, count int) (*transaction.Transaction, *transaction.MerklePath, uint32, error) {
			tx := transaction.NewTransaction()
			tx.AddInput(&transaction.TransactionInput{
				SourceTXID:       &chainhash.Hash{0x22, byte(nextHeight)},
				SourceTxOutIndex: 0xffffffff,
				UnlockingScript:  &script.Script{0x51},
				SequenceNumber:   0xffffffff,
			})
			for _, out := range BuildCarrierTreeOutputs(fundLock, count, DefaultBlogsFundingSats) {
				tx.AddOutput(out)
			}
			nextHeight++
			mp := fakeMineTx(tx, nextHeight)
			return tx, mp, nextHeight, nil
		},
		PublishTopic: func(_ context.Context, _ string, _ []byte) error {
			publishedBatches.Add(1)
			return nil
		},
		SaveState: func(s PersistedBlogsStreamState) error {
			savedState = s
			stateSaves.Add(1)
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewBlogsStreamProducer: %v", err)
	}

	// Enqueue 10 lines under a 50ms window (< MaxBatchLines=16) and Close immediately ->
	// Close MUST deterministically drain all 10 lines into 1 single blb\x01 batch (seq=1) + 1 SaveState!
	for i := range 10 {
		if eErr := prod.EnqueueJSONLine(ctx, map[string]any{"seq": i}); eErr != nil {
			t.Fatalf("EnqueueJSONLine(%d): %v", i, eErr)
		}
	}
	if cErr := prod.Close(ctx); cErr != nil {
		t.Fatalf("Close: %v", cErr)
	}
	if savedState.Seq != 1 || stateSaves.Load() != 1 {
		t.Fatalf("expected 10 queued lines coalesced into seq=1 with 1 SaveState, got seq=%d saves=%d", savedState.Seq, stateSaves.Load())
	}
	if publishedBatches.Load() < 2 { // 1 funding tree + 1 coalesced batch
		t.Fatalf("expected funding tree + coalesced batch published, got %d", publishedBatches.Load())
	}
}
