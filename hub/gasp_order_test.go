package hub

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/bsv-blockchain/go-overlay-services/pkg/core/engine"
	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/overlay"
	"github.com/bsv-blockchain/go-sdk/overlay/lookup"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/transaction"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/bwallet"
	"github.com/lightwebinc/bcommon/carrier"

	"github.com/kryptokrates/nektar-core/bstack"
)

type recordingLookupService struct {
	admittedTopics []string
	spentTopics    []string
	failWrongTopic string
}

func (r *recordingLookupService) OutputAdmittedByTopic(_ context.Context, p *engine.OutputAdmittedByTopic) error {
	r.admittedTopics = append(r.admittedTopics, p.Topic)
	if r.failWrongTopic != "" && p.Topic == r.failWrongTopic {
		return errors.New("unexpected foreign topic: " + p.Topic)
	}
	return nil
}

func (r *recordingLookupService) OutputSpent(_ context.Context, p *engine.OutputSpent) error {
	r.spentTopics = append(r.spentTopics, p.Topic)
	if r.failWrongTopic != "" && p.Topic == r.failWrongTopic {
		return errors.New("unexpected foreign topic: " + p.Topic)
	}
	return nil
}

func (r *recordingLookupService) OutputNoLongerRetainedInHistory(_ context.Context, _ *transaction.Outpoint, _ string) error {
	return nil
}
func (r *recordingLookupService) OutputEvicted(_ context.Context, _ *transaction.Outpoint) error {
	return nil
}
func (r *recordingLookupService) OutputBlockHeightUpdated(_ context.Context, _ *chainhash.Hash, _ uint32, _ uint64) error {
	return nil
}
func (r *recordingLookupService) Lookup(_ context.Context, _ *lookup.LookupQuestion) (*lookup.LookupAnswer, error) {
	return &lookup.LookupAnswer{}, nil
}
func (r *recordingLookupService) GetDocumentation() string       { return "" }
func (r *recordingLookupService) GetMetaData() *overlay.MetaData { return &overlay.MetaData{} }

func TestTopicScopedLookupSuppressesCrossTopicNoise(t *testing.T) {
	ctx := context.Background()
	bdnsRec := &recordingLookupService{failWrongTopic: "tm_finger"}
	bwebRec := &recordingLookupService{failWrongTopic: "tm_nektar_test_a"}

	bdnsWrapped := wrapTopicScopedLookup("ls_bdns", bdnsRec)
	bwebWrapped := wrapTopicScopedLookup("ls_bweb", bwebRec)

	// Cross-topic notifications must be silently ignored (zero errors, zero calls to inner).
	if err := bdnsWrapped.OutputAdmittedByTopic(ctx, &engine.OutputAdmittedByTopic{Topic: "tm_finger"}); err != nil {
		t.Fatalf("ls_bdns should ignore tm_finger, got: %v", err)
	}
	if err := bdnsWrapped.OutputSpent(ctx, &engine.OutputSpent{Topic: "tm_finger"}); err != nil {
		t.Fatalf("ls_bdns OutputSpent should ignore tm_finger, got: %v", err)
	}
	if err := bwebWrapped.OutputAdmittedByTopic(ctx, &engine.OutputAdmittedByTopic{Topic: "tm_nektar_test_a"}); err != nil {
		t.Fatalf("ls_bweb should ignore tm_nektar_test_a, got: %v", err)
	}
	if len(bdnsRec.admittedTopics) != 0 || len(bdnsRec.spentTopics) != 0 || len(bwebRec.admittedTopics) != 0 {
		t.Fatalf("foreign topics leaked into inner lookup services")
	}

	// Matching topics must still pass through cleanly.
	if err := bdnsWrapped.OutputAdmittedByTopic(ctx, &engine.OutputAdmittedByTopic{Topic: "tm_bdns_abc"}); err != nil {
		t.Fatalf("ls_bdns should accept tm_bdns_abc: %v", err)
	}
	if err := bwebWrapped.OutputAdmittedByTopic(ctx, &engine.OutputAdmittedByTopic{Topic: "tm_bweb_xyz"}); err != nil {
		t.Fatalf("ls_bweb should accept tm_bweb_xyz: %v", err)
	}
	if len(bdnsRec.admittedTopics) != 1 || bdnsRec.admittedTopics[0] != "tm_bdns_abc" {
		t.Fatalf("ls_bdns missed matching topic: %v", bdnsRec.admittedTopics)
	}
	if len(bwebRec.admittedTopics) != 1 || bwebRec.admittedTopics[0] != "tm_bweb_xyz" {
		t.Fatalf("ls_bweb missed matching topic: %v", bwebRec.admittedTopics)
	}
}

func TestGASPSkipTrackerAndCursorAdvance(t *testing.T) {
	tr := newGASPSkipTracker()
	var txid chainhash.Hash
	txid[0] = 0x42
	if tr.Has("tm_nektar_test_a", txid) {
		t.Fatal("fresh tracker should not contain txid")
	}
	tr.Mark("tm_nektar_test_a", txid)
	if !tr.Has("tm_nektar_test_a", txid) {
		t.Fatal("marked txid should be skipped")
	}
	if tr.Has("tm_nektar_test_b", txid) {
		t.Fatal("skip key must be topic-scoped")
	}
	score := 1796280000.0
	adv := nextAfterScore(score)
	if !(adv > score) {
		t.Fatalf("nextAfterScore(%v) = %v must be strictly greater", score, adv)
	}
}

func buildTestBfingerCarrierTx(t *testing.T, priv *ec.PrivateKey, seq uint64, prev [32]byte, prevWit *[32]byte) (*transaction.Transaction, [32]byte, [32]byte) {
	t.Helper()
	ctx := context.Background()
	pw, err := sdkwallet.NewProtoWallet(sdkwallet.ProtoWalletArgs{Type: sdkwallet.ProtoWalletArgsTypePrivateKey, PrivateKey: priv})
	if err != nil {
		t.Fatal(err)
	}
	wal := &bwallet.Embedded{ProtoWallet: pw}
	var witness [32]byte
	_, _ = rand.Read(witness[:])
	wc := sha256.Sum256(witness[:])
	kind := bstack.BfingerKindCreate
	if seq > 1 {
		kind = bstack.BfingerKindUpdate
	}
	var idKey [33]byte
	copy(idKey[:], priv.PubKey().Compressed())
	rec := &bstack.BfingerRecord{
		Kind:        kind,
		Seq:         seq,
		Prev:        prev,
		PrevWitness: prevWit,
		IdentityKey: idKey,
		WC:          wc,
		Body:        bstack.BfingerBodyFromMap(map[string]string{"handle": "chaos@nektar.run"}),
	}
	raw, err := rec.Encode()
	if err != nil {
		t.Fatalf("encode bfinger record seq=%d: %v", seq, err)
	}
	fundLock, err := carrier.FundingLock(ctx, wal, bstack.Originator, bstack.BfingerCarrierParams)
	if err != nil {
		t.Fatalf("FundingLock: %v", err)
	}
	fundTx := transaction.NewTransaction()
	fundTx.AddOutput(&transaction.TransactionOutput{Satoshis: 1000, LockingScript: fundLock})
	tx, err := carrier.Mint(ctx, wal, bstack.Originator, bstack.BfingerCarrierParams, raw, fundTx, 0)
	if err != nil {
		t.Fatalf("carrier.Mint seq=%d: %v", seq, err)
	}
	_, cHash, err := bstack.DecodeBfingerCarrierTx(tx)
	if err != nil {
		t.Fatalf("DecodeBfingerCarrierTx seq=%d: %v", seq, err)
	}
	return tx, cHash, witness
}

func TestGASPTopologicalFingerOrderNoBadPrev(t *testing.T) {
	priv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	var zero [32]byte
	tx1, c1, w1 := buildTestBfingerCarrierTx(t, priv, 1, zero, nil)
	tx2, c2, w2 := buildTestBfingerCarrierTx(t, priv, 2, c1, &w1)
	tx3, c3, w3 := buildTestBfingerCarrierTx(t, priv, 3, c2, &w2)
	tx4, _, _ := buildTestBfingerCarrierTx(t, priv, 4, c3, &w3)

	// Feed deliberately scrambled order (seq=4, seq=2, seq=3, seq=1) with inverted scores.
	scrambled := []gaspBatchEntry{
		{txid: *tx4.TxID(), score: 100, rawBEEF: []byte("4"), tx: tx4},
		{txid: *tx2.TxID(), score: 101, rawBEEF: []byte("2"), tx: tx2},
		{txid: *tx3.TxID(), score: 102, rawBEEF: []byte("3"), tx: tx3},
		{txid: *tx1.TxID(), score: 103, rawBEEF: []byte("1"), tx: tx1},
	}
	ordered := orderGASPFingerBatch(scrambled)
	if len(ordered) != 4 {
		t.Fatalf("expected 4 ordered entries, got %d", len(ordered))
	}
	for i, wantSeq := range []uint64{1, 2, 3, 4} {
		if ordered[i].seq != wantSeq || len(ordered[i].rawBEEF) == 0 {
			t.Fatalf("position %d: got seq=%d, want seq=%d", i, ordered[i].seq, wantSeq)
		}
	}
}

func TestIsPermanentRemoteGASPFetchErrClassifiesPoisonVsTransient(t *testing.T) {
	permanentCases := []error{
		errors.New(`request foreign GASP node abc.0: 500-server error: {"error":"missing-input"}`),
		errors.New(`request foreign GASP node def.1: 404-server error: not found`),
		errors.New(`request foreign GASP node ghi.0: 400-server error: unknown outpoint`),
	}
	for _, err := range permanentCases {
		if !isPermanentRemoteGASPFetchErr(err) {
			t.Fatalf("expected permanent classification for %q", err)
		}
	}
	transientCases := []error{
		nil,
		errors.New("dial tcp 127.0.0.1:443: connect: connection refused"),
		errors.New("503-server error: upstream unavailable"),
		context.DeadlineExceeded,
	}
	for _, err := range transientCases {
		if isPermanentRemoteGASPFetchErr(err) {
			t.Fatalf("expected transient (non-permanent) classification for %v", err)
		}
	}
}
