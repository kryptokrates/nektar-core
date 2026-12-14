package bstack

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/bwallet"
)

func newTestSyncWallet(t *testing.T) (*ec.PrivateKey, sdkwallet.Interface) {
	t.Helper()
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
	return priv, &bwallet.Embedded{ProtoWallet: pw}
}

func TestBlogsSyncStreamSealOpenAndZeroPlaintext(t *testing.T) {
	ctx := context.Background()
	privA, wA := newTestSyncWallet(t)
	_, wB := newTestSyncWallet(t)

	// 1. Self mode: 180 KiB raw payload fits under 256 KiB blb\x01 limit with 0 plaintext metadata.
	raw180 := make([]byte, MaxInlineBlogsSyncVaultBytes)
	_, _ = rand.Read(raw180)
	copy(raw180[:32], []byte("TOP-SECRET-MARGIN-68-PERCENT-L80"))
	sum := sha256.Sum256(raw180)

	entry := SyncStreamEntry{
		DeviceID:      "dev-laptop-secret-id",
		WriterPub:     hex.EncodeToString(privA.PubKey().Compressed()),
		Repo:          "ultra-secret-repo-name",
		Branch:        "main",
		HeadCommit:    strings.Repeat("a", 64),
		CapsuleSHA256: hex.EncodeToString(sum[:]),
	}
	wireSelf, err := SealSyncStreamSelfLine(ctx, wA, entry, raw180)
	if err != nil {
		t.Fatalf("SealSyncStreamSelfLine(180KiB): %v", err)
	}
	wireJSON, err := json.Marshal(wireSelf)
	if err != nil {
		t.Fatal(err)
	}
	if len(wireJSON)+1 > blogsMaxContent {
		t.Fatalf("180 KiB wire line (%d bytes) exceeded blogsMaxContent (%d bytes)", len(wireJSON)+1, blogsMaxContent)
	}
	for _, leak := range []string{"ultra-secret-repo-name", "dev-laptop-secret-id", strings.Repeat("a", 32), "TOP-SECRET-MARGIN"} {
		if bytes.Contains(wireJSON, []byte(leak)) {
			t.Fatalf("ZERO-PLAINTEXT VIOLATION in self wire line: leaked %q", leak)
		}
	}
	gotEntry, gotPayload, err := OpenSyncStreamSelfLine(ctx, wA, wireSelf)
	if err != nil {
		t.Fatalf("OpenSyncStreamSelfLine: %v", err)
	}
	if gotEntry.Repo != entry.Repo || gotEntry.DeviceID != entry.DeviceID || !bytes.Equal(gotPayload, raw180) {
		t.Fatalf("round-trip mismatch: repo=%q device=%q payloadLen=%d", gotEntry.Repo, gotEntry.DeviceID, len(gotPayload))
	}
	if _, _, err := OpenSyncStreamSelfLine(ctx, wB, wireSelf); err == nil {
		t.Fatal("SECURITY BREACH: wrong wallet decrypted bsecret-self-v1 wire line")
	}

	// 2. Borg epoch mode (1-way subscription): 180 KiB raw payload + 0 plaintext group/repo + wrong-epoch fail-closed.
	var ep1Key, ep2Key [32]byte
	_, _ = rand.Read(ep1Key[:])
	_, _ = rand.Read(ep2Key[:])
	pubAHex := hex.EncodeToString(privA.PubKey().Compressed())
	feedURI := FormatLightBSVFeedURI("nektarsync", pubAHex, "group-alpha-secret-name")
	parsedSt, parsedPub, parsedGrp, ok := ParseLightBSVFeedURI(feedURI)
	if !ok || parsedSt != NormalizeBlogsStream("nektarsync") || parsedPub != pubAHex || parsedGrp != "group-alpha-secret-name" {
		t.Fatalf("ParseLightBSVFeedURI round-trip failed: uri=%q st=%q pub=%q grp=%q ok=%v", feedURI, parsedSt, parsedPub, parsedGrp, ok)
	}
	borgEntry := SyncStreamEntry{
		Mode:          SyncModeSubscription,
		DeviceID:      "dev-org-alpha",
		WriterPub:     pubAHex,
		Repo:          "org-shared-specs",
		Branch:        "main",
		HeadCommit:    strings.Repeat("b", 64),
		CapsuleSHA256: hex.EncodeToString(sum[:]),
	}
	wireBorg, err := SealSyncStreamBorgLine("group-alpha-secret-name", 1, ep1Key, borgEntry, raw180)
	if err != nil {
		t.Fatalf("SealSyncStreamBorgLine(180KiB): %v", err)
	}
	borgWireJSON, err := json.Marshal(wireBorg)
	if err != nil {
		t.Fatal(err)
	}
	if len(borgWireJSON)+1 > blogsMaxContent {
		t.Fatalf("180 KiB borg wire line (%d bytes) exceeded blogsMaxContent (%d bytes)", len(borgWireJSON)+1, blogsMaxContent)
	}
	for _, leak := range []string{"group-alpha-secret-name", "org-shared-specs", "dev-org-alpha", "TOP-SECRET-MARGIN"} {
		if bytes.Contains(borgWireJSON, []byte(leak)) {
			t.Fatalf("ZERO-PLAINTEXT VIOLATION in borg wire line: leaked %q", leak)
		}
	}
	gotBorg, gotBorgPayload, err := OpenSyncStreamBorgLine(wireBorg, "group-alpha-secret-name", ep1Key)
	if err != nil {
		t.Fatalf("OpenSyncStreamBorgLine: %v", err)
	}
	if gotBorg.Repo != borgEntry.Repo || gotBorg.BorgEpoch != 1 || !bytes.Equal(gotBorgPayload, raw180) {
		t.Fatalf("borg round-trip mismatch: %+v len=%d", gotBorg, len(gotBorgPayload))
	}
	if _, _, err := OpenSyncStreamBorgLine(wireBorg, "group-alpha-secret-name", ep2Key); err == nil {
		t.Fatal("SECURITY BREACH: wrong epoch key decrypted borg-epoch-v1 wire line")
	}
	if _, _, err := OpenSyncStreamBorgLine(wireBorg, "wrong-group", ep1Key); !errors.Is(err, ErrBlogsSyncUnauthorized) {
		t.Fatalf("expected ErrBlogsSyncUnauthorized for wrong group, got %v", err)
	}

	// 3. Large (>180 KiB) encrypted CHIRP spill blob sealing & revocation fail-closed check.
	big220 := make([]byte, 220<<10)
	_, _ = rand.Read(big220)
	copy(big220[:24], []byte("LARGE-SHARED-DELTA-220KB"))
	sealedChirp, err := SealChirpBlobForEpoch(2, ep2Key, big220)
	if err != nil {
		t.Fatalf("SealChirpBlobForEpoch: %v", err)
	}
	if bytes.Contains(sealedChirp, []byte("LARGE-SHARED-DELTA-220KB")) {
		t.Fatal("PRIVACY BREACH: plaintext leaked into sealed CHIRP blob")
	}
	openedChirp, err := OpenChirpBlobWithEpoch(sealedChirp, 2, ep2Key)
	if err != nil || !bytes.Equal(openedChirp, big220) {
		t.Fatalf("OpenChirpBlobWithEpoch failed: err=%v len=%d", err, len(openedChirp))
	}
	if _, err := OpenChirpBlobWithEpoch(sealedChirp, 2, ep1Key); err == nil {
		t.Fatal("SECURITY BREACH: revoked Epoch 1 key decrypted Epoch 2 CHIRP blob")
	}

	// 4. Multi-segment BRC-369 CHIRP spill (> 1 MiB keyed.MaxSegment, e.g. 2.5 MiB for large 1M-token memories).
	big25M := bytes.Repeat([]byte("LARGE-1M-TOKEN-CAPSULE-SEGMENT-"), 85_000) // ~2.63 MiB -> 3 BRC-369 segments
	sealedMulti, err := SealChirpBlobForEpoch(2, ep2Key, big25M)
	if err != nil {
		t.Fatalf("SealChirpBlobForEpoch(2.6MiB): %v", err)
	}
	if string(sealedMulti[:4]) != syncChirpBlobSegmentedMagic {
		t.Fatalf("expected NKS2 multi-segment magic, got %q", string(sealedMulti[:4]))
	}
	if bytes.Contains(sealedMulti, []byte("LARGE-1M-TOKEN-CAPSULE")) {
		t.Fatal("PRIVACY BREACH: plaintext leaked into NKS2 multi-segment CHIRP blob")
	}
	openedMulti, err := OpenChirpBlobWithEpoch(sealedMulti, 2, ep2Key)
	if err != nil || !bytes.Equal(openedMulti, big25M) {
		t.Fatalf("OpenChirpBlobWithEpoch(NKS2) failed: err=%v len=%d want=%d", err, len(openedMulti), len(big25M))
	}
	if _, err := OpenChirpBlobWithEpoch(sealedMulti, 2, ep1Key); err == nil {
		t.Fatal("SECURITY BREACH: revoked Epoch 1 key decrypted NKS2 multi-segment blob")
	}
	tampered := append([]byte(nil), sealedMulti...)
	tampered[len(tampered)-17] ^= 0x5a
	if _, err := OpenChirpBlobWithEpoch(tampered, 2, ep2Key); err == nil {
		t.Fatal("SECURITY BREACH: tampered NKS2 multi-segment blob accepted")
	}
}

func TestBlogsSyncStreamWithholdingDetectionAndSiblingHubRepair(t *testing.T) {
	ctx := context.Background()
	priv, w := newTestSyncWallet(t)
	pubHex := hex.EncodeToString(priv.PubKey().Compressed())
	stream := NormalizeBlogsStream("nektarsync")

	// Emit 3 real signed `blb\x01` batches + 1 mined RFC 6962 `bla\x01` interval anchor using BlogsStreamProducer!
	batchesBySeq := map[uint64][]byte{}
	anchorsByInterval := map[uint64][]byte{}
	var nextHeight uint32 = 900_000
	prod, err := NewBlogsStreamProducer(BlogsStreamConfig{
		Stream:         stream,
		IdentityPubHex: pubHex,
		Wallet:         w,
		FundTree: func(_ context.Context, fundLock *script.Script, count int) (*transaction.Transaction, *transaction.MerklePath, uint32, error) {
			tx := transaction.NewTransaction()
			tx.AddInput(&transaction.TransactionInput{
				SourceTXID:       &chainhash.Hash{0x42, byte(nextHeight)},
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
	})
	if err != nil {
		t.Fatal(err)
	}

	for i := range 3 {
		payload := []byte("delta-payload-" + string(rune('1'+i)))
		sum := sha256.Sum256(payload)
		wl, sErr := SealSyncStreamSelfLine(ctx, w, SyncStreamEntry{
			DeviceID:      "dev-a",
			WriterPub:     pubHex,
			Repo:          "team-plan",
			Branch:        "main",
			HeadCommit:    strings.Repeat(string(rune('a'+i)), 64),
			CapsuleSHA256: hex.EncodeToString(sum[:]),
		}, payload)
		if sErr != nil {
			t.Fatal(sErr)
		}
		res, aErr := prod.AppendJSONLine(ctx, wl)
		if aErr != nil {
			t.Fatalf("AppendJSONLine(%d): %v", i+1, aErr)
		}
		batchesBySeq[res.Seq] = res.CarrierBEEF
	}
	ancRes, err := prod.FlushAnchor(ctx)
	if err != nil || ancRes == nil || ancRes.Interval != 1 || ancRes.Count != 3 {
		t.Fatalf("FlushAnchor: res=%+v err=%v", ancRes, err)
	}
	anchorsByInterval[ancRes.Interval] = ancRes.AnchorBEEF

	// Serve two mock LightBSV ls_log hubs:
	// - hubWithholding DROPS seq 2 (malicious/stale Hub withholding a delta!)
	// - hubHealthy serves ALL 3 batches + Interval 1 anchor!
	makeHub := func(dropSeq uint64, tamperAnchor bool) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			var req struct {
				Service string         `json:"service"`
				Query   map[string]any `json:"query"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(rw, err.Error(), http.StatusBadRequest)
				return
			}
			var outputs []map[string]any
			if seqF, ok := req.Query["seq"].(float64); ok {
				seq := uint64(seqF)
				if seq != dropSeq {
					if beef, exists := batchesBySeq[seq]; exists {
						outputs = append(outputs, map[string]any{"beef": beef, "outputIndex": 0})
					}
				}
			}
			if intF, ok := req.Query["interval"].(float64); ok {
				iv := uint64(intF)
				if beef, exists := anchorsByInterval[iv]; exists {
					outBeef := append([]byte(nil), beef...)
					if tamperAnchor && len(outBeef) > 10 {
						outBeef[len(outBeef)-5] ^= 0xff
					}
					outputs = append(outputs, map[string]any{"beef": outBeef, "outputIndex": 0})
				}
			}
			_ = json.NewEncoder(rw).Encode(map[string]any{
				"type":    "output-list",
				"outputs": outputs,
			})
		}))
	}

	hubWithholding := makeHub(2, false)
	defer hubWithholding.Close()
	hubHealthy := makeHub(0, false)
	defer hubHealthy.Close()
	hubTampered := makeHub(0, true)
	defer hubTampered.Close()

	// 1. Reading ONLY from the withholding Hub MUST fail closed with ErrBlogsSyncGap!
	_, gapErr := FetchBlogsSyncBatchesMultiHost(ctx, BlogsSyncReadOpts{
		HTTPClient:  hubWithholding.Client(),
		Hosts:       []string{hubWithholding.URL},
		Stream:      stream,
		ProducerHex: pubHex,
		MaxBatches:  16,
	})
	if !errors.Is(gapErr, ErrBlogsSyncGap) {
		t.Fatalf("expected ErrBlogsSyncGap from withholding Hub, got %v", gapErr)
	}

	// 2. Reading from [hubWithholding, hubHealthy] automatically repairs seq 2 from hubHealthy and flags hubWithholding!
	rep, err := FetchBlogsSyncBatchesMultiHost(ctx, BlogsSyncReadOpts{
		HTTPClient:  hubHealthy.Client(),
		Hosts:       []string{hubWithholding.URL, hubHealthy.URL},
		Stream:      stream,
		ProducerHex: pubHex,
		MaxBatches:  16,
	})
	if err != nil {
		t.Fatalf("FetchBlogsSyncBatchesMultiHost repair failed: %v", err)
	}
	if len(rep.Batches) != 3 {
		t.Fatalf("expected 3 repaired batches, got %d", len(rep.Batches))
	}
	if len(rep.RepairedSeqs) != 1 || rep.RepairedSeqs[0] != 2 {
		t.Fatalf("expected seq 2 to be recorded as repaired, got %v", rep.RepairedSeqs)
	}
	if len(rep.WithholdingHosts) != 1 || rep.WithholdingHosts[0] != hubWithholding.URL {
		t.Fatalf("expected withholding host %s to be flagged, got %v", hubWithholding.URL, rep.WithholdingHosts)
	}

	// 3. RFC 6962 Interval 1 completeness check passes over repaired batches!
	anc, ordered, err := VerifyBlogsIntervalCompleteness(ctx, BlogsSyncReadOpts{
		HTTPClient:  hubHealthy.Client(),
		Hosts:       []string{hubWithholding.URL, hubHealthy.URL},
		Stream:      stream,
		ProducerHex: pubHex,
	}, 1, rep.Batches)
	if err != nil || anc == nil || len(ordered) != 3 {
		t.Fatalf("VerifyBlogsIntervalCompleteness failed: anc=%+v len=%d err=%v", anc, len(ordered), err)
	}

	// 4. Tampered anchor or missing batch without healthy sibling MUST fail closed!
	if _, _, err := VerifyBlogsIntervalCompleteness(ctx, BlogsSyncReadOpts{
		HTTPClient:  hubTampered.Client(),
		Hosts:       []string{hubTampered.URL},
		Stream:      stream,
		ProducerHex: pubHex,
	}, 1, rep.Batches); !errors.Is(err, ErrBlogsSyncCompleteness) {
		t.Fatalf("expected ErrBlogsSyncCompleteness for tampered anchor, got %v", err)
	}
	if _, _, err := VerifyBlogsIntervalCompleteness(ctx, BlogsSyncReadOpts{
		HTTPClient:  hubWithholding.Client(),
		Hosts:       []string{hubWithholding.URL},
		Stream:      stream,
		ProducerHex: pubHex,
	}, 1, rep.Batches[:1]); !errors.Is(err, ErrBlogsSyncGap) {
		t.Fatalf("expected ErrBlogsSyncGap when withholding Hub drops seq 2 during interval verify, got %v", err)
	}
}
