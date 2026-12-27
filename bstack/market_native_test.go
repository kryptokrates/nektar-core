package bstack

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/template/p2pkh"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/boxrec"
	"github.com/lightwebinc/bcommon/carrier"
	"github.com/lightwebinc/bcommon/payee"
)

type multiRootTracker struct {
	roots map[uint32]chainhash.Hash
}

func (t *multiRootTracker) IsValidRootForHeight(_ context.Context, root *chainhash.Hash, height uint32) (bool, error) {
	if root == nil {
		return false, nil
	}
	got, ok := t.roots[height]
	return ok && got == *root, nil
}

func (t *multiRootTracker) CurrentHeight(_ context.Context) (uint32, error) {
	return 850000, nil
}

func attachSyntheticMerkleProof(t *testing.T, tx *transaction.Transaction, height uint32) chainhash.Hash {
	t.Helper()
	txid := tx.TxID()
	sibling := chainhash.HashH([]byte("sibling-" + txid.String()))
	isTx := true
	mp := &transaction.MerklePath{
		BlockHeight: height,
		Path: [][]*transaction.PathElement{{
			{Offset: 0, Hash: txid, Txid: &isTx},
			{Offset: 1, Hash: &sibling},
		}},
	}
	tx.MerklePath = mp
	root, err := mp.ComputeRootHex(nil)
	if err != nil {
		t.Fatalf("ComputeRootHex: %v", err)
	}
	h, err := chainhash.NewHashFromHex(root)
	if err != nil {
		t.Fatalf("NewHashFromHex: %v", err)
	}
	return *h
}

func TestFragmentListingMetaRoundTripAndVaultGuard(t *testing.T) {
	// 1. Vault fragment or [!LOCK] / bsecret:// marker MUST fail closed.
	_, err := EncodeFragmentListingMeta(FragmentListingMeta{
		ProductKind: MarketProductMemoryPacket,
		Title:       "Safe fix",
		Space:       "nektar",
		Fragments: []ListedFragmentRef{{
			Seq:         7,
			Title:       "Contains > [!LOCK] secret",
			AccessLevel: 25,
		}},
	})
	if !errors.Is(err, ErrVaultFragmentForbidden) {
		t.Fatalf("expected ErrVaultFragmentForbidden for [!LOCK], got %v", err)
	}
	_, err = EncodeFragmentListingMeta(FragmentListingMeta{
		ProductKind: MarketProductMemoryPacket,
		Title:       "Vault level 80",
		Space:       "nektar",
		Fragments:   []ListedFragmentRef{{Seq: 9, Title: "API token", AccessLevel: 80}},
	})
	if !errors.Is(err, ErrVaultFragmentForbidden) {
		t.Fatalf("expected ErrVaultFragmentForbidden for level 80, got %v", err)
	}

	// 2. Clean fragment bundle round-trips inside OfferAd CBOR without custom splits key 115.
	rawMeta, err := EncodeFragmentListingMeta(FragmentListingMeta{
		ProductKind:      MarketProductMemoryPacket,
		Title:            "Windows SQLite WAL lock fix + 2 dead-ends",
		SellerHandle:     "nedzo@nektar.run",
		Space:            "nektar",
		SharedCount:      3,
		KeptPrivateCount: 1,
		BboxOffice:       "nektar_abcdefghij",
		Fragments: []ListedFragmentRef{
			{Seq: 42, Title: "Pass NEKTAR_NO_MEMORY=1 in isolated E2E", Kind: "fix", ProofBadge: "verify_pass", RefinesCount: 2},
			{Seq: 43, Title: "Do not disable WAL busy_timeout", Kind: "ruled_out", ProofBadge: "ruled_out"},
		},
	})
	if err != nil {
		t.Fatalf("EncodeFragmentListingMeta: %v", err)
	}
	priv, _ := ec.NewPrivateKey()
	pubHex := hex.EncodeToString(priv.PubKey().Compressed())
	offer := OfferAd{
		OfferID:       "offer-frag-42",
		WantID:        "open",
		Pub:           pubHex,
		BuyerPub:      "",
		Net:           "main",
		Domains:       []string{"golang"},
		PriceSats:     1500,
		Shard:         "nektar",
		Leaf:          "nektar#42",
		SaleOffer:     rawMeta,
		PayloadFormat: "nektar-memory-packet",
		Revision:      1,
		Exp:           time.Now().Add(24 * time.Hour).UnixMilli(),
	}
	cborBytes, err := offer.EncodeCanonicalCBOR()
	if err != nil {
		t.Fatalf("OfferAd.EncodeCanonicalCBOR: %v", err)
	}
	decOffer, err := decodeOfferCBOR(cborBytes)
	if err != nil {
		t.Fatalf("decodeOfferCBOR: %v", err)
	}
	gotMeta := DecodeFragmentListingMeta(decOffer)
	if len(gotMeta.Fragments) != 2 || gotMeta.Fragments[0].Ref != "nektar#42" || gotMeta.KeptPrivateCount != 1 {
		t.Fatalf("unexpected decoded meta: %+v", gotMeta)
	}
}

func TestNativeBboxPaidCarrierOpenInternalizeAndPayeeClaims(t *testing.T) {
	ctx := context.Background()
	buyerPriv, _ := ec.NewPrivateKey()
	sellerPriv, _ := ec.NewPrivateKey()
	buyerW, _ := sdkwallet.NewCompletedProtoWallet(buyerPriv)
	sellerW, _ := sdkwallet.NewCompletedProtoWallet(sellerPriv)
	buyerPubHex := hex.EncodeToString(buyerPriv.PubKey().Compressed())
	sellerPubHex := hex.EncodeToString(sellerPriv.PubKey().Compressed())
	office := "nektar_abcdefghij"

	roots := make(map[uint32]chainhash.Hash)

	// 1. Build mined carrier funding parent for buyer's bbox envelope carrier.
	fundLock, err := carrier.FundingLock(ctx, buyerW, Originator, boxrec.Params())
	if err != nil {
		t.Fatalf("FundingLock: %v", err)
	}
	cbUnlock := script.Script{0x51}
	cb1 := chainhash.HashH([]byte("carrier-fund-cb"))
	carrierFundTx := transaction.NewTransaction()
	carrierFundTx.AddInput(&transaction.TransactionInput{
		SourceTXID:       &cb1,
		SourceTxOutIndex: 0xffffffff,
		UnlockingScript:  &cbUnlock,
		SequenceNumber:   transaction.DefaultSequenceNumber,
	})
	carrierFundTx.AddOutput(&transaction.TransactionOutput{Satoshis: 1, LockingScript: fundLock})
	roots[800001] = attachSyntheticMerkleProof(t, carrierFundTx, 800001)

	// 2. Build mined coin + unbroadcast BRC-29 payment tx paying seller's derived BRC-29 key.
	coinPriv, _ := ec.NewPrivateKey()
	coinAddr, _ := script.NewAddressFromPublicKey(coinPriv.PubKey(), true)
	coinLock, _ := p2pkh.Lock(coinAddr)
	cb2 := chainhash.HashH([]byte("coin-fund-cb"))
	coinParent := transaction.NewTransaction()
	coinParent.AddInput(&transaction.TransactionInput{
		SourceTXID:       &cb2,
		SourceTxOutIndex: 0xffffffff,
		UnlockingScript:  &cbUnlock,
		SequenceNumber:   transaction.DefaultSequenceNumber,
	})
	coinParent.AddOutput(&transaction.TransactionOutput{Satoshis: 5000, LockingScript: coinLock})
	roots[800002] = attachSyntheticMerkleProof(t, coinParent, 800002)

	prefix := base64.StdEncoding.EncodeToString([]byte("nektar-order-42"))
	suffix := base64.StdEncoding.EncodeToString([]byte{0, 1})
	derivedRes, err := buyerW.GetPublicKey(ctx, sdkwallet.GetPublicKeyArgs{
		EncryptionArgs: sdkwallet.EncryptionArgs{
			ProtocolID:   boxrec.PaymentProtocol,
			KeyID:        prefix + " " + suffix,
			Counterparty: sdkwallet.Counterparty{Type: sdkwallet.CounterpartyTypeOther, Counterparty: sellerPriv.PubKey()},
		},
	}, Originator)
	if err != nil {
		t.Fatalf("derive BRC-29 payee key: %v", err)
	}
	payLock := script.NewFromBytes(boxrec.P2PKH(derivedRes.PublicKey))
	unlocker, _ := p2pkh.Unlock(coinPriv, nil)
	payTx := transaction.NewTransaction()
	_ = payTx.AddInputsFromUTXOs(&transaction.UTXO{
		TxID:                    coinParent.TxID(),
		Vout:                    0,
		LockingScript:           coinLock,
		Satoshis:                5000,
		UnlockingScriptTemplate: unlocker,
	})
	payTx.Inputs[0].SourceTransaction = coinParent
	payTx.AddOutput(&transaction.TransactionOutput{Satoshis: 1500, LockingScript: payLock})
	if err := payTx.Sign(); err != nil {
		t.Fatalf("sign BRC-29 payment tx: %v", err)
	}
	payBEEF, err := payTx.AtomicBEEF(false)
	if err != nil {
		t.Fatalf("payTx.AtomicBEEF: %v", err)
	}

	// 3. Seal paid order envelope & mint bbox carrier.
	nowUnix := uint64(1_760_000_000)
	aad := BboxAAD(office, buyerPubHex, sellerPubHex, "deal-42", "order")
	_, envCBOR, err := SealNativeBboxPaidEnvelope(ctx, buyerW, SealBboxPaidEnvelopeInput{
		Office:    office,
		Box:       "market",
		FromPub:   buyerPubHex,
		ToPub:     sellerPubHex,
		AAD:       aad,
		Plaintext: []byte(`{"offerId":"offer-frag-42"}`),
		Pay: &BboxPaymentSpec{
			AtomicBEEF:       payBEEF,
			DerivationPrefix: prefix,
			Outputs:          []boxrec.PaymentOutput{{OutputIndex: 0, DerivationSuffix: suffix, Satoshis: 1500}},
		},
		Created: nowUnix,
		Expires: nowUnix + boxrec.PaymentMinLife + 1800,
	})
	if err != nil {
		t.Fatalf("SealNativeBboxPaidEnvelope: %v", err)
	}
	carrierBEEF, _, err := MintNativeBboxCarrier(ctx, buyerW, envCBOR, carrierFundTx, 0)
	if err != nil {
		t.Fatalf("MintNativeBboxCarrier: %v", err)
	}

	// 4. Seller opens carrier via upstream bbox/reader.Verify + reader.Open + Internalize!
	tracker := &multiRootTracker{roots: roots}
	opened, err := OpenNativeBboxPaidCarrier(ctx, sellerW, OpenBboxPaidCarrierInput{
		CarrierBEEF:    carrierBEEF,
		Office:         office,
		ToPub:          sellerPubHex,
		ExpectedDealID: "deal-42",
		ExpectedKind:   "order",
		Headers:        tracker,
		Now:            time.Unix(int64(nowUnix+60), 0),
	})
	if err != nil {
		t.Fatalf("OpenNativeBboxPaidCarrier: %v", err)
	}
	if opened.PaidSats != 1500 || opened.InternalizeArgs == nil || len(opened.InternalizeArgs.Outputs) != 1 {
		t.Fatalf("unexpected opened paid carrier: %+v", opened)
	}

	// 5. Verify upstream bcommon/payee.Claims replay & double-spend input conflict guard.
	claims := payee.ClaimsOf(nil)
	if got := CheckPayeeClaim(claims, opened.PaymentTxID, opened.PaymentInputs); got != payee.Accepted {
		t.Fatalf("expected first claim Accepted, got %v", got)
	}
	if got := CheckPayeeClaim(claims, opened.PaymentTxID, opened.PaymentInputs); got != payee.Replayed {
		t.Fatalf("expected duplicate txid Replayed, got %v", got)
	}
	if got := CheckPayeeClaim(claims, strings.Repeat("f", 64), opened.PaymentInputs); got != payee.Conflict {
		t.Fatalf("expected double-spent input Conflict, got %v", got)
	}
}

func TestBountyRankPayoutsAndMultiHubReplicaDrift(t *testing.T) {
	// 1. Verify upstream bcommon/race rank payouts sum exactly to bounty total.
	commit := sha256.Sum256([]byte("want-sqlite-wal-fix"))
	payouts, prefix, suffixes := BountyRankPayouts(commit, 2500, 2)
	if len(payouts) != 2 || payouts[0]+payouts[1] != 2500 || payouts[0] <= payouts[1] || prefix == "" || len(suffixes) != 2 {
		t.Fatalf("unexpected race payouts: payouts=%v prefix=%q suffixes=%v", payouts, prefix, suffixes)
	}

	// 2. Verify multi-Hub ls_nektar replica discovery & missing-host detection.
	priv, _ := ec.NewPrivateKey()
	pubHex := hex.EncodeToString(priv.PubKey().Compressed())
	meta := FragmentListingMeta{
		ProductKind: MarketProductMemoryPacket,
		Title:       "SQLite busy timeout fix",
		Space:       "nektar",
		Fragments:   []ListedFragmentRef{{Seq: 12, Title: "Set _pragma=busy_timeout(5000)", Kind: "fix"}},
	}
	rawMeta, err := EncodeFragmentListingMeta(meta)
	if err != nil {
		t.Fatal(err)
	}
	offer := OfferAd{
		OfferID:   "offer-hub-sync-1",
		WantID:    "open",
		Pub:       pubHex,
		Net:       "main",
		Domains:   []string{"ops"},
		PriceSats: 500,
		Shard:     "nektar",
		Leaf:      DeriveListingLeafHex(meta, rawMeta),
		SaleOffer: rawMeta,
		Revision:  1,
		Exp:       time.Now().Add(time.Hour).UnixMilli(),
	}
	sig, err := SignArtifact(priv, offer)
	if err != nil {
		t.Fatal(err)
	}
	mp, err := NewOfferPayload(SignedOffer{Offer: offer, Sig: sig})
	if err != nil {
		t.Fatal(err)
	}
	recordBytes, err := EncodePayload(mp)
	if err != nil {
		t.Fatal(err)
	}
	w, _ := sdkwallet.NewCompletedProtoWallet(priv)
	fundLock, _ := carrier.FundingLock(context.Background(), w, Originator, MarketCarrierParams)
	fundTx := transaction.NewTransaction()
	cbHash := chainhash.HashH([]byte("market-fund-cb"))
	cbUnlock := script.Script{0x51}
	fundTx.AddInput(&transaction.TransactionInput{
		SourceTXID:       &cbHash,
		SourceTxOutIndex: 0xffffffff,
		UnlockingScript:  &cbUnlock,
		SequenceNumber:   transaction.DefaultSequenceNumber,
	})
	fundTx.AddOutput(&transaction.TransactionOutput{Satoshis: 1, LockingScript: fundLock})
	_ = attachSyntheticMerkleProof(t, fundTx, 810000)
	carrierTx, err := carrier.Mint(context.Background(), w, Originator, MarketCarrierParams, recordBytes, fundTx, 0)
	if err != nil {
		t.Fatalf("carrier.Mint: %v", err)
	}
	carrierTx.Inputs[0].SourceTransaction = fundTx
	beef, err := carrierTx.AtomicBEEF(false)
	if err != nil {
		t.Fatal(err)
	}

	hubA := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(rw).Encode(map[string]any{
			"type":    "output-list",
			"outputs": []map[string]any{{"beef": base64.StdEncoding.EncodeToString(beef), "outputIndex": 0}},
		})
	}))
	defer hubA.Close()
	hubB := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(rw).Encode(map[string]any{"type": "output-list", "outputs": []any{}})
	}))
	defer hubB.Close()

	rep, err := QueryMarketListingReplicas(context.Background(), []string{hubA.URL, hubB.URL}, "main", MarketQuery{Kind: KindOffer}, hubA.Client())
	if err != nil {
		t.Fatalf("QueryMarketListingReplicas: %v", err)
	}
	if len(rep.Offers) != 1 || rep.AllAgree {
		t.Fatalf("expected 1 offer and AllAgree=false when hubB lacks replica, got %+v", rep)
	}
	if len(rep.OfferHubs["offer-hub-sync-1"]) != 1 || len(rep.OfferMissing["offer-hub-sync-1"]) != 1 {
		t.Fatalf("expected OfferHubs=[hubA] and OfferMissing=[hubB], got hubs=%v missing=%v", rep.OfferHubs, rep.OfferMissing)
	}
}
