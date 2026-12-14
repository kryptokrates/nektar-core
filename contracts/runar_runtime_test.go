package contracts

import (
	"bytes"
	"context"
	"encoding/hex"
	"testing"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/transaction"
	sighash "github.com/bsv-blockchain/go-sdk/transaction/sighash"

	"github.com/kryptokrates/nektar-core/core"
)

func privKeySigner(keys ...*ec.PrivateKey) CovenantSighashSigner {
	return func(_ context.Context, targetPKH []byte, sighash32 []byte) ([]byte, []byte, error) {
		for _, k := range keys {
			comp := k.PubKey().Compressed()
			if bytes.Equal(core.Hash160(comp), targetPKH) {
				sig, err := SignDigestLowS(k, sighash32, sighash.AllForkID)
				return sig, comp, err
			}
		}
		// Fallback to first key for adversarial wrong-key tests.
		k := keys[0]
		sig, err := SignDigestLowS(k, sighash32, sighash.AllForkID)
		return sig, k.PubKey().Compressed(), err
	}
}

// TestNektarAnchorChronicleVM executes real post-Chronicle Bitcoin Script VM verification
// across genesis -> Append(batch 1) -> Append(batch 2) -> Rotate(newOwner) -> Append(batch 3),
// plus adversarial negative tests (wrong signer, forged R', skipped n, old owner after Rotate).
func TestNektarAnchorChronicleVM(t *testing.T) {
	ctx := context.Background()
	owner1, _ := ec.NewPrivateKey()
	owner2, _ := ec.NewPrivateKey()
	attacker, _ := ec.NewPrivateKey()
	fuelKey, _ := ec.NewPrivateKey()

	pub1 := owner1.PubKey().Compressed()
	pkh1 := core.Hash160(pub1)
	pkh2 := core.Hash160(owner2.PubKey().Compressed())
	changePKH := core.Hash160(fuelKey.PubKey().Compressed())
	changeLock, _ := P2PKHLockingScript(changePKH)

	// Genesis anchor (n=0) with consensus-enforced StateHash Q_0 and MMR root.
	r0 := core.SHA256([]byte("batch-0-root"))
	rp0 := core.ChainRp(core.Zero32Bytes(), r0, 3)
	mmr, _ := core.NewMMR([][]byte{r0})
	meta0 := core.ComputeBatchMetaHash(core.SHA256([]byte("tree-0")), core.SHA256([]byte("pol-0")), core.SHA256([]byte("ont-0")))
	q0 := core.ChainStateQ(core.Zero32Bytes(), r0, meta0, mmr.Root())
	st0 := AnchorState{
		Shard:     core.ShardIDFromPubkey(pub1),
		OwnerPub:  hex.EncodeToString(pub1),
		OwnerPKH:  pkh1,
		N:         0,
		Size:      3,
		R:         r0,
		Rp:        rp0,
		StateHash: q0,
		MmrRoot:   mmr.Root(),
		Tag:       core.TagRPrime,
		Metanet:   true,
	}
	lock0, err := EncodeAnchorLockingScript(st0)
	if err != nil {
		t.Fatalf("EncodeAnchorLockingScript(0): %v", err)
	}
	if !IsSpendableNektarAnchorScript(*lock0) {
		t.Fatal("expected newly encoded NektarAnchor to be spendable")
	}
	tx0 := transaction.NewTransaction()
	tx0.AddOutput(&transaction.TransactionOutput{Satoshis: 1, LockingScript: lock0})

	// Helper building an anchor spend tx (Input 0 = prevAnchor:0, Input 1 = dummy fuel UTXO, Output 0 = nextAnchor, Output 1 = change).
	fuelTx := transaction.NewTransaction()
	fuelTx.AddOutput(&transaction.TransactionOutput{Satoshis: 100_000, LockingScript: changeLock})

	buildAppend := func(prevTx *transaction.Transaction, prevSt AnchorState, newR []byte, newSize uint64, batchMeta, newMmrRoot []byte, signerKey *ec.PrivateKey) (*transaction.Transaction, AnchorState, error) {
		nextSt, err := NextAnchorState(prevSt, newR, newSize, batchMeta, newMmrRoot)
		if err != nil {
			return nil, AnchorState{}, err
		}
		nextLock, err := EncodeAnchorLockingScript(nextSt)
		if err != nil {
			return nil, AnchorState{}, err
		}
		tx := transaction.NewTransaction()
		tx.AddInput(&transaction.TransactionInput{
			SourceTXID:        prevTx.TxID(),
			SourceTxOutIndex:  0,
			SourceTransaction: prevTx,
			SequenceNumber:    0xffffffff,
		})
		tx.AddInput(&transaction.TransactionInput{
			SourceTXID:        fuelTx.TxID(),
			SourceTxOutIndex:  0,
			SourceTransaction: fuelTx,
			SequenceNumber:    0xffffffff,
		})
		tx.AddOutput(&transaction.TransactionOutput{Satoshis: 1, LockingScript: nextLock})
		tx.AddOutput(&transaction.TransactionOutput{Satoshis: 99_000, LockingScript: changeLock})
		unlock, err := BuildAnchorAppendUnlock(ctx, tx, 0, prevTx.Outputs[0], newR, newSize, batchMeta, newMmrRoot, changePKH, 99_000, privKeySigner(signerKey))
		if err != nil {
			return nil, AnchorState{}, err
		}
		tx.Inputs[0].UnlockingScript = unlock
		return tx, nextSt, VerifyAnchorUTXOLineage(prevTx, tx)
	}

	// 1. Append batch 0 -> batch 1 under real Chronicle Script VM!
	r1 := core.SHA256([]byte("batch-1-root"))
	_, _ = mmr.Append(r1)
	meta1 := core.ComputeBatchMetaHash(core.SHA256([]byte("tree-1")), core.SHA256([]byte("pol-0")), core.SHA256([]byte("ont-0")))
	tx1, st1, err := buildAppend(tx0, st0, r1, 5, meta1, mmr.Root(), owner1)
	if err != nil {
		t.Fatalf("NektarAnchor.Append (0->1) failed Chronicle VM: %v", err)
	}

	// 2. Append batch 1 -> batch 2!
	r2 := core.SHA256([]byte("batch-2-root"))
	_, _ = mmr.Append(r2)
	meta2 := core.ComputeBatchMetaHash(core.SHA256([]byte("tree-2")), core.SHA256([]byte("pol-1")), core.SHA256([]byte("ont-1")))
	tx2, st2, err := buildAppend(tx1, st1, r2, 7, meta2, mmr.Root(), owner1)
	if err != nil {
		t.Fatalf("NektarAnchor.Append (1->2) failed Chronicle VM: %v", err)
	}

	// 3. Adversarial negative: forged R' in Output 0 MUST be rejected by Chronicle Script VM!
	{
		rBad := core.SHA256([]byte("batch-3-root"))
		metaBad := core.ComputeBatchMetaHash(core.Zero32Bytes(), core.Zero32Bytes(), core.Zero32Bytes())
		badMmr := core.SHA256([]byte("mmr-bad"))
		badSt, _ := NextAnchorState(st2, rBad, 2, metaBad, badMmr)
		badSt.Rp = core.SHA256([]byte("forged-rp"))
		badLock, _ := EncodeAnchorLockingScript(badSt)
		badTx := transaction.NewTransaction()
		badTx.AddInput(&transaction.TransactionInput{SourceTXID: tx2.TxID(), SourceTxOutIndex: 0, SourceTransaction: tx2, SequenceNumber: 0xffffffff})
		badTx.AddOutput(&transaction.TransactionOutput{Satoshis: 1, LockingScript: badLock})
		badTx.AddOutput(&transaction.TransactionOutput{Satoshis: 99_000, LockingScript: changeLock})
		unlock, err := BuildAnchorAppendUnlock(ctx, badTx, 0, tx2.Outputs[0], rBad, 2, metaBad, badMmr, changePKH, 99_000, privKeySigner(owner1))
		if err != nil {
			t.Fatalf("unlock build: %v", err)
		}
		badTx.Inputs[0].UnlockingScript = unlock
		if vmErr := VerifyInputScriptChronicle(badTx, 0, tx2.Outputs[0]); vmErr == nil {
			t.Fatal("CRITICAL: Chronicle Script VM accepted forged R' on NektarAnchor.Append!")
		}
	}

	// 3b. Adversarial negative: forged StateHash Q_n in Output 0 MUST be rejected by Chronicle Script VM!
	{
		rBad := core.SHA256([]byte("batch-3-state-bad"))
		metaBad := core.ComputeBatchMetaHash(core.Zero32Bytes(), core.Zero32Bytes(), core.Zero32Bytes())
		mmrBad := core.SHA256([]byte("mmr-state-bad"))
		badSt, _ := NextAnchorState(st2, rBad, 2, metaBad, mmrBad)
		badSt.StateHash = core.SHA256([]byte("forged-state-q"))
		badLock, _ := EncodeAnchorLockingScript(badSt)
		badTx := transaction.NewTransaction()
		badTx.AddInput(&transaction.TransactionInput{SourceTXID: tx2.TxID(), SourceTxOutIndex: 0, SourceTransaction: tx2, SequenceNumber: 0xffffffff})
		badTx.AddOutput(&transaction.TransactionOutput{Satoshis: 1, LockingScript: badLock})
		unlock, err := BuildAnchorAppendUnlock(ctx, badTx, 0, tx2.Outputs[0], rBad, 2, metaBad, mmrBad, make([]byte, 20), 0, privKeySigner(owner1))
		if err != nil {
			t.Fatalf("unlock build: %v", err)
		}
		badTx.Inputs[0].UnlockingScript = unlock
		if vmErr := VerifyInputScriptChronicle(badTx, 0, tx2.Outputs[0]); vmErr == nil {
			t.Fatal("CRITICAL: Chronicle Script VM accepted forged StateHash Q_n on NektarAnchor.Append!")
		}
	}

	// 4. Adversarial negative: skipped n (n=4 instead of 3) MUST be rejected by Chronicle Script VM!
	{
		rSkip := core.SHA256([]byte("batch-skip"))
		metaSkip := core.ComputeBatchMetaHash(core.Zero32Bytes(), core.Zero32Bytes(), core.Zero32Bytes())
		mmrSkip := core.SHA256([]byte("mmr-skip"))
		badSt, _ := NextAnchorState(st2, rSkip, 2, metaSkip, mmrSkip)
		badSt.N = 4
		badLock, _ := EncodeAnchorLockingScript(badSt)
		badTx := transaction.NewTransaction()
		badTx.AddInput(&transaction.TransactionInput{SourceTXID: tx2.TxID(), SourceTxOutIndex: 0, SourceTransaction: tx2, SequenceNumber: 0xffffffff})
		badTx.AddOutput(&transaction.TransactionOutput{Satoshis: 1, LockingScript: badLock})
		unlock, err := BuildAnchorAppendUnlock(ctx, badTx, 0, tx2.Outputs[0], rSkip, 2, metaSkip, mmrSkip, make([]byte, 20), 0, privKeySigner(owner1))
		if err != nil {
			t.Fatalf("unlock build: %v", err)
		}
		badTx.Inputs[0].UnlockingScript = unlock
		if vmErr := VerifyInputScriptChronicle(badTx, 0, tx2.Outputs[0]); vmErr == nil {
			t.Fatal("CRITICAL: Chronicle Script VM accepted skipped batch number n=4 on NektarAnchor.Append!")
		}
	}

	// 5. Adversarial negative: wrong key signing NektarAnchor.Append MUST be rejected by Chronicle Script VM!
	{
		rAtk := core.SHA256([]byte("attacker-root"))
		metaAtk := core.ComputeBatchMetaHash(core.Zero32Bytes(), core.Zero32Bytes(), core.Zero32Bytes())
		mmrAtk := core.SHA256([]byte("mmr-atk"))
		nextSt, _ := NextAnchorState(st2, rAtk, 1, metaAtk, mmrAtk)
		nextLock, _ := EncodeAnchorLockingScript(nextSt)
		badTx := transaction.NewTransaction()
		badTx.AddInput(&transaction.TransactionInput{SourceTXID: tx2.TxID(), SourceTxOutIndex: 0, SourceTransaction: tx2, SequenceNumber: 0xffffffff})
		badTx.AddOutput(&transaction.TransactionOutput{Satoshis: 1, LockingScript: nextLock})
		art, _ := LoadFullArtifact("NektarAnchor")
		codePart, _ := loadPatchedAnchorCode()
		prevScript := []byte(*tx2.Outputs[0].LockingScript)
		pre, _ := ComputeOpPushTxPreimage(badTx, 0, prevScript, 1, ResolveMethodCodeSepOffset(art, prevScript, 0), sighash.AllForkID)
		badSig, _ := SignDigestLowS(attacker, core.DSHA256(pre), sighash.AllForkID)
		unlock, _ := BuildMethodUnlockingScript(art, "append", codePart, []any{badSig, attacker.PubKey().Compressed(), rAtk, uint64(1), metaAtk, mmrAtk, make([]byte, 20), uint64(0), pre})
		badTx.Inputs[0].UnlockingScript = unlock
		if vmErr := VerifyInputScriptChronicle(badTx, 0, tx2.Outputs[0]); vmErr == nil {
			t.Fatal("CRITICAL: Chronicle Script VM accepted attacker signature on NektarAnchor.Append!")
		}
	}

	// 6. Rotate ownership owner1 -> owner2 under real Chronicle Script VM!
	rotSt, err := RotatedAnchorState(st2, pkh2)
	if err != nil {
		t.Fatalf("RotatedAnchorState: %v", err)
	}
	rotLock, err := EncodeAnchorLockingScript(rotSt)
	if err != nil {
		t.Fatalf("EncodeAnchorLockingScript(rot): %v", err)
	}
	rotTx := transaction.NewTransaction()
	rotTx.AddInput(&transaction.TransactionInput{SourceTXID: tx2.TxID(), SourceTxOutIndex: 0, SourceTransaction: tx2, SequenceNumber: 0xffffffff})
	rotTx.AddOutput(&transaction.TransactionOutput{Satoshis: 1, LockingScript: rotLock})
	rotTx.AddOutput(&transaction.TransactionOutput{Satoshis: 99_000, LockingScript: changeLock})
	rotUnlock, err := BuildAnchorRotateUnlock(ctx, rotTx, 0, tx2.Outputs[0], pkh2, changePKH, 99_000, privKeySigner(owner1))
	if err != nil {
		t.Fatalf("BuildAnchorRotateUnlock: %v", err)
	}
	rotTx.Inputs[0].UnlockingScript = rotUnlock
	if err := VerifyAnchorUTXOLineage(tx2, rotTx); err != nil {
		t.Fatalf("NektarAnchor.Rotate failed Chronicle VM: %v", err)
	}

	// 7. Old owner1 MUST be rejected after Rotate; new owner2 MUST succeed!
	r3 := core.SHA256([]byte("batch-3-after-rotate"))
	_, _ = mmr.Append(r3)
	meta3 := core.ComputeBatchMetaHash(core.SHA256([]byte("tree-3")), core.SHA256([]byte("pol-1")), core.SHA256([]byte("ont-1")))
	if _, _, err := buildAppend(rotTx, rotSt, r3, 9, meta3, mmr.Root(), owner1); err == nil {
		t.Fatal("expected old owner1 to fail after NektarAnchor.Rotate")
	}
	if _, _, err := buildAppend(rotTx, rotSt, r3, 9, meta3, mmr.Root(), owner2); err != nil {
		t.Fatalf("new owner2 Append after Rotate failed Chronicle VM: %v", err)
	}
}

// TestDisclosureSaleEscrowChronicleVM tests real BSV Chronicle Script VM execution of
// DisclosureSale.Buy(k), on-chain key extraction + BRC-369 decryption, DisclosureSale.Refund(),
// and all adversarial attack vectors (wrong key, underpay, premature refund, F-02 nSequence bypass, F-02 domain spoof).
func TestDisclosureSaleEscrowChronicleVM(t *testing.T) {
	ctx := context.Background()
	seller, _ := ec.NewPrivateKey()
	buyer, _ := ec.NewPrivateKey()
	attacker, _ := ec.NewPrivateKey()

	sellerPKH := core.Hash160(seller.PubKey().Compressed())
	buyerPKH := core.Hash160(buyer.PubKey().Compressed())

	plaintext := []byte("Verifiable L1 trustless atomic disclosure payload")
	leafHex := hex.EncodeToString(core.SHA256([]byte("leaf-escrow-1")))
	expUnix := uint64(time.Now().Add(time.Hour).Unix())
	offer, err := CreateKeyedSaleOffer(seller, plaintext, 2500, 120, 500, expUnix, hex.EncodeToString(buyer.PubKey().Compressed()), leafHex, false)
	if err != nil {
		t.Fatalf("CreateKeyedSaleOffer: %v", err)
	}
	hWrapped, _ := hex.DecodeString(offer.Config.HWrapped)
	params := DisclosureSaleParams{
		SellerPKH:    sellerPKH,
		Price:        2500,
		HWrapped:     hWrapped,
		RefundAfter:  120, // block height 120
		MaxFee:       500,
		DepositorPKH: buyerPKH,
	}

	escrowLock, err := EncodeDisclosureSaleLockingScript(params)
	if err != nil {
		t.Fatalf("EncodeDisclosureSaleLockingScript: %v", err)
	}
	escrowTx := transaction.NewTransaction()
	escrowTx.AddOutput(&transaction.TransactionOutput{
		Satoshis:      params.RequiredEscrowSatoshis() + 200, // 2500 + 500 + 1 + 200 = 3201 sats
		LockingScript: escrowLock,
	})

	// 1. Positive: Seller calls Buy(k) -> passes Chronicle VM -> Buyer extracts k directly from Buy tx!
	k := offer.ContentKey()
	buyTx, err := BuildDisclosureSaleBuyTx(escrowTx, 0, params, k[:], 300)
	if err != nil {
		t.Fatalf("BuildDisclosureSaleBuyTx failed Chronicle VM: %v", err)
	}
	extractedKey, err := ExtractRevealedKeyFromBuyTx(buyTx, 0, offer.Config.HWrapped)
	if err != nil {
		t.Fatalf("ExtractRevealedKeyFromBuyTx: %v", err)
	}
	decrypted, err := ClaimKeyedSale(offer, extractedKey)
	if err != nil {
		t.Fatalf("ClaimKeyedSale with on-chain extracted key: %v", err)
	}
	if !bytes.Equal(decrypted, plaintext) {
		t.Fatalf("decrypted mismatch: got %q want %q", decrypted, plaintext)
	}

	// 2. Adversarial negative: wrong BRC-369 content key MUST fail Chronicle Script VM!
	{
		art, _ := LoadFullArtifact("DisclosureSale")
		prevOut := escrowTx.Outputs[0]
		sellerLock, _ := P2PKHLockingScript(sellerPKH)
		buyerLock, _ := P2PKHLockingScript(buyerPKH)
		badTx := transaction.NewTransaction()
		badTx.AddInput(&transaction.TransactionInput{SourceTXID: escrowTx.TxID(), SourceTxOutIndex: 0, SourceTransaction: escrowTx, SequenceNumber: 0xffffffff})
		badTx.AddOutput(&transaction.TransactionOutput{Satoshis: params.Price, LockingScript: sellerLock})
		badTx.AddOutput(&transaction.TransactionOutput{Satoshis: prevOut.Satoshis - params.Price - 300, LockingScript: buyerLock})
		prevScript := []byte(*prevOut.LockingScript)
		pre, _ := ComputeOpPushTxPreimage(badTx, 0, prevScript, prevOut.Satoshis, ResolveMethodCodeSepOffset(art, prevScript, 0), sighash.AllForkID)
		wrongK := core.SHA256([]byte("fake-key"))
		unlock, _ := BuildMethodUnlockingScript(art, "buy", nil, []any{wrongK, prevOut.Satoshis - params.Price - 300, pre})
		badTx.Inputs[0].UnlockingScript = unlock
		if vmErr := VerifyInputScriptChronicle(badTx, 0, prevOut); vmErr == nil {
			t.Fatal("CRITICAL: Chronicle Script VM accepted wrong BRC-369 key on DisclosureSale.Buy!")
		}
	}

	// 3. Positive: Buyer calls Refund() at blockHeight == 120 with nSequence == 0xfffffffe!
	refundTx, err := BuildDisclosureSaleRefundTx(ctx, escrowTx, 0, params, 120, 300, privKeySigner(buyer))
	if err != nil {
		t.Fatalf("BuildDisclosureSaleRefundTx failed Chronicle VM: %v", err)
	}
	if refundTx.Outputs[0].Satoshis != escrowTx.Outputs[0].Satoshis-300 {
		t.Fatalf("unexpected refund sats: %d", refundTx.Outputs[0].Satoshis)
	}

	// 4. Adversarial F-02 negative: premature locktime (119 < 120), SEQUENCE_FINAL (0xffffffff),
	//    timestamp locktime domain spoof (500000001), and wrong depositor key MUST ALL fail Chronicle Script VM!
	art, _ := LoadFullArtifact("DisclosureSale")
	prevOut := escrowTx.Outputs[0]
	prevScript := []byte(*prevOut.LockingScript)
	buyerLock, _ := P2PKHLockingScript(buyerPKH)

	runBadRefund := func(name string, lt uint32, seq uint32, key *ec.PrivateKey) {
		t.Helper()
		badTx := transaction.NewTransaction()
		badTx.LockTime = lt
		badTx.AddInput(&transaction.TransactionInput{SourceTXID: escrowTx.TxID(), SourceTxOutIndex: 0, SourceTransaction: escrowTx, SequenceNumber: seq})
		chg := prevOut.Satoshis - 300
		badTx.AddOutput(&transaction.TransactionOutput{Satoshis: chg, LockingScript: buyerLock})
		pre, _ := ComputeOpPushTxPreimage(badTx, 0, prevScript, prevOut.Satoshis, ResolveMethodCodeSepOffset(art, prevScript, 1), sighash.AllForkID)
		sig, _ := SignDigestLowS(key, core.DSHA256(pre), sighash.AllForkID)
		unlock, _ := BuildMethodUnlockingScript(art, "refund", nil, []any{sig, key.PubKey().Compressed(), chg, pre})
		badTx.Inputs[0].UnlockingScript = unlock
		if vmErr := VerifyInputScriptChronicle(badTx, 0, prevOut); vmErr == nil {
			t.Fatalf("CRITICAL: Chronicle Script VM accepted adversarial Refund (%s)!", name)
		}
	}
	runBadRefund("premature locktime 119 < 120", 119, 0xfffffffe, buyer)
	runBadRefund("F-02 SEQUENCE_FINAL 0xffffffff", 120, 0xffffffff, buyer)
	runBadRefund("F-02 timestamp domain 500000001 on block-height escrow", 500000001, 0xfffffffe, buyer)
	runBadRefund("attacker key", 120, 0xfffffffe, attacker)
}
