package contracts

import (
	"bytes"
	"context"
	"encoding/hex"
	"testing"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/transaction"
	sighash "github.com/bsv-blockchain/go-sdk/transaction/sighash"

	"github.com/kryptokrates/nektar-core/core"

	"github.com/kryptokrates/nektar-core/merkle"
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
	mmr, _ := merkle.NewMMR([][]byte{r0})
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
