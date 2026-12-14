package contracts

import (
	"context"
	"crypto/rand"
	"testing"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	sighash "github.com/bsv-blockchain/go-sdk/transaction/sighash"

	"github.com/kryptokrates/nektar-core/core"
)

func makeTestKeyAndSigner(t *testing.T) ([]byte, CovenantSighashSigner) {
	t.Helper()
	priv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatalf("NewPrivateKey: %v", err)
	}
	pub := priv.PubKey().Compressed()
	pkh := core.Hash160(pub)
	signer := func(_ context.Context, _ []byte, digest []byte) ([]byte, []byte, error) {
		sig, sErr := SignDigestLowS(priv, digest, sighash.AllForkID)
		if sErr != nil {
			return nil, nil, sErr
		}
		return sig, pub, nil
	}
	return pkh, signer
}

func makeFakeRelayFundingTx(t *testing.T, outputs ...*transaction.TransactionOutput) *transaction.Transaction {
	t.Helper()
	tx := transaction.NewTransaction()
	var dummy [32]byte
	_, _ = rand.Read(dummy[:])
	srcHash, _ := chainhash.NewHash(dummy[:])
	empty := script.Script{0x51}
	tx.AddInput(&transaction.TransactionInput{
		SourceTXID:       srcHash,
		SourceTxOutIndex: 0,
		UnlockingScript:  &empty,
		SequenceNumber:   0xffffffff,
	})
	for _, o := range outputs {
		tx.AddOutput(o)
	}
	return tx
}

func TestRelayBountyRoundTripClaimBatchAndRefund(t *testing.T) {
	ctx := context.Background()
	senderPKH, senderSigner := makeTestKeyAndSigner(t)
	hub1PKH, hub1Signer := makeTestKeyAndSigner(t)
	hub2PKH, hub2Signer := makeTestKeyAndSigner(t)
	hub3PKH, hub3Signer := makeTestKeyAndSigner(t)

	var envCommit1, secret1, envCommit2, secret2 [32]byte
	_, _ = rand.Read(envCommit1[:])
	_, _ = rand.Read(secret1[:])
	_, _ = rand.Read(envCommit2[:])
	_, _ = rand.Read(secret2[:])

	delivCommit1 := RelayDeliveryCommitment(envCommit1, secret1)
	delivCommit2 := RelayDeliveryCommitment(envCommit2, secret2)

	p1Hub1 := RelayBountyParams{
		HopPKH:         hub1PKH,
		DepositorPKH:   senderPKH,
		EnvelopeCommit: envCommit1,
		DeliveryCommit: delivCommit1,
		RefundAfter:    150,
	}
	p1Hub2 := RelayBountyParams{
		HopPKH:         hub2PKH,
		DepositorPKH:   senderPKH,
		EnvelopeCommit: envCommit1,
		DeliveryCommit: delivCommit1,
		RefundAfter:    150,
	}
	p2Hub1 := RelayBountyParams{
		HopPKH:         hub1PKH,
		DepositorPKH:   senderPKH,
		EnvelopeCommit: envCommit2,
		DeliveryCommit: delivCommit2,
		RefundAfter:    150,
	}

	lock1H1, err := EncodeRelayBountyLockingScript(p1Hub1)
	if err != nil {
		t.Fatalf("EncodeRelayBountyLockingScript(p1Hub1): %v", err)
	}
	lock1H2, err := EncodeRelayBountyLockingScript(p1Hub2)
	if err != nil {
		t.Fatalf("EncodeRelayBountyLockingScript(p1Hub2): %v", err)
	}
	lock2H1, err := EncodeRelayBountyLockingScript(p2Hub1)
	if err != nil {
		t.Fatalf("EncodeRelayBountyLockingScript(p2Hub1): %v", err)
	}

	// 1. ParseRelayBountyLockingScript round-trip verification.
	parsed, err := ParseRelayBountyLockingScript(*lock1H1)
	if err != nil {
		t.Fatalf("ParseRelayBountyLockingScript: %v", err)
	}
	if !core.EqualBytes(parsed.HopPKH, hub1PKH) ||
		!core.EqualBytes(parsed.DepositorPKH, senderPKH) ||
		parsed.EnvelopeCommit != envCommit1 ||
		parsed.DeliveryCommit != delivCommit1 ||
		parsed.RefundAfter != 150 {
		t.Fatalf("parsed params mismatch: %+v", parsed)
	}

	fundTx1 := makeFakeRelayFundingTx(t,
		&transaction.TransactionOutput{Satoshis: 10, LockingScript: lock1H1},
		&transaction.TransactionOutput{Satoshis: 10, LockingScript: lock1H2},
	)
	fundTx2 := makeFakeRelayFundingTx(t,
		&transaction.TransactionOutput{Satoshis: 15, LockingScript: lock2H1},
	)

	// 2. Single-hop Claim by Hub 2 on its own vout 1 succeeds under Chronicle VM.
	claimH2, err := BuildRelayBountyClaimTx(ctx, []RelayBountyClaimInput{
		{BountyTx: fundTx1, BountyVout: 1, Params: p1Hub2, DeliverySecret: secret1, Signer: hub2Signer},
	}, hub2PKH, 1)
	if err != nil {
		t.Fatalf("Hub 2 Claim failed: %v", err)
	}
	if claimH2.Outputs[0].Satoshis != 9 {
		t.Fatalf("expected 9 sats payout, got %d", claimH2.Outputs[0].Satoshis)
	}

	// 3. Batch Claim: Hub 1 sweeps TWO matured relay bounties across two different carriers in ONE transaction!
	batchClaimH1, err := BuildRelayBountyClaimTx(ctx, []RelayBountyClaimInput{
		{BountyTx: fundTx1, BountyVout: 0, Params: p1Hub1, DeliverySecret: secret1, Signer: hub1Signer},
		{BountyTx: fundTx2, BountyVout: 0, Params: p2Hub1, DeliverySecret: secret2, Signer: hub1Signer},
	}, hub1PKH, 2)
	if err != nil {
		t.Fatalf("Hub 1 batch Claim failed: %v", err)
	}
	if batchClaimH1.Outputs[0].Satoshis != 23 {
		t.Fatalf("expected 23 sats batch payout, got %d", batchClaimH1.Outputs[0].Satoshis)
	}

	// 4. Adversarial checks:
	// 4a. Wrong secret fails closed.
	var wrongSecret [32]byte
	_, _ = rand.Read(wrongSecret[:])
	if _, err := BuildRelayBountyClaimTx(ctx, []RelayBountyClaimInput{
		{BountyTx: fundTx1, BountyVout: 0, Params: p1Hub1, DeliverySecret: wrongSecret, Signer: hub1Signer},
	}, hub1PKH, 1); err == nil {
		t.Fatal("expected Claim with wrong deliverySecret to fail")
	}
	// 4b. Hub 3 attempting to steal Hub 1's slot even after learning secret1 fails closed!
	if _, err := BuildRelayBountyClaimTx(ctx, []RelayBountyClaimInput{
		{BountyTx: fundTx1, BountyVout: 0, Params: p1Hub1, DeliverySecret: secret1, Signer: hub3Signer},
	}, hub3PKH, 1); err == nil {
		t.Fatal("expected Hub 3 stealing Hub 1's slot to fail")
	}
	// Forged unlocking script directly against Chronicle VM with Hub 3's pubkey/sig must fail OP_EQUALVERIFY!
	art, _ := LoadFullArtifact("NektarRelayBounty")
	forgedTx := transaction.NewTransaction()
	forgedTx.AddInput(&transaction.TransactionInput{
		SourceTXID:        fundTx1.TxID(),
		SourceTxOutIndex:  0,
		SourceTransaction: fundTx1,
		SequenceNumber:    0xffffffff,
	})
	h3Lock, _ := P2PKHLockingScript(hub3PKH)
	forgedTx.AddOutput(&transaction.TransactionOutput{Satoshis: 9, LockingScript: h3Lock})
	preimg, _ := ComputeOpPushTxPreimage(forgedTx, 0, *fundTx1.Outputs[0].LockingScript, 10, -1, sighash.AllForkID)
	h3Sig, h3Pub, _ := hub3Signer(ctx, hub3PKH, core.DSHA256(preimg))
	forgedUnlock, _ := BuildMethodUnlockingScript(art, "claim", nil, []any{h3Sig, h3Pub, secret1[:]})
	forgedTx.Inputs[0].UnlockingScript = forgedUnlock
	if err := VerifyInputScriptChronicle(forgedTx, 0, fundTx1.Outputs[0]); err == nil {
		t.Fatal("CRITICAL: Chronicle VM accepted forged Hub 3 signature on Hub 1 relay bounty slot!")
	}

	// 5. Batch Refund by Sender after RefundAfter (block height 150) succeeds under Chronicle VM;
	// premature Refund (height 149) and Sequence=0xffffffff both fail closed!
	if _, err := BuildRelayBountyRefundTx(ctx, []RelayBountyRefundInput{
		{BountyTx: fundTx1, BountyVout: 0, Params: p1Hub1},
	}, 149, 1, senderSigner); err == nil {
		t.Fatal("expected premature Refund before RefundAfter=150 to fail")
	}

	refundTx, err := BuildRelayBountyRefundTx(ctx, []RelayBountyRefundInput{
		{BountyTx: fundTx1, BountyVout: 0, Params: p1Hub1},
		{BountyTx: fundTx1, BountyVout: 1, Params: p1Hub2},
	}, 150, 2, senderSigner)
	if err != nil {
		t.Fatalf("Sender batch Refund at height 150 failed: %v", err)
	}
	if refundTx.Outputs[0].Satoshis != 18 {
		t.Fatalf("expected 18 sats batch refund, got %d", refundTx.Outputs[0].Satoshis)
	}

	// Mutate SequenceNumber to 0xffffffff and re-sign preimage -> Chronicle VM MUST reject (F-02)!
	badSeqTx := transaction.NewTransaction()
	badSeqTx.LockTime = 150
	badSeqTx.AddInput(&transaction.TransactionInput{
		SourceTXID:        fundTx1.TxID(),
		SourceTxOutIndex:  0,
		SourceTransaction: fundTx1,
		SequenceNumber:    0xffffffff,
	})
	depLock, _ := P2PKHLockingScript(senderPKH)
	badSeqTx.AddOutput(&transaction.TransactionOutput{Satoshis: 9, LockingScript: depLock})
	prevScript := []byte(*fundTx1.Outputs[0].LockingScript)
	csIdx := ResolveMethodCodeSepOffset(art, prevScript, 1)
	badPre, _ := ComputeOpPushTxPreimage(badSeqTx, 0, prevScript, 10, csIdx, sighash.AllForkID)
	badSig, depPub, _ := senderSigner(ctx, senderPKH, core.DSHA256(badPre))
	badUnlock, _ := BuildMethodUnlockingScript(art, "refund", nil, []any{badSig, depPub, badPre})
	badSeqTx.Inputs[0].UnlockingScript = badUnlock
	if err := VerifyInputScriptChronicle(badSeqTx, 0, fundTx1.Outputs[0]); err == nil {
		t.Fatal("CRITICAL F-02: Chronicle VM accepted Refund with final Sequence=0xffffffff!")
	}
}
