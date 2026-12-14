//go:build !nektar_lite

package contracts

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	sighash "github.com/bsv-blockchain/go-sdk/transaction/sighash"

	"github.com/kryptokrates/nektar-core/core"
)

// RelayBountyDomainTag is the domain separator baked into NektarRelayBounty.runar.go Claim().
const RelayBountyDomainTag = "nektar:relay-bounty:v1"

// RelayDeliveryCommitment computes SHA256("nektar:relay-bounty:v1" || envelopeCommit || secret),
// matching NektarRelayBounty.Claim under Bitcoin Script consensus.
func RelayDeliveryCommitment(envelopeCommit, secret [32]byte) [32]byte {
	var buf [len(RelayBountyDomainTag) + 64]byte
	copy(buf[:], RelayBountyDomainTag)
	copy(buf[len(RelayBountyDomainTag):], envelopeCommit[:])
	copy(buf[len(RelayBountyDomainTag)+32:], secret[:])
	return sha256.Sum256(buf[:])
}

// RelayBountyParams holds the exact 5 readonly constructor parameters of NektarRelayBounty.runar.go.
type RelayBountyParams struct {
	HopPKH         []byte   // 20B hash160(relay Hub or wildcard slot pubkey)
	DepositorPKH   []byte   // 20B hash160(sender refund pubkey)
	EnvelopeCommit [32]byte // 32B carrier.Commitment(envelopeTx) (hash byte order)
	DeliveryCommit [32]byte // 32B RelayDeliveryCommitment(EnvelopeCommit, secret)
	RefundAfter    uint64   // block height (<500_000_000) or unix timestamp (>=500_000_000)
}

// Validate verifies all NektarRelayBounty constructor parameter invariants fail-closed.
func (p RelayBountyParams) Validate() error {
	if len(p.HopPKH) != 20 {
		return fmt.Errorf("contracts: NektarRelayBounty hopPkh must be 20 bytes, got %d", len(p.HopPKH))
	}
	if len(p.DepositorPKH) != 20 {
		return fmt.Errorf("contracts: NektarRelayBounty depositorPkh must be 20 bytes, got %d", len(p.DepositorPKH))
	}
	var zero [32]byte
	if p.EnvelopeCommit == zero {
		return errors.New("contracts: NektarRelayBounty envelopeCommit must be non-zero")
	}
	if p.DeliveryCommit == zero {
		return errors.New("contracts: NektarRelayBounty deliveryCommit must be non-zero")
	}
	if p.RefundAfter == 0 {
		return errors.New("contracts: NektarRelayBounty refundAfter must be > 0")
	}
	return nil
}

// EncodeRelayBountyLockingScript splices NektarRelayBounty.json's constructorSlots to produce
// the exact L1 locking script for one paid relay hop slot.
func EncodeRelayBountyLockingScript(p RelayBountyParams) (*script.Script, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	art, err := LoadFullArtifact("NektarRelayBounty")
	if err != nil {
		return nil, err
	}
	return BuildStatelessLockingScript(art, []any{
		p.HopPKH,
		p.DepositorPKH,
		p.EnvelopeCommit[:],
		p.DeliveryCommit[:],
		p.RefundAfter,
	})
}

func readMinimalPushAt(b []byte, off int) (data []byte, nextOff int, err error) {
	if off >= len(b) {
		return nil, off, errors.New("contracts: truncated push in locking script")
	}
	op := b[off]
	off++
	switch {
	case op == 0x00:
		return []byte{}, off, nil
	case op >= 0x01 && op <= 0x4b:
		l := int(op)
		if off+l > len(b) {
			return nil, off, errors.New("contracts: truncated direct push")
		}
		return append([]byte(nil), b[off:off+l]...), off + l, nil
	case op == 0x4c:
		if off+1 > len(b) {
			return nil, off, errors.New("contracts: truncated OP_PUSHDATA1 length")
		}
		l := int(b[off])
		off++
		if off+l > len(b) {
			return nil, off, errors.New("contracts: truncated OP_PUSHDATA1 payload")
		}
		return append([]byte(nil), b[off:off+l]...), off + l, nil
	case op == 0x4d:
		if off+2 > len(b) {
			return nil, off, errors.New("contracts: truncated OP_PUSHDATA2 length")
		}
		l := int(binary.LittleEndian.Uint16(b[off : off+2]))
		off += 2
		if off+l > len(b) {
			return nil, off, errors.New("contracts: truncated OP_PUSHDATA2 payload")
		}
		return append([]byte(nil), b[off:off+l]...), off + l, nil
	case op == 0x4f:
		return []byte{0x81}, off, nil
	case op >= 0x51 && op <= 0x60:
		return []byte{op - 0x50}, off, nil
	default:
		return nil, off, fmt.Errorf("contracts: unexpected push opcode 0x%02x", op)
	}
}

func decodePositiveScriptUint64(raw []byte) (uint64, error) {
	if len(raw) == 0 {
		return 0, nil
	}
	if len(raw) > 8 {
		return 0, errors.New("contracts: script integer exceeds 64 bits")
	}
	if raw[len(raw)-1]&0x80 != 0 {
		return 0, errors.New("contracts: negative script integer in RefundAfter")
	}
	var out uint64
	for i := range raw {
		out |= uint64(raw[i]) << (uint(i) * 8)
	}
	return out, nil
}

// ParseRelayBountyLockingScript extracts and round-trip-verifies the committed RelayBountyParams
// directly from an on-chain NektarRelayBounty output locking script.
func ParseRelayBountyLockingScript(lockScript []byte) (RelayBountyParams, error) {
	var zero RelayBountyParams
	art, err := LoadFullArtifact("NektarRelayBounty")
	if err != nil {
		return zero, err
	}
	template, err := hex.DecodeString(strings.TrimPrefix(art.Script, "0x"))
	if err != nil {
		return zero, err
	}
	slots := append([]ConstructorSlot(nil), art.ConstructorSlots...)
	sort.Slice(slots, func(i, j int) bool { return slots[i].ByteOffset < slots[j].ByteOffset })

	extracted := make(map[int][]byte, 5)
	tmplPos := 0
	lockPos := 0
	for _, slot := range slots {
		if slot.ByteOffset < tmplPos || slot.ByteOffset >= len(template) {
			return zero, errors.New("contracts: invalid NektarRelayBounty slot layout")
		}
		staticSpan := slot.ByteOffset - tmplPos
		if lockPos+staticSpan > len(lockScript) || !bytes.Equal(template[tmplPos:slot.ByteOffset], lockScript[lockPos:lockPos+staticSpan]) {
			return zero, errors.New("contracts: script does not match NektarRelayBounty template")
		}
		val, nextLockPos, rErr := readMinimalPushAt(lockScript, lockPos+staticSpan)
		if rErr != nil {
			return zero, rErr
		}
		if prev, exists := extracted[slot.ParamIndex]; exists && !bytes.Equal(prev, val) {
			return zero, fmt.Errorf("contracts: inconsistent constructor slot value for param %d", slot.ParamIndex)
		}
		extracted[slot.ParamIndex] = val
		tmplPos = slot.ByteOffset + 1
		lockPos = nextLockPos
	}
	rem := len(template) - tmplPos
	if len(lockScript)-lockPos != rem || !bytes.Equal(template[tmplPos:], lockScript[lockPos:]) {
		return zero, errors.New("contracts: script suffix does not match NektarRelayBounty template")
	}
	refundAfter, err := decodePositiveScriptUint64(extracted[4])
	if err != nil {
		return zero, err
	}
	if len(extracted[2]) != 32 || len(extracted[3]) != 32 {
		return zero, errors.New("contracts: NektarRelayBounty commit slots must be 32 bytes")
	}
	var envCommit, delivCommit [32]byte
	copy(envCommit[:], extracted[2])
	copy(delivCommit[:], extracted[3])
	out := RelayBountyParams{
		HopPKH:         extracted[0],
		DepositorPKH:   extracted[1],
		EnvelopeCommit: envCommit,
		DeliveryCommit: delivCommit,
		RefundAfter:    refundAfter,
	}
	reencoded, err := EncodeRelayBountyLockingScript(out)
	if err != nil {
		return zero, err
	}
	if !bytes.Equal(lockScript, *reencoded) {
		return zero, errors.New("contracts: non-canonical NektarRelayBounty locking script")
	}
	return out, nil
}

// RelayBountyClaimInput describes one matured NektarRelayBounty UTXO swept upon bbr\x01 receipt reveal.
type RelayBountyClaimInput struct {
	BountyTx       *transaction.Transaction
	BountyVout     uint32
	Params         RelayBountyParams
	DeliverySecret [32]byte
	Signer         CovenantSighashSigner
}

func validateRelayBountyPrevOut(i int, kind string, bountyTx *transaction.Transaction, vout uint32, params RelayBountyParams) (*transaction.TransactionOutput, error) {
	if err := params.Validate(); err != nil {
		return nil, fmt.Errorf("contracts: %s input[%d]: %w", kind, i, err)
	}
	if bountyTx == nil || int(vout) >= len(bountyTx.Outputs) || bountyTx.Outputs[vout] == nil {
		return nil, fmt.Errorf("contracts: %s input[%d] invalid bountyTx/vout", kind, i)
	}
	prevOut := bountyTx.Outputs[vout]
	expectedLock, err := EncodeRelayBountyLockingScript(params)
	if err != nil {
		return nil, err
	}
	if prevOut.LockingScript == nil || !bytes.Equal(*prevOut.LockingScript, *expectedLock) {
		return nil, fmt.Errorf("contracts: %s input[%d] locking script mismatch", kind, i)
	}
	return prevOut, nil
}

func unlockRelayBountyClaimInput(
	ctx context.Context,
	art *FullArtifact,
	tx *transaction.Transaction,
	i int,
	in RelayBountyClaimInput,
) (*script.Script, error) {
	prevOut := in.BountyTx.Outputs[in.BountyVout]
	prevScript := []byte(*prevOut.LockingScript)
	// Method 0 (claim) executes in OP_IF before OP_CODESEPARATOR (which sits in OP_ELSE for refund),
	// so OP_CHECKSIG hashes the full prevScript (codeSepOffset = -1).
	preimage, err := ComputeOpPushTxPreimage(tx, i, prevScript, prevOut.Satoshis, -1, sighash.AllForkID)
	if err != nil {
		return nil, fmt.Errorf("contracts: claim preimage[%d]: %w", i, err)
	}
	sigWithFlag, hopPub, err := in.Signer(ctx, in.Params.HopPKH, core.DSHA256(preimage))
	if err != nil {
		return nil, fmt.Errorf("contracts: claim sign[%d]: %w", i, err)
	}
	if len(hopPub) != 33 || !bytes.Equal(core.Hash160(hopPub), in.Params.HopPKH) {
		return nil, fmt.Errorf("contracts: claim signer[%d] pubkey does not match hopPkh", i)
	}
	return BuildMethodUnlockingScript(art, "claim", nil, []any{sigWithFlag, hopPub, in.DeliverySecret[:]})
}

// BuildRelayBountyClaimTx constructs, signs, unlocks, and Chronicle-VM-verifies a single-input or
// multi-input batch Claim(hopSig, hopPub, deliverySecret) transaction paying payoutPKH.
func BuildRelayBountyClaimTx(
	ctx context.Context,
	inputs []RelayBountyClaimInput,
	payoutPKH []byte,
	minerFeeSats uint64,
) (*transaction.Transaction, error) {
	if len(inputs) == 0 {
		return nil, errors.New("contracts: BuildRelayBountyClaimTx requires at least 1 input")
	}
	payoutLock, err := P2PKHLockingScript(payoutPKH)
	if err != nil {
		return nil, err
	}
	art, err := LoadFullArtifact("NektarRelayBounty")
	if err != nil {
		return nil, err
	}

	tx := transaction.NewTransaction()
	prevOuts := make([]*transaction.TransactionOutput, len(inputs))
	var totalSats uint64
	for i, in := range inputs {
		if in.Signer == nil {
			return nil, fmt.Errorf("contracts: claim input[%d] missing hop signer", i)
		}
		if RelayDeliveryCommitment(in.Params.EnvelopeCommit, in.DeliverySecret) != in.Params.DeliveryCommit {
			return nil, fmt.Errorf("contracts: claim input[%d] deliverySecret does not match deliveryCommit", i)
		}
		prevOut, vErr := validateRelayBountyPrevOut(i, "claim", in.BountyTx, in.BountyVout, in.Params)
		if vErr != nil {
			return nil, vErr
		}
		prevOuts[i] = prevOut
		totalSats += prevOut.Satoshis
		tx.AddInput(&transaction.TransactionInput{
			SourceTXID:        in.BountyTx.TxID(),
			SourceTxOutIndex:  in.BountyVout,
			SourceTransaction: in.BountyTx,
			SequenceNumber:    0xffffffff,
		})
	}
	if minerFeeSats == 0 {
		minerFeeSats = max(uint64(1), uint64((len(inputs)*760+60+999)/1000))
	}
	if totalSats <= minerFeeSats {
		return nil, fmt.Errorf("contracts: total relay bounty %d sats <= miner fee %d sats", totalSats, minerFeeSats)
	}
	tx.AddOutput(&transaction.TransactionOutput{
		Satoshis:      totalSats - minerFeeSats,
		LockingScript: payoutLock,
	})

	for i, in := range inputs {
		unlock, uErr := unlockRelayBountyClaimInput(ctx, art, tx, i, in)
		if uErr != nil {
			return nil, uErr
		}
		tx.Inputs[i].UnlockingScript = unlock
	}
	for i := range inputs {
		if err := VerifyInputScriptChronicleCtx(ctx, tx, i, prevOuts[i]); err != nil {
			return nil, fmt.Errorf("contracts: NektarRelayBounty.Claim failed Chronicle VM gate (input %d): %w", i, err)
		}
	}
	return tx, nil
}

// RelayBountyRefundInput describes one expired unclaimed NektarRelayBounty UTXO reclaimed by the sender.
type RelayBountyRefundInput struct {
	BountyTx   *transaction.Transaction
	BountyVout uint32
	Params     RelayBountyParams
}

func unlockRelayBountyRefundInput(
	ctx context.Context,
	art *FullArtifact,
	tx *transaction.Transaction,
	i int,
	in RelayBountyRefundInput,
	signer CovenantSighashSigner,
) (*script.Script, error) {
	prevOut := in.BountyTx.Outputs[in.BountyVout]
	prevScript := []byte(*prevOut.LockingScript)
	codeSepIdx := ResolveMethodCodeSepOffset(art, prevScript, 1) // method 1 = refund (post-OP_CODESEPARATOR)
	preimage, err := ComputeOpPushTxPreimage(tx, i, prevScript, prevOut.Satoshis, codeSepIdx, sighash.AllForkID)
	if err != nil {
		return nil, fmt.Errorf("contracts: refund preimage[%d]: %w", i, err)
	}
	sigWithFlag, depPub, err := signer(ctx, in.Params.DepositorPKH, core.DSHA256(preimage))
	if err != nil {
		return nil, fmt.Errorf("contracts: refund sign[%d]: %w", i, err)
	}
	if len(depPub) != 33 || !bytes.Equal(core.Hash160(depPub), in.Params.DepositorPKH) {
		return nil, fmt.Errorf("contracts: refund signer[%d] pubkey does not match depositorPkh", i)
	}
	return BuildMethodUnlockingScript(art, "refund", nil, []any{sigWithFlag, depPub, preimage})
}

// BuildRelayBountyRefundTx constructs, signs, unlocks, and Chronicle-VM-verifies a single-input or
// multi-input batch Refund(sig, pubKey, txPreimage) transaction back to DepositorPKH once RefundAfter elapses.
func BuildRelayBountyRefundTx(
	ctx context.Context,
	inputs []RelayBountyRefundInput,
	lockTime uint32,
	minerFeeSats uint64,
	signer CovenantSighashSigner,
) (*transaction.Transaction, error) {
	if len(inputs) == 0 {
		return nil, errors.New("contracts: BuildRelayBountyRefundTx requires at least 1 input")
	}
	if signer == nil {
		return nil, errors.New("contracts: BuildRelayBountyRefundTx requires depositor signer")
	}
	depositorPKH := inputs[0].Params.DepositorPKH
	depositorLock, err := P2PKHLockingScript(depositorPKH)
	if err != nil {
		return nil, err
	}
	art, err := LoadFullArtifact("NektarRelayBounty")
	if err != nil {
		return nil, err
	}

	tx := transaction.NewTransaction()
	tx.LockTime = lockTime
	prevOuts := make([]*transaction.TransactionOutput, len(inputs))
	var totalSats uint64
	for i, in := range inputs {
		if !bytes.Equal(in.Params.DepositorPKH, depositorPKH) {
			return nil, fmt.Errorf("contracts: refund input[%d] depositorPkh mismatch in batch", i)
		}
		if uint64(lockTime) < in.Params.RefundAfter || (in.Params.RefundAfter < 500_000_000) != (lockTime < 500_000_000) {
			return nil, fmt.Errorf("contracts: refund input[%d] invalid lockTime %d for refundAfter %d", i, lockTime, in.Params.RefundAfter)
		}
		prevOut, vErr := validateRelayBountyPrevOut(i, "refund", in.BountyTx, in.BountyVout, in.Params)
		if vErr != nil {
			return nil, vErr
		}
		prevOuts[i] = prevOut
		totalSats += prevOut.Satoshis
		tx.AddInput(&transaction.TransactionInput{
			SourceTXID:        in.BountyTx.TxID(),
			SourceTxOutIndex:  in.BountyVout,
			SourceTransaction: in.BountyTx,
			SequenceNumber:    0xfffffffe, // F-02: non-final so consensus enforces nLockTime!
		})
	}
	if minerFeeSats == 0 {
		minerFeeSats = max(uint64(1), uint64((len(inputs)*920+60+999)/1000))
	}
	if totalSats <= minerFeeSats {
		return nil, fmt.Errorf("contracts: total relay refund %d sats <= miner fee %d sats", totalSats, minerFeeSats)
	}
	tx.AddOutput(&transaction.TransactionOutput{
		Satoshis:      totalSats - minerFeeSats,
		LockingScript: depositorLock,
	})

	for i, in := range inputs {
		unlock, uErr := unlockRelayBountyRefundInput(ctx, art, tx, i, in, signer)
		if uErr != nil {
			return nil, uErr
		}
		tx.Inputs[i].UnlockingScript = unlock
	}
	for i := range inputs {
		if err := VerifyInputScriptChronicleCtx(ctx, tx, i, prevOuts[i]); err != nil {
			return nil, fmt.Errorf("contracts: NektarRelayBounty.Refund failed Chronicle VM gate (input %d): %w", i, err)
		}
	}
	return tx, nil
}

// ParseWildcardHopKeys maps each valid 32-byte hex private key in hexKeys to its
// compressed public key hash160 hex (keeping raw secp256k1 key handling inside internal/contracts).
func ParseWildcardHopKeys(hexKeys []string) map[string]string {
	if len(hexKeys) == 0 {
		return nil
	}
	out := make(map[string]string, len(hexKeys))
	for _, kh := range hexKeys {
		clean := strings.ToLower(strings.TrimSpace(kh))
		raw, err := hex.DecodeString(clean)
		if err != nil || len(raw) != 32 {
			continue
		}
		priv, _ := ec.PrivateKeyFromBytes(raw)
		if priv == nil {
			continue
		}
		pkhHex := hex.EncodeToString(core.Hash160(priv.PubKey().Compressed()))
		out[pkhHex] = clean
	}
	return out
}
