package contracts

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	sighash "github.com/bsv-blockchain/go-sdk/transaction/sighash"

	"github.com/kryptokrates/nektar-core/core"
)

const vault2of2LockingScriptLen = 71 // OP_2(1) + push33(1)+33 + push33(1)+33 + OP_2(1) + OP_CHECKMULTISIG(1)

// Build2of2VaultLockingScript constructs the canonical post-Chronicle BSV 2-of-2 multisig
// locking script: `OP_2 <33B agentPub> <33B judgePub> OP_2 OP_CHECKMULTISIG`.
// Non-custodial on both sides: neither the agent nor the Judge can move funds unilaterally.
func Build2of2VaultLockingScript(agentPub33, judgePub33 []byte) (*script.Script, error) {
	if len(agentPub33) != 33 || len(judgePub33) != 33 {
		return nil, fmt.Errorf("contracts: 2-of-2 vault requires two 33-byte compressed pubkeys (got %d, %d)", len(agentPub33), len(judgePub33))
	}
	if _, _, err := core.ParseStrictCompressedPubKey(hex.EncodeToString(agentPub33)); err != nil {
		return nil, fmt.Errorf("contracts: invalid agentPub33: %w", err)
	}
	if _, _, err := core.ParseStrictCompressedPubKey(hex.EncodeToString(judgePub33)); err != nil {
		return nil, fmt.Errorf("contracts: invalid judgePub33: %w", err)
	}
	if bytes.Equal(agentPub33, judgePub33) {
		return nil, errors.New("contracts: 2-of-2 vault agentPub and judgePub must be distinct keys")
	}
	b := make([]byte, 0, vault2of2LockingScriptLen)
	b = append(b, script.Op2, 0x21)
	b = append(b, agentPub33...)
	b = append(b, 0x21)
	b = append(b, judgePub33...)
	b = append(b, script.Op2, script.OpCHECKMULTISIG)
	s := script.Script(b)
	return &s, nil
}

// Parse2of2VaultLockingScript parses a canonical 71-byte 2-of-2 vault locking script into (agentPub33, judgePub33).
func Parse2of2VaultLockingScript(s *script.Script) ([]byte, []byte, error) {
	if s == nil {
		return nil, nil, errors.New("contracts: nil vault locking script")
	}
	b := s.Bytes()
	if len(b) != vault2of2LockingScriptLen ||
		b[0] != script.Op2 || b[1] != 0x21 || b[35] != 0x21 ||
		b[69] != script.Op2 || b[70] != script.OpCHECKMULTISIG {
		return nil, nil, errors.New("contracts: locking script is not canonical 2-of-2 multisig")
	}
	agentPub := append([]byte(nil), b[2:35]...)
	judgePub := append([]byte(nil), b[36:69]...)
	return agentPub, judgePub, nil
}

// Build2of2VaultUnlockingScript builds the canonical post-Chronicle unlocking script
// `OP_0 <agentSigWithAllForkID> <judgeSigWithAllForkID>` satisfying NULLDUMMY, LOW_S, and CLEANSTACK.
func Build2of2VaultUnlockingScript(agentSigForkID, judgeSigForkID []byte) (*script.Script, error) {
	if len(agentSigForkID) < 9 || len(judgeSigForkID) < 9 {
		return nil, errors.New("contracts: 2-of-2 unlock requires valid DER+sighash signatures from both agent and judge")
	}
	s := &script.Script{}
	if err := s.AppendOpcodes(script.Op0); err != nil {
		return nil, err
	}
	if err := s.AppendPushData(agentSigForkID); err != nil {
		return nil, err
	}
	if err := s.AppendPushData(judgeSigForkID); err != nil {
		return nil, err
	}
	return s, nil
}

// ExtractStandardP2PKHAddress extracts the Base58Check P2PKH address from a strict 25-byte P2PKH locking script.
func ExtractStandardP2PKHAddress(s *script.Script, mainnet bool) (string, bool) {
	if s == nil {
		return "", false
	}
	pkh, ok := ExtractP2PKH(s.Bytes())
	if !ok {
		return "", false
	}
	addr, err := script.NewAddressFromPublicKeyHash(pkh, mainnet)
	if err != nil || addr == nil {
		return "", false
	}
	return addr.AddressString, true
}

// CalcVaultInputSighash computes the 32-byte BIP-143 SIGHASH_ALL|SIGHASH_FORKID digest for tx.Inputs[inputIdx].
func CalcVaultInputSighash(tx *transaction.Transaction, inputIdx int, prevOut *transaction.TransactionOutput) ([]byte, error) {
	if tx == nil || prevOut == nil || prevOut.LockingScript == nil {
		return nil, errors.New("contracts: CalcVaultInputSighash requires tx and prevOut with locking script")
	}
	if inputIdx < 0 || inputIdx >= len(tx.Inputs) {
		return nil, fmt.Errorf("contracts: input index %d out of range", inputIdx)
	}
	tx.Inputs[inputIdx].SetSourceTxOutput(prevOut)
	h, err := tx.CalcInputSignatureHash(uint32(inputIdx), sighash.AllForkID) // #nosec G115 -- bounds checked above
	if err != nil {
		return nil, fmt.Errorf("contracts: calc BIP-143 sighash: %w", err)
	}
	out := make([]byte, 32)
	copy(out, h)
	return out, nil
}

// VerifyVaultPartialSig verifies a single party's low-S DER + SIGHASH_ALL|SIGHASH_FORKID partial
// signature over tx.Inputs[inputIdx] before the Judge evaluates Mangle policy or co-signs.
func VerifyVaultPartialSig(
	tx *transaction.Transaction,
	inputIdx int,
	prevOut *transaction.TransactionOutput,
	signerPub33 []byte,
	sigWithForkID []byte,
) error {
	if len(sigWithForkID) < 9 {
		return errors.New("contracts: partial vault signature too short")
	}
	if sigWithForkID[len(sigWithForkID)-1] != byte(sighash.AllForkID) {
		return fmt.Errorf("contracts: partial vault signature must use SIGHASH_ALL|FORKID (0x%02x), got 0x%02x",
			byte(sighash.AllForkID), sigWithForkID[len(sigWithForkID)-1])
	}
	der := sigWithForkID[:len(sigWithForkID)-1]
	sig, err := core.ParseStrictLowSDER(hex.EncodeToString(der))
	if err != nil {
		return fmt.Errorf("contracts: partial vault signature non-canonical DER/low-S: %w", err)
	}
	pub, _, err := core.ParseStrictCompressedPubKey(hex.EncodeToString(signerPub33))
	if err != nil {
		return fmt.Errorf("contracts: invalid partial vault signer pubkey: %w", err)
	}
	sh32, err := CalcVaultInputSighash(tx, inputIdx, prevOut)
	if err != nil {
		return err
	}
	if !sig.Verify(sh32, pub) {
		return errors.New("contracts: partial vault ECDSA signature verification failed")
	}
	_ = ec.S256()
	_ = big.Int{}
	return nil
}
