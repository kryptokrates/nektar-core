package archive

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/chaintracker"
	"github.com/lightwebinc/bcommon/cbor"
	"github.com/lightwebinc/bcommon/guard"
	"github.com/lightwebinc/bcommon/record"

	"github.com/kryptokrates/nektar-core/core"
)

const (
	bfingerCarrierLockTime uint32 = 4102444800
	bfingerMaxRecordBytes  int    = (64 << 10) + 4096
	bfingerKindRetire      uint64 = 4
	bfingerInvoiceProfile  string = "1-bfinger-profile"
	bfingerInvoiceRecord   string = "1-bfinger-record"
)

var (
	bfingerTokenTag   = []byte{'b', 'f', 0x01}
	bfingerFundingTag = []byte{'b', 'f', 0x02}
	bfingerMagic      = []byte{'b', 'f', 'r', 0x01}
)

// VerifyBfingerHandleProof strictly verifies an embedded LightBSV `bfinger` handle proof (`bf\x01`
// PushDrop state token BEEF + `bfr\x01` carrier AtomicBEEF) 100% offline with zero `go-sdk/wallet`,
// zero `net/http`, and zero `bdns` dependencies (identical across CLI, server, and `verifycore.wasm`).
func VerifyBfingerHandleProof(
	ctx context.Context,
	fp *core.BfingerHandleProof,
	expectedIdentityPubHex string,
	tracker chaintracker.ChainTracker,
	requireMined bool,
) error {
	if fp == nil {
		return errors.New("bfinger: nil handle proof")
	}
	wantHandle := strings.ToLower(strings.TrimSpace(fp.Handle))
	if wantHandle == "" {
		return errors.New("bfinger: empty handle in proof")
	}
	idPubHex := strings.ToLower(strings.TrimSpace(fp.IdentityPubHex))
	if expectedIdentityPubHex != "" && !strings.EqualFold(idPubHex, strings.TrimSpace(expectedIdentityPubHex)) {
		return fmt.Errorf("bfinger: proof identityPubHex %s mismatches signer %s", idPubHex, expectedIdentityPubHex)
	}
	_, idPubBytes, err := core.ParseFastStrictPubKey(idPubHex)
	if err != nil {
		return fmt.Errorf("bfinger: invalid identityPubHex: %w", err)
	}
	rawTokenBeef, err := hex.DecodeString(strings.TrimSpace(fp.TokenBEEFHex))
	if err != nil || len(rawTokenBeef) == 0 {
		return errors.New("bfinger: invalid or empty tokenBeefHex")
	}
	rawCarrierBeef, err := hex.DecodeString(strings.TrimSpace(fp.CarrierBEEFHex))
	if err != nil || len(rawCarrierBeef) == 0 {
		return errors.New("bfinger: invalid or empty carrierBeefHex")
	}
	_, tokenTx, _, err := guard.ParseBEEF(rawTokenBeef, guard.DefaultBound)
	if err != nil || tokenTx == nil {
		return fmt.Errorf("bfinger: parse token BEEF: %w", err)
	}
	_, carrierTx, _, err := guard.ParseBEEF(rawCarrierBeef, guard.DefaultBound)
	if err != nil || carrierTx == nil {
		return fmt.Errorf("bfinger: parse carrier BEEF: %w", err)
	}
	if fp.TokenTxID != "" && !strings.EqualFold(fp.TokenTxID, tokenTx.TxID().String()) {
		return fmt.Errorf("bfinger: tokenTxId %s != %s", fp.TokenTxID, tokenTx.TxID().String())
	}
	if fp.CarrierTxID != "" && !strings.EqualFold(fp.CarrierTxID, carrierTx.TxID().String()) {
		return fmt.Errorf("bfinger: carrierTxId %s != %s", fp.CarrierTxID, carrierTx.TxID().String())
	}

	profileLockHex, err := core.DeriveBRC42AnyoneChildPubKeyHex(idPubHex, bfingerInvoiceProfile)
	if err != nil {
		return fmt.Errorf("bfinger: derive profile locking key: %w", err)
	}
	recordLockHex, err := core.DeriveBRC42AnyoneChildPubKeyHex(idPubHex, bfingerInvoiceRecord)
	if err != nil {
		return fmt.Errorf("bfinger: derive record locking key: %w", err)
	}

	commit32, err := extractVerifiedBfingerTokenCommitment(tokenTx, profileLockHex)
	if err != nil {
		return err
	}
	if requireMined && tokenTx.MerklePath == nil {
		return errors.New("bfinger: state token missing BUMP MerklePath when requireMined=true")
	}
	if tokenTx.MerklePath != nil {
		root, rErr := tokenTx.MerklePath.ComputeRoot(tokenTx.TxID())
		if rErr != nil {
			return fmt.Errorf("bfinger: compute state token Merkle root: %w", rErr)
		}
		if tracker != nil {
			ok, tErr := tracker.IsValidRootForHeight(ctx, root, tokenTx.MerklePath.BlockHeight)
			if tErr != nil || !ok {
				return fmt.Errorf("bfinger: state token SPV header check failed at height %d", tokenTx.MerklePath.BlockHeight)
			}
		}
	}

	gotCommit := *carrierTx.TxID()
	if gotCommit != commit32 {
		return errors.New("bfinger: state token commitment does not match carrier transaction hash")
	}
	if err := verifyBfingerCarrierTx(ctx, carrierTx, idPubBytes[:], recordLockHex, wantHandle, fp.Seq, tracker, requireMined); err != nil {
		return err
	}
	return nil
}

func extractVerifiedBfingerTokenCommitment(tokenTx *transaction.Transaction, expectedProfileLockHex string) ([32]byte, error) {
	var zero [32]byte
	for _, out := range tokenTx.Outputs {
		if out == nil || out.LockingScript == nil {
			continue
		}
		lockPubHex, allFields, ok := decodeCanonicalLockBeforePushDrop([]byte(*out.LockingScript))
		if !ok || len(allFields) != 3 {
			continue
		}
		if !bytes.Equal(allFields[0], bfingerTokenTag) {
			continue
		}
		if len(allFields[1]) != 32 {
			return zero, fmt.Errorf("bfinger: token commitment is %d bytes, want 32", len(allFields[1]))
		}
		if !strings.EqualFold(lockPubHex, expectedProfileLockHex) {
			return zero, errors.New("bfinger: state token locking key mismatches BRC-43 profile derivation")
		}
		signed := make([]byte, 0, len(allFields[0])+len(allFields[1]))
		signed = append(signed, allFields[0]...)
		signed = append(signed, allFields[1]...)
		dig := sha256.Sum256(signed)
		if err := core.FastVerifyStrictBytes(expectedProfileLockHex, allFields[2], dig[:]); err != nil {
			return zero, fmt.Errorf("bfinger: state token field signature invalid: %w", err)
		}
		var c [32]byte
		copy(c[:], allFields[1])
		return c, nil
	}
	return zero, errors.New("bfinger: no canonical bf\\x01 PushDrop state token output found")
}

func verifyBfingerCarrierTx(
	ctx context.Context,
	carrierTx *transaction.Transaction,
	expectedIDBytes []byte,
	expectedRecordLockHex string,
	wantHandle string,
	expectedSeq uint64,
	tracker chaintracker.ChainTracker,
	requireMined bool,
) error {
	if carrierTx.LockTime < bfingerCarrierLockTime || len(carrierTx.Inputs) == 0 {
		return errors.New("bfinger: carrier transaction violates BRC-60 unmineability lockTime/inputs")
	}
	hasNonFinal := false
	for _, in := range carrierTx.Inputs {
		if in != nil && in.SequenceNumber < 0xffffffff {
			hasNonFinal = true
			break
		}
	}
	if !hasNonFinal {
		return errors.New("bfinger: carrier transaction has all-final inputs (mineable)")
	}

	var payload, sig []byte
	foundCount := 0
	for _, out := range carrierTx.Outputs {
		if out == nil || out.LockingScript == nil {
			continue
		}
		lockPubHex, allFields, ok := decodeCanonicalLockBeforePushDrop([]byte(*out.LockingScript))
		if !ok || len(allFields) != 2 || !record.Claims(allFields[0], bfingerMagic) {
			continue
		}
		if !strings.EqualFold(lockPubHex, expectedRecordLockHex) {
			return errors.New("bfinger: carrier output locking key mismatches BRC-43 record derivation")
		}
		payload = allFields[0]
		sig = allFields[1]
		foundCount++
	}
	if foundCount != 1 {
		return fmt.Errorf("bfinger: expected exactly 1 bfr\\x01 carrier output, found %d", foundCount)
	}
	dig := sha256.Sum256(payload)
	if err := core.FastVerifyStrictBytes(expectedRecordLockHex, sig, dig[:]); err != nil {
		return fmt.Errorf("bfinger: carrier field signature invalid: %w", err)
	}

	f, err := record.Decode(payload, bfingerMaxRecordBytes, 13, bfingerMagic)
	if err != nil {
		return fmt.Errorf("bfinger: decode bfr\\x01 CBOR: %w", err)
	}
	idBytes, err := f.BytesN(1, 33)
	if err != nil || !bytes.Equal(idBytes, expectedIDBytes) {
		return errors.New("bfinger: bfr\\x01 identityKey mismatch")
	}
	seq, err := f.Uint(2, 1, 1<<53-1)
	if err != nil {
		return fmt.Errorf("bfinger: invalid seq: %w", err)
	}
	if expectedSeq > 0 && seq != expectedSeq {
		return fmt.Errorf("bfinger: seq mismatch (%d != %d)", seq, expectedSeq)
	}
	kind, err := f.Uint(3, 1, 6)
	if err != nil {
		return fmt.Errorf("bfinger: invalid kind: %w", err)
	}
	if kind == bfingerKindRetire {
		return errors.New("bfinger: handle profile is retired (kind=4)")
	}
	bodyVal, ok := f.Get(10)
	if !ok {
		return errors.New("bfinger: missing body map")
	}
	bodyMap, ok := bodyVal.(cbor.Map)
	if !ok {
		return errors.New("bfinger: body is not a CBOR map")
	}
	gotHandle := ""
	for _, pair := range bodyMap {
		k, kOK := pair.Key.(string)
		v, vOK := pair.Val.(string)
		if kOK && vOK && (k == "handle" || (k == "name" && gotHandle == "")) {
			gotHandle = strings.ToLower(strings.TrimSpace(v))
		}
	}
	if gotHandle == "" {
		return errors.New("bfinger: body map missing handle field")
	}
	if !strings.EqualFold(gotHandle, wantHandle) && !strings.EqualFold(gotHandle+"@nektar.run", wantHandle) {
		return fmt.Errorf("bfinger: record handle %q mismatches claimed handle %q", gotHandle, wantHandle)
	}

	// Verify carrier funding parent slot (`bf\x02` unsigned lock-before PushDrop + mined ancestor SPV when tracker != nil).
	in0 := carrierTx.Inputs[0]
	if in0 == nil || in0.SourceTransaction == nil || int(in0.SourceTxOutIndex) >= len(in0.SourceTransaction.Outputs) {
		return errors.New("bfinger: carrier input[0] missing hydrated funding parent transaction in AtomicBEEF")
	}
	fundOut := in0.SourceTransaction.Outputs[in0.SourceTxOutIndex]
	if fundOut == nil || fundOut.LockingScript == nil {
		return errors.New("bfinger: carrier funding parent output nil")
	}
	fundLockHex, fundFields, okF := decodeCanonicalLockBeforePushDrop([]byte(*fundOut.LockingScript))
	if !okF || len(fundFields) != 1 || !bytes.Equal(fundFields[0], bfingerFundingTag) || !strings.EqualFold(fundLockHex, expectedRecordLockHex) {
		return errors.New("bfinger: carrier funding parent output is not a canonical bf\\x02 slot for identity")
	}
	if err := verifyMinedAncestorInBEEF(ctx, in0.SourceTransaction, tracker, requireMined, 0); err != nil {
		return fmt.Errorf("bfinger: carrier funding ancestry: %w", err)
	}
	return nil
}

func verifyMinedAncestorInBEEF(ctx context.Context, tx *transaction.Transaction, tracker chaintracker.ChainTracker, requireMined bool, depth int) error {
	if tx == nil || depth > 16 {
		return errors.New("exceeded ancestor depth or nil tx")
	}
	if tx.MerklePath != nil {
		root, err := tx.MerklePath.ComputeRoot(tx.TxID())
		if err != nil {
			return err
		}
		if tracker != nil {
			ok, tErr := tracker.IsValidRootForHeight(ctx, root, tx.MerklePath.BlockHeight)
			if tErr != nil || !ok {
				return fmt.Errorf("ancestor %s failed SPV root check at height %d", tx.TxID().String(), tx.MerklePath.BlockHeight)
			}
		}
		return nil
	}
	if !requireMined && tracker == nil {
		return nil
	}
	if len(tx.Inputs) == 0 {
		return fmt.Errorf("unmined ancestor %s has zero inputs", tx.TxID().String())
	}
	for _, in := range tx.Inputs {
		if in == nil || in.SourceTransaction == nil {
			return fmt.Errorf("unmined ancestor %s missing SourceTransaction in BEEF", tx.TxID().String())
		}
		if err := verifyMinedAncestorInBEEF(ctx, in.SourceTransaction, tracker, requireMined, depth+1); err != nil {
			return err
		}
	}
	return nil
}

// decodeCanonicalLockBeforePushDrop parses a strict canonical LightBSV lock-before PushDrop script:
// `<33-byte compressed pubkey> OP_CHECKSIG <minimal field pushes...> <minimal OP_2DROP.../OP_DROP>`.
func decodeCanonicalLockBeforePushDrop(s []byte) (lockingPubHex string, fields [][]byte, ok bool) {
	if len(s) < 37 || s[0] != 33 || (s[1] != 0x02 && s[1] != 0x03) || s[34] != script.OpCHECKSIG {
		return "", nil, false
	}
	pubHex := hex.EncodeToString(s[1:34])
	if _, _, err := core.ParseFastStrictPubKey(pubHex); err != nil {
		return "", nil, false
	}
	i := 35
	for i < len(s) {
		op := s[i]
		if op == script.Op2DROP || op == script.OpDROP {
			break
		}
		data, nextIdx, pushOK := readCanonicalMinimalDataPush(s, i)
		if !pushOK {
			return "", nil, false
		}
		fields = append(fields, data)
		i = nextIdx
	}
	if len(fields) == 0 {
		return "", nil, false
	}
	for rem := len(fields); rem > 0; rem -= 2 {
		if i >= len(s) {
			return "", nil, false
		}
		wantOp := byte(script.Op2DROP)
		if rem == 1 {
			wantOp = byte(script.OpDROP)
		}
		if s[i] != wantOp {
			return "", nil, false
		}
		i++
	}
	if i != len(s) {
		return "", nil, false
	}
	return pubHex, fields, true
}

func readCanonicalMinimalDataPush(s []byte, idx int) ([]byte, int, bool) {
	if idx >= len(s) {
		return nil, 0, false
	}
	c := s[idx]
	idx++
	switch {
	case c == script.Op0:
		return []byte{}, idx, true
	case c >= 1 && c <= 75:
		n := int(c)
		if idx+n > len(s) {
			return nil, 0, false
		}
		d := s[idx : idx+n]
		if n == 1 && (d[0] == 0x81 || (d[0] >= 1 && d[0] <= 16)) {
			return nil, 0, false
		}
		return d, idx + n, true
	case c == script.OpPUSHDATA1:
		if idx+1 > len(s) {
			return nil, 0, false
		}
		n := int(s[idx])
		idx++
		if n <= 75 || idx+n > len(s) {
			return nil, 0, false
		}
		return s[idx : idx+n], idx + n, true
	case c == script.OpPUSHDATA2:
		if idx+2 > len(s) {
			return nil, 0, false
		}
		n := int(binary.LittleEndian.Uint16(s[idx : idx+2]))
		idx += 2
		if n <= 255 || idx+n > len(s) {
			return nil, 0, false
		}
		return s[idx : idx+n], idx + n, true
	case c == script.OpPUSHDATA4:
		if idx+4 > len(s) {
			return nil, 0, false
		}
		m := uint64(binary.LittleEndian.Uint32(s[idx : idx+4]))
		idx += 4
		if m <= 65535 || m > uint64(len(s)-idx) {
			return nil, 0, false
		}
		n := int(m)
		return s[idx : idx+n], idx + n, true
	default:
		return nil, 0, false
	}
}
