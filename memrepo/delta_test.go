package memrepo

import (
	"bytes"
	"testing"
)

func TestInvertibleDeltaRoundTripAndTamperRejection(t *testing.T) {
	v1 := []byte("alpha: 1\nbeta: old-value\ngamma: shared-line\ndelta: removed\nomega: end\n")
	v2 := []byte("alpha: 1\nbeta: new-value\ngamma: shared-line\nepsilon: inserted\nomega: end\n")

	patch, err := ComputeDelta(v1, v2)
	if err != nil {
		t.Fatalf("ComputeDelta: %v", err)
	}
	raw, err := EncodeDeltaCBOR(*patch)
	if err != nil {
		t.Fatalf("EncodeDeltaCBOR: %v", err)
	}
	dec, err := DecodeDeltaCBOR(raw)
	if err != nil {
		t.Fatalf("DecodeDeltaCBOR: %v", err)
	}

	gotV2, err := ApplyDelta(v1, dec)
	if err != nil || !bytes.Equal(gotV2, v2) {
		t.Fatalf("forward ApplyDelta mismatch: err=%v got=%q", err, gotV2)
	}

	inv, err := InvertDelta(dec)
	if err != nil {
		t.Fatalf("InvertDelta: %v", err)
	}
	gotV1, err := ApplyDelta(v2, inv)
	if err != nil || !bytes.Equal(gotV1, v1) {
		t.Fatalf("inverse ApplyDelta failed exact bit-for-bit reconstruction: err=%v got=%q", err, gotV1)
	}

	// Double-invert returns exact original PatchHash!
	reFwd, err := InvertDelta(inv)
	if err != nil || reFwd.PatchHash != dec.PatchHash {
		t.Fatalf("double InvertDelta PatchHash mismatch: got=%s want=%s err=%v", reFwd.PatchHash, dec.PatchHash, err)
	}

	// Adversarial: wrong base bytes MUST fail OldSHA256 / size check.
	if _, err := ApplyDelta([]byte("wrong-base"), dec); err == nil {
		t.Fatal("ApplyDelta accepted mismatched base bytes")
	}

	// Adversarial: mutating op bytes MUST fail PatchHash check.
	tampered := *dec
	tampered.Ops = append([]DeltaOp(nil), dec.Ops...)
	for i := range tampered.Ops {
		if tampered.Ops[i].Kind == DeltaOpInsert && len(tampered.Ops[i].Data) > 0 {
			cp := append([]byte(nil), tampered.Ops[i].Data...)
			cp[0] ^= 0xff
			tampered.Ops[i].Data = cp
			break
		}
	}
	if _, err := ApplyDelta(v1, &tampered); err == nil {
		t.Fatal("ApplyDelta accepted tampered DeltaPatch")
	}
}
