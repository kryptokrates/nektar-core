package core

import (
	"bytes"
	"errors"
	"testing"

	"github.com/lightwebinc/bcommon/cbor"
)

func TestEncodeCBORWithMaxDepthMatchesBcommonExactly(t *testing.T) {
	sample := cbor.Map{
		{Key: uint64(10), Val: "hello-utf8-✓"},
		{Key: uint64(2), Val: []cbor.Value{
			nil, true, false, uint64(0), uint64(23), uint64(24), uint64(255),
			uint64(65536), int64(-1), int64(-24), int64(-100000), []byte{0xde, 0xad, 0xbe, 0xef},
		}},
		{Key: uint64(1), Val: cbor.Map{
			{Key: "z", Val: int(42)},
			{Key: "a", Val: uint8(7)},
		}},
	}
	want, err := EncodeCBOR(sample)
	if err != nil {
		t.Fatalf("EncodeCBOR: %v", err)
	}
	got, err := EncodeCBORWithMaxDepth(sample, MaxProofCBORDepth)
	if err != nil {
		t.Fatalf("EncodeCBORWithMaxDepth: %v", err)
	}
	if !bytes.Equal(want, got) {
		t.Fatalf("byte mismatch:\nwant=%x\ngot =%x", want, got)
	}
}

func TestEncodeCBORWithMaxDepthSupportsDeepProofsAndBoundsOverflow(t *testing.T) {
	// Build a 30-level nested structure (exceeds bcommon's MaxDepth=16, well within MaxProofCBORDepth=256).
	var deep cbor.Value = "leaf"
	for i := 0; i < 30; i++ {
		deep = cbor.Map{{Key: uint64(1), Val: []cbor.Value{deep}}}
	}
	if _, err := EncodeCBOR(deep); !errors.Is(err, cbor.ErrDepth) {
		t.Fatalf("expected bcommon EncodeCBOR to hit ErrDepth, got %v", err)
	}
	enc, err := EncodeCBORWithMaxDepth(deep, MaxProofCBORDepth)
	if err != nil || len(enc) == 0 {
		t.Fatalf("expected EncodeCBORWithMaxDepth(256) to succeed on 60-level tree, got len=%d err=%v", len(enc), err)
	}
	if _, err := EncodeCBORWithMaxDepth(deep, 20); !errors.Is(err, cbor.ErrDepth) {
		t.Fatalf("expected EncodeCBORWithMaxDepth(20) to fail closed with ErrDepth, got %v", err)
	}
}
