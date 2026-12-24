package core

import (
	"errors"
	"testing"

	"github.com/lightwebinc/bcommon/cbor"
)

func TestRefinementEdgeCBORCriticalAndOddKeys(t *testing.T) {
	badEdge, err := EncodeCBOR([]cbor.Value{cbor.Map{
		{Key: uint64(0), Val: "s"},
		{Key: uint64(4), Val: string(RefinementRefines)},
		{Key: uint64(100), Val: true},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeRefinesCBOR(badEdge); !errors.Is(err, ErrUnknownCriticalKey) {
		t.Fatalf("expected ErrUnknownCriticalKey on RefinementEdge key 100, got %v", err)
	}

	goodEdge := RefinementEdge{
		TargetShard: "ops",
		TargetSeq:   1,
		TargetHDP:   "0000000000000000000000000000000000000000000000000000000000000001",
		TargetLeaf:  "0000000000000000000000000000000000000000000000000000000000000002",
		Kind:        RefinementRefines,
		Extra:       []cbor.Pair{{Key: uint64(101), Val: "future-hint"}},
	}
	encEdges, err := encodeRefinesCBOR([]RefinementEdge{goodEdge})
	if err != nil {
		t.Fatal(err)
	}
	decEdges, err := decodeRefinesCBOR(encEdges)
	if err != nil || len(decEdges) != 1 || len(decEdges[0].Extra) != 1 || decEdges[0].Extra[0].Key.(uint64) != 101 {
		t.Fatalf("expected odd key 101 preserved on RefinementEdge, got edges=%+v err=%v", decEdges, err)
	}
	v, err := DecodeCBOR(encEdges)
	if err != nil {
		t.Fatal(err)
	}
	_, extra, err := SplitCBORMap(v.([]cbor.Value)[0], KnownKeyRange(0, 5))
	if err != nil || len(extra) != 1 {
		t.Fatalf("legacy SplitCBORMap failed: extra=%d err=%v", len(extra), err)
	}
}
