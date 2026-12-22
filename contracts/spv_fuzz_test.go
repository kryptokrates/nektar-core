package contracts

import (
	"context"
	"testing"
)

func FuzzDecodeNektarAnchor(f *testing.F) {
	f.Add([]byte{0x6a, 0x04, 'n', 'k', 't', '1'})
	f.Add([]byte{0x00, 0x6a})
	f.Fuzz(func(t *testing.T, scriptBytes []byte) {
		if len(scriptBytes) > 8192 {
			return
		}
		_, _ = DecodeNektarAnchor(scriptBytes)
	})
}

func TestVerifyFragmentWithDepthRejectsZeroMinDepthOnUnconfirmed(t *testing.T) {
	vr := VerifyFragmentWithDepth(context.Background(), ProofBundle{
		Size:      1,
		LeafIndex: 1,
	}, nil, 0)
	if vr.OK || vr.Settled {
		t.Fatalf("expected invalid/out-of-bounds bundle with minDepth=0 to fail closed, got %+v", vr)
	}
}
