package contracts

import (
	"context"
	"encoding/json"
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

func FuzzVerifySaleOfferV2V3(f *testing.F) {
	f.Add([]byte(`{"version":2,"priceSats":10,"expiresAt":1}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 8192 {
			return
		}
		var offer KeyedSaleOffer
		if err := json.Unmarshal(data, &offer); err == nil {
			_ = VerifySaleOffer(&offer, "", "")
		}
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
