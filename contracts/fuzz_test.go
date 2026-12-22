package contracts

import (
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/kryptokrates/nektar-core/core"
)

// FuzzVerifyFragment exercises ProofBundle verification against malformed sizes, paths, and BEEFs (F-07, F-08).
func FuzzVerifyFragment(f *testing.F) {
	seed, _ := json.Marshal(ProofBundle{
		Version:   1,
		Shard:     hex.EncodeToString(make([]byte, 20)),
		N:         0,
		Size:      1,
		Leaf:      hex.EncodeToString(core.SHA256([]byte("leaf"))),
		LeafIndex: 0,
	})
	f.Add(seed)
	f.Add([]byte(`{"version":1,"size":18446744073709551615,"leafIndex":-1,"path":["aa"]}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		var pb ProofBundle
		if err := json.Unmarshal(raw, &pb); err != nil {
			return
		}
		_ = VerifyFragment(pb, nil)
		_ = VerifyFragmentStructural(pb)
	})
}
