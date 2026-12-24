package protocol

import (
	"encoding/hex"
	"strings"
	"testing"

	"github.com/kryptokrates/nektar-core/core"
)

func TestRecomputeBatchMetaHash_LegacyMainnetV2Compat(t *testing.T) {
	// Golden vector from real BSV Mainnet block #977626 (bought/mainnet-v1 anchor n=0).
	raw := []byte(`{"v":2,"treeHash":"7277c589b05638c922e1bc7c0064d72422ed8a605c82c39509c114d5508bd1ce","policyHash":"b291f9823e747dd22fa72c96dc6dd7855d192d551952e8305564f8b6e742df4b","headStepStateQ":"8e31db6899e04cb7752ac9ceefe5d3e0fc22ce34f978179b5209b056376d37c0","zkRoot":"13588f03571dadecc608641b2e0428a5e0d155e76fb1681efe67b62f1a04c7d7","prevStateQ":"0000000000000000000000000000000000000000000000000000000000000000","mmrRoot":"14873db2e975958739bd0ab9ed94a490435bdb498059004ccf14079b669a495e"}`)
	metaHash, ok := RecomputeBatchMetaHash(raw)
	if !ok {
		t.Fatalf("RecomputeBatchMetaHash(v2) returned ok=false")
	}
	rootBytes, _ := hex.DecodeString("14873db2e975958739bd0ab9ed94a490435bdb498059004ccf14079b669a495e")
	gotQ := core.ChainStateQ(core.Zero32Bytes(), rootBytes, metaHash, rootBytes)
	wantQ := "fe8f8d71d62b090e1cba79fae3b780ae2a0b49fef747b9f5fb8e1cbdb821e0a2"
	if !strings.EqualFold(core.ToHex(gotQ), wantQ) {
		t.Fatalf("v2 StateHash Q_0 mismatch: got %s want %s", core.ToHex(gotQ), wantQ)
	}
}
