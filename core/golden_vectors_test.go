package core_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/lattice"
	"github.com/kryptokrates/nektar-core/protocol"
)

type goldenVectors struct {
	ComputeLeaf struct {
		TagLeafHex     string `json:"tagLeafHex"`
		HDP            string `json:"hdp"`
		EH             string `json:"eh"`
		MPERoot        string `json:"mpeRoot"`
		ContentSHA256  string `json:"contentSha256"`
		CommitHash     string `json:"commitHash"`
		TransitionHash string `json:"transitionHash"`
		RecordClass    string `json:"recordClass"`
		Level          int    `json:"level"`
		Public         bool   `json:"public"`
		Tainted        bool   `json:"tainted"`
		Distilled      bool   `json:"distilled"`
		DeltaPatchHash string `json:"deltaPatchHash"`
		ExpectedLeaf   string `json:"expectedLeaf"`
	} `json:"computeLeaf"`
	Block977626 struct {
		BatchMetaJSON string `json:"batchMetaJson"`
		RootHex       string `json:"rootHex"`
		ExpectedQ0    string `json:"expectedQ0"`
	} `json:"block977626"`
	GGMCover struct {
		MasterSeedHex string                   `json:"masterSeedHex"`
		MinEpoch      uint64                   `json:"minEpoch"`
		MaxEpoch      uint64                   `json:"maxEpoch"`
		Nodes         []lattice.GGMSubtreeSeed `json:"nodes"`
		SampleEpoch   uint64                   `json:"sampleEpoch"`
		SampleKeyHex  string                   `json:"sampleKeyHex"`
	} `json:"ggmCover"`
}

func TestGoldenVectorsParity(t *testing.T) {
	vecPath := filepath.Join("..", "testdata", "golden_vectors", "vectors.json")
	f := core.Fragment{
		HDP:            core.SHA256([]byte("gv-hdp")),
		MPERoot:        core.SHA256([]byte("gv-mpe")),
		ContentSHA256:  core.SHA256([]byte("gv-content")),
		CommitHash:     core.SHA256([]byte("gv-commit")),
		TransitionHash: core.SHA256([]byte("gv-transition")),
		RecordClass:    core.RecordClassFragment,
		Level:          25,
		Public:         false,
		Tainted:        true,
		Distilled:      false,
		DeltaPatchHash: core.SHA256([]byte("gv-delta")),
	}
	eh := core.SHA256([]byte("gv-ciphertext"))
	leafHex := core.ToHex(core.ComputeLeafWithEH(f, eh))

	raw977626 := `{"v":2,"treeHash":"7277c589b05638c922e1bc7c0064d72422ed8a605c82c39509c114d5508bd1ce","policyHash":"b291f9823e747dd22fa72c96dc6dd7855d192d551952e8305564f8b6e742df4b","headStepStateQ":"8e31db6899e04cb7752ac9ceefe5d3e0fc22ce34f978179b5209b056376d37c0","zkRoot":"13588f03571dadecc608641b2e0428a5e0d155e76fb1681efe67b62f1a04c7d7","prevStateQ":"0000000000000000000000000000000000000000000000000000000000000000","mmrRoot":"14873db2e975958739bd0ab9ed94a490435bdb498059004ccf14079b669a495e"}`
	metaHash, ok := protocol.RecomputeBatchMetaHash([]byte(raw977626))
	if !ok {
		t.Fatal("RecomputeBatchMetaHash failed on block #977626")
	}
	rootB, _ := hex.DecodeString("14873db2e975958739bd0ab9ed94a490435bdb498059004ccf14079b669a495e")
	q0Hex := core.ToHex(core.ChainStateQ(core.Zero32Bytes(), rootB, metaHash, rootB))

	var master [32]byte
	for i := range master {
		master[i] = byte(i + 1)
	}
	cover, err := lattice.CoverGGMEpochInterval(master, 3, 10)
	if err != nil {
		t.Fatalf("CoverGGMEpochInterval: %v", err)
	}
	sampleKey, okCover, err := lattice.DeriveFromGGMCover(cover, "main", 7)
	if err != nil || !okCover {
		t.Fatalf("DeriveFromGGMCover: ok=%v err=%v", okCover, err)
	}

	var gv goldenVectors
	gv.ComputeLeaf.TagLeafHex = hex.EncodeToString(core.TagLeaf)
	gv.ComputeLeaf.HDP = core.ToHex(f.HDP)
	gv.ComputeLeaf.EH = core.ToHex(eh)
	gv.ComputeLeaf.MPERoot = core.ToHex(f.MPERoot)
	gv.ComputeLeaf.ContentSHA256 = core.ToHex(f.ContentSHA256)
	gv.ComputeLeaf.CommitHash = core.ToHex(f.CommitHash)
	gv.ComputeLeaf.TransitionHash = core.ToHex(f.TransitionHash)
	gv.ComputeLeaf.RecordClass = f.RecordClass
	gv.ComputeLeaf.Level = f.Level
	gv.ComputeLeaf.Public = f.Public
	gv.ComputeLeaf.Tainted = f.Tainted
	gv.ComputeLeaf.Distilled = f.Distilled
	gv.ComputeLeaf.DeltaPatchHash = core.ToHex(f.DeltaPatchHash)
	gv.ComputeLeaf.ExpectedLeaf = leafHex
	gv.Block977626.BatchMetaJSON = raw977626
	gv.Block977626.RootHex = "14873db2e975958739bd0ab9ed94a490435bdb498059004ccf14079b669a495e"
	gv.Block977626.ExpectedQ0 = q0Hex
	gv.GGMCover.MasterSeedHex = hex.EncodeToString(master[:])
	gv.GGMCover.MinEpoch = 3
	gv.GGMCover.MaxEpoch = 10
	gv.GGMCover.Nodes = cover
	gv.GGMCover.SampleEpoch = 7
	gv.GGMCover.SampleKeyHex = hex.EncodeToString(sampleKey[:])

	wantBytes, err := json.MarshalIndent(gv, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	wantBytes = append(wantBytes, '\n')
	if os.Getenv("UPDATE_GOLDEN_VECTORS") == "1" {
		if err := os.MkdirAll(filepath.Dir(vecPath), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(vecPath, wantBytes, 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	gotBytes, err := os.ReadFile(vecPath)
	if err != nil {
		t.Fatalf("read %s: %v (run with UPDATE_GOLDEN_VECTORS=1 to generate)", vecPath, err)
	}
	if !bytes.Equal(bytes.ReplaceAll(gotBytes, []byte("\r\n"), []byte("\n")), wantBytes) {
		t.Fatalf("golden vectors drifted from %s", vecPath)
	}
}
