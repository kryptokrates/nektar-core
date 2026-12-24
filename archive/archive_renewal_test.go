package archive

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"

	"github.com/kryptokrates/nektar-core/core"

	"github.com/kryptokrates/nektar-core/protocol"
)

func buildTestLocalSignedZip(t *testing.T, priv *ec.PrivateKey, noteText string, notBeforeH uint32, notBeforeHash string) []byte {
	t.Helper()
	pubHex := hex.EncodeToString(priv.PubKey().Compressed())
	data := []byte(noteText)
	prov := core.Provenance{
		Source:             "test",
		Time:               1766400000,
		ModelID:            "nektar/test",
		SignerPub:          pubHex,
		NotBeforeHeight:    notBeforeH,
		NotBeforeBlockHash: notBeforeHash,
	}
	sig, err := priv.Sign(core.ProvenanceDigest(data, prov))
	if err != nil {
		t.Fatalf("sign prov: %v", err)
	}
	prov.Signature = sig.Serialize()
	provBytes := core.SerializeProvenance(prov)
	hdp := core.ComputeHDPV2(data, prov)
	contentSum := sha256.Sum256(data)
	mpeRoot := core.DSHA256([]byte("mpe-test"))
	leaf := core.ComputeLeaf(core.Fragment{
		HDP:           hdp,
		MPERoot:       mpeRoot,
		ContentSHA256: contentSum[:],
	})

	proofDoc := ArchiveProofDoc{
		Fragments: []ArchiveFragmentProof{{
			Shard:         "demo",
			Seq:           1,
			HDP:           hex.EncodeToString(hdp),
			Leaf:          hex.EncodeToString(leaf),
			Provenance:    provBytes,
			Level:         0,
			BatchN:        -1,
			Path:          "notes/hello.md",
			ContentSHA256: hex.EncodeToString(contentSum[:]),
			MPERoot:       hex.EncodeToString(mpeRoot),
			CreatedAt:     1766400000,
		}},
		FragmentFiles: map[int64]string{1: "notes/hello.md"},
	}
	proofJSON, _ := json.Marshal(proofDoc)
	proofSum := sha256.Sum256(proofJSON)

	manifest := ArchiveManifest{
		Format:     ArchiveFormatV2,
		Network:    "main",
		Space:      "demo",
		Branch:     "main",
		ExportedAt: 1766400001,
		Files: map[string]string{
			"notes/hello.md": hex.EncodeToString(contentSum[:]),
			ArchiveProofPath: hex.EncodeToString(proofSum[:]),
		},
		SignerPub: pubHex,
		TruthNote: archiveTruthNote,
	}
	mDig, err := ArchiveManifestDigest(manifest)
	if err != nil {
		t.Fatalf("manifest digest: %v", err)
	}
	mSig, err := priv.Sign(mDig)
	if err != nil {
		t.Fatalf("sign manifest: %v", err)
	}
	manifest.Signature = hex.EncodeToString(mSig.Serialize())
	manifestJSON, _ := json.Marshal(manifest)

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, entry := range []struct {
		name string
		raw  []byte
	}{
		{ArchiveManifestPath, manifestJSON},
		{ArchiveProofPath, proofJSON},
		{"notes/hello.md", data},
	} {
		w, _ := zw.Create(entry.name)
		_, _ = w.Write(entry.raw)
	}
	_ = zw.Close()
	return buf.Bytes()
}

func TestArchiveRenewalAndHonestFinality(t *testing.T) {
	oldKey, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatalf("old key: %v", err)
	}
	newKey, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatalf("new key: %v", err)
	}
	tipHash := strings.Repeat("cd", 32)
	priorZip := buildTestLocalSignedZip(t, oldKey, "# Ship Log\nVerified tests passed.", 980100, tipHash)

	// 1. Unanchored archive reports amber + local_signed + LatencyNote + NotBeforeMinHeight.
	baseRep, err := VerifySpaceArchive(context.Background(), priorZip, ArchiveVerifyOptions{OfflineStructural: true, RequireSignature: true})
	if err != nil {
		t.Fatalf("verify prior: %v", err)
	}
	if !baseRep.OK || baseRep.Verdict != "amber" || baseRep.Finality != "local_signed" {
		t.Fatalf("expected ok amber local_signed, got %+v", baseRep)
	}
	if baseRep.LatencyNote == "" || baseRep.NotBeforeMinHeight != 980100 {
		t.Fatalf("expected LatencyNote and NotBeforeMinHeight=980100, got %+v", baseRep)
	}

	// 2. Wrap prior archive in RFC-4998-style evidence renewal under newKey.
	priorSum := sha256.Sum256(priorZip)
	rec := ArchiveRenewalRecord{
		Version:            1,
		Format:             ArchiveRenewalFormatV1,
		PriorArchiveSHA256: hex.EncodeToString(priorSum[:]),
		PriorFormat:        ArchiveFormatV2,
		RenewedAtUnix:      1766500000,
		Reason:             protocol.ReanchorEvidenceRenewal,
		NotBeforeHeight:    980500,
		NotBeforeBlockHash: strings.Repeat("ef", 32),
		SignerPub:          hex.EncodeToString(newKey.PubKey().Compressed()),
	}
	dig, err := ArchiveRenewalDigest(rec)
	if err != nil {
		t.Fatalf("renewal digest: %v", err)
	}
	sig, err := newKey.Sign(dig)
	if err != nil {
		t.Fatalf("sign renewal: %v", err)
	}
	rec.Signature = hex.EncodeToString(sig.Serialize())

	renewedZip, err := BuildRenewedSpaceArchive(priorZip, rec)
	if err != nil {
		t.Fatalf("BuildRenewedSpaceArchive: %v", err)
	}
	if !IsNektarArchiveZIP(renewedZip) {
		t.Fatalf("IsNektarArchiveZIP must recognize renewed archives")
	}
	renRep, err := VerifySpaceArchive(context.Background(), renewedZip, ArchiveVerifyOptions{OfflineStructural: true, RequireSignature: true})
	if err != nil {
		t.Fatalf("verify renewed: %v", err)
	}
	if !renRep.OK || renRep.RenewalsVerified != 1 || renRep.NotesVerified != 1 || renRep.NotBeforeMinHeight != 980100 {
		t.Fatalf("unexpected renewed report: %+v", renRep)
	}

	// 3. Tampering inner prior archive bytes must fail closed.
	var tamperedBuf bytes.Buffer
	zw := zip.NewWriter(&tamperedBuf)
	recJSON, _ := json.Marshal(rec)
	w1, _ := zw.Create(ArchiveRenewalPath)
	_, _ = w1.Write(recJSON)
	badPrior := append([]byte(nil), priorZip...)
	badPrior[len(badPrior)-1] ^= 0xff
	w2, _ := zw.Create(ArchivePriorZipPath)
	_, _ = w2.Write(badPrior)
	_ = zw.Close()

	badRep, err := VerifySpaceArchive(context.Background(), tamperedBuf.Bytes(), ArchiveVerifyOptions{OfflineStructural: true})
	if err != nil {
		t.Fatalf("verify tampered renewed: %v", err)
	}
	if badRep.OK || badRep.Verdict != "red" {
		t.Fatalf("expected red rejection for tampered inner archive, got %+v", badRep)
	}
}
