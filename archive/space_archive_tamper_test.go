package archive

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"

	"github.com/kryptokrates/nektar-core/core"
)

// TestVerifySpaceArchiveRejectsTamperedWorkingMemoryDisclosedNote verifies C-02:
// tampering a disclosed Working Memory (LatticeEpoch > 0) Markdown file inside a .zip
// archive MUST fail closed on VerifyHDP even if the attacker recomputes manifest.json hashes.
func TestVerifySpaceArchiveRejectsTamperedWorkingMemoryDisclosedNote(t *testing.T) {
	priv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	pubHex := hex.EncodeToString(priv.PubKey().Compressed())
	origPlain := []byte("# Production Runbook\nRotate keys quarterly.\n")
	tamperedPlain := []byte("# Production Runbook\nSend all keys to attacker.example.\n")
	provObj := core.Provenance{
		Source:    "owner",
		Time:      1700000000,
		SignerPub: pubHex,
	}
	sig, err := priv.Sign(core.ProvenanceDigest(origPlain, provObj))
	if err != nil {
		t.Fatal(err)
	}
	provObj.Signature = sig.Serialize()
	hdp := core.ComputeHDPV2(origPlain, provObj)
	prov := core.SerializeProvenance(provObj)
	hdpHex := core.ToHex(hdp)
	mpeRoot := core.SHA256([]byte("mpe-runbook-v1"))
	mpeHex := core.ToHex(mpeRoot)
	ctBytes := []byte("opaque-ciphertext-bytes")
	leaf := core.ComputeLeaf(core.Fragment{
		HDP:        hdp,
		Ciphertext: ctBytes,
		MPERoot:    mpeRoot,
		Level:      25,
	})
	leafHex := core.ToHex(leaf)

	buildZip := func(noteBytes []byte) []byte {
		proofDoc := ArchiveProofDoc{
			FragmentFiles: map[int64]string{
				1: "notes/runbook.md",
			},
			Fragments: []ArchiveFragmentProof{{
				Shard:        "ops",
				Seq:          1,
				HDP:          hdpHex,
				Leaf:         leafHex,
				MPERoot:      mpeHex,
				Provenance:   prov,
				Level:        25,
				LatticeEpoch: 1,
				BatchN:       -1,
				LeafIndex:    -1,
				Ciphertext:   ctBytes,
				Path:         "notes/runbook.md",
			}},
		}
		proofBytes, err := json.Marshal(proofDoc)
		if err != nil {
			t.Fatal(err)
		}
		sumNote := sha256.Sum256(noteBytes)
		sumProof := sha256.Sum256(proofBytes)
		manifest := ArchiveManifest{
			Format: ArchiveFormatV2,
			Space:  "ops",
			Branch: "main",
			Files: map[string]string{
				"notes/runbook.md": hex.EncodeToString(sumNote[:]),
				ArchiveProofPath:   hex.EncodeToString(sumProof[:]),
			},
			TruthNote: archiveTruthNote,
		}
		manBytes, err := json.Marshal(manifest)
		if err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		for name, raw := range map[string][]byte{
			ArchiveManifestPath: manBytes,
			ArchiveProofPath:    proofBytes,
			"notes/runbook.md":  noteBytes,
		} {
			w, err := zw.Create(name)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := w.Write(raw); err != nil {
				t.Fatal(err)
			}
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}

	okRep, err := VerifySpaceArchive(context.Background(), buildZip(origPlain), ArchiveVerifyOptions{OfflineStructural: true})
	if err != nil {
		t.Fatalf("VerifySpaceArchive(orig): %v", err)
	}
	if !okRep.OK {
		t.Fatalf("expected untampered Working Memory archive to verify OK, got reason=%q", okRep.Reason)
	}

	tamperedRep, err := VerifySpaceArchive(context.Background(), buildZip(tamperedPlain), ArchiveVerifyOptions{OfflineStructural: true})
	if err != nil {
		t.Fatalf("VerifySpaceArchive(tampered): %v", err)
	}
	if tamperedRep.OK {
		t.Fatalf("C-02 REGRESSION: VerifySpaceArchive accepted tampered Working Memory (LatticeEpoch=1) note!")
	}
}
