package memrepo

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/store"
	verifycore "github.com/kryptokrates/nektar-core/archive"
)

func mutateZIPEntry(t *testing.T, zipBytes []byte, mutateFn func(name string, data []byte) ([]byte, bool), injectName string, injectData []byte) []byte {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		t.Fatalf("open zip: %v", err)
	}
	var out bytes.Buffer
	zw := zip.NewWriter(&out)
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatalf("open entry %s: %v", f.Name, err)
		}
		var b bytes.Buffer
		if _, err := b.ReadFrom(rc); err != nil {
			t.Fatalf("read entry %s: %v", f.Name, err)
		}
		_ = rc.Close()
		data := b.Bytes()
		if mutateFn != nil {
			if next, ok := mutateFn(f.Name, data); ok {
				data = next
			}
		}
		w, err := zw.Create(f.Name)
		if err != nil {
			t.Fatalf("create entry %s: %v", f.Name, err)
		}
		if _, err := w.Write(data); err != nil {
			t.Fatalf("write entry %s: %v", f.Name, err)
		}
	}
	if injectName != "" {
		w, err := zw.Create(injectName)
		if err != nil {
			t.Fatalf("create injected %s: %v", injectName, err)
		}
		if _, err := w.Write(injectData); err != nil {
			t.Fatalf("write injected %s: %v", injectName, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close mutated zip: %v", err)
	}
	return out.Bytes()
}

func TestOpenMemoryArchiveZIPReadableDeterministicAndTamperEvident(t *testing.T) {
	ctx := context.Background()
	priv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatalf("new key: %v", err)
	}
	pubHex := hex.EncodeToString(priv.PubKey().Compressed())

	noteText := []byte("Customer #4821 is approved for a $500 billing credit under voucher policy v2.3.")
	provObj := core.Provenance{Source: "cli", Time: 1710000000, ModelID: "human", SignerPub: pubHex}
	provSigObj, err := priv.Sign(core.ProvenanceDigest(noteText, provObj))
	if err != nil {
		t.Fatalf("sign provenance: %v", err)
	}
	provObj.Signature = provSigObj.Serialize()
	prov := core.SerializeProvenance(provObj)
	hdp := core.ComputeHDPV2(noteText, provObj)
	mpeRoot := core.SHA256([]byte("mpe-test"))
	contentSum := sha256.Sum256(noteText)
	leaf := core.ComputeLeaf(core.Fragment{
		HDP:           hdp,
		MPERoot:       mpeRoot,
		ContentSHA256: contentSum[:],
	})

	capObj := &MemoryCapsule{
		Format:     verifycore.ArchiveFormatV2,
		Network:    "testnet",
		Repo:       "refund-policy",
		Branch:     "main",
		OwnerPub:   pubHex,
		ExportedAt: 1710000000,
		Fragments: []store.FragmentRecord{
			{
				Shard:         "refund-policy",
				Seq:           1,
				Path:          "policy/refund.md",
				HDP:           core.ToHex(hdp),
				Leaf:          core.ToHex(leaf),
				MPERoot:       core.ToHex(mpeRoot),
				ContentSHA256: hex.EncodeToString(contentSum[:]),
				Data:          noteText,
				Provenance:    prov,
				BatchN:        -1,
				LeafIndex:     -1,
				CreatedAt:     1710000000,
			},
		},
	}

	encOpts := CapsuleEncodeOpts{
		SelfContained: true,
		SignerPub:     pubHex,
		SignDigest: func(digest []byte) ([]byte, error) {
			sig, sErr := priv.Sign(digest)
			if sErr != nil {
				return nil, sErr
			}
			return sig.Serialize(), nil
		},
	}

	zipA, err := EncodeCapsuleWithOpts(capObj, encOpts)
	if err != nil {
		t.Fatalf("EncodeCapsuleWithOpts A: %v", err)
	}
	zipB, err := EncodeCapsuleWithOpts(capObj, encOpts)
	if err != nil {
		t.Fatalf("EncodeCapsuleWithOpts B: %v", err)
	}
	if !bytes.Equal(zipA, zipB) {
		t.Fatal("expected deterministic byte-identical .zip output for identical Space")
	}
	if !IsArchiveBytes(zipA) || !verifycore.IsNektarArchiveZIP(zipA) {
		t.Fatal("expected IsArchiveBytes and IsNektarArchiveZIP to recognize exported .zip")
	}

	// 1. Standard ZIP inspection: README.md, MEMORY.md, and plain Markdown note exist cleanly.
	zr, err := zip.NewReader(bytes.NewReader(zipA), int64(len(zipA)))
	if err != nil {
		t.Fatalf("standard zip.NewReader failed: %v", err)
	}
	entryNames := map[string]bool{}
	for _, f := range zr.File {
		entryNames[f.Name] = true
	}
	for _, want := range []string{"README.md", "MEMORY.md", "notes/policy/refund.md", ".nektar/manifest.json", ".nektar/proof.json"} {
		if !entryNames[want] {
			t.Fatalf("expected standard ZIP entry %q, got %v", want, entryNames)
		}
	}

	// 2. Standalone verifycore offline verification (exact same code as `nektar verify` & browser WASM).
	vRep, err := verifycore.VerifySpaceArchive(ctx, zipA, verifycore.ArchiveVerifyOptions{
		OfflineStructural: true,
		RequireSignature:  true,
		ExpectedNetwork:   "testnet",
	})
	if err != nil {
		t.Fatalf("VerifySpaceArchive err: %v", err)
	}
	if !vRep.OK || !vRep.ManifestSigned || vRep.NotesVerified != 1 || len(vRep.Notes) != 1 {
		t.Fatalf("expected valid signed archive report with 1 note, got %+v", vRep)
	}
	if !strings.Contains(vRep.Notes[0].Text, "$500 billing credit") {
		t.Fatalf("expected hydrated Markdown note text, got %q", vRep.Notes[0].Text)
	}

	// 3. 1-byte edit to notes/policy/refund.md MUST fail verification immediately!
	tamperedNoteZip := mutateZIPEntry(t, zipA, func(name string, data []byte) ([]byte, bool) {
		if name == "notes/policy/refund.md" {
			return bytes.Replace(data, []byte("$500"), []byte("$900"), 1), true
		}
		return nil, false
	}, "", nil)
	badRep, _ := verifycore.VerifySpaceArchive(ctx, tamperedNoteZip, verifycore.ArchiveVerifyOptions{OfflineStructural: true})
	if badRep.OK || badRep.Verdict != "red" {
		t.Fatalf("expected RED verdict on 1-byte Markdown note edit, got %+v", badRep)
	}
	if _, err := DecodeCapsule(tamperedNoteZip); err == nil {
		t.Fatal("expected DecodeCapsule to reject tampered .md note inside .zip")
	}

	// 4. Injecting an unlisted file MUST fail closed!
	injectedZip := mutateZIPEntry(t, zipA, nil, "notes/injected.md", []byte("unlisted spoof"))
	injRep, _ := verifycore.VerifySpaceArchive(ctx, injectedZip, verifycore.ArchiveVerifyOptions{OfflineStructural: true})
	if injRep.OK || injRep.Verdict != "red" {
		t.Fatalf("expected RED verdict on injected unlisted file, got %+v", injRep)
	}

	// 5. Flat Markdown export works cleanly.
	md, err := WriteFlatMarkdown(capObj, bstack.NewMemoryObjectStore())
	if err != nil {
		t.Fatalf("WriteFlatMarkdown: %v", err)
	}
	if !strings.Contains(string(md), "# refund-policy") || !strings.Contains(string(md), "$500 billing credit") {
		t.Fatalf("unexpected flat markdown output:\n%s", string(md))
	}
}
