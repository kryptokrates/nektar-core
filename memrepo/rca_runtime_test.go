package memrepo

import (
	"bytes"
	"strings"
	"testing"

	"github.com/kryptokrates/nektar-core/bstack"
)

func TestRCA_GitOIDImmutableAcrossAnchoringAndNotesRef(t *testing.T) {
	objs := bstack.NewMemoryObjectStore()
	b, _, err := BuildBlob(objs, "README.md", "text/markdown", []byte("hello immutable git oid\n"), false)
	if err != nil {
		t.Fatal(err)
	}
	tr, err := BuildTree([]TreeEntry{{
		Mode: "100644", Path: b.Path, BlobHash: b.BlobHash, MediaType: b.MediaType, Size: b.Size, ContentSHA256: b.ContentSHA256,
	}})
	if err != nil {
		t.Fatal(err)
	}
	cUnanchored, err := FinalizeCommit(CommitObject{
		Version: 1, Repo: "r", Branch: "main", TreeHash: tr.TreeHash, AuthorPub: "02abcdef1234567890", ModelID: "nektar/v0.1", Message: "init", Timestamp: 1700000000, AnchorN: -1,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}

	trees := map[string]TreeObject{tr.TreeHash: *tr}
	blobs := map[string]BlobObject{b.BlobHash: *b}
	branches := []BranchRef{{Repo: "r", Branch: "main", HeadCommit: cUnanchored.CommitHash}}

	projBefore, err := BuildGoGitRepo([]CommitObject{cUnanchored}, trees, blobs, branches, nil, objs)
	if err != nil {
		t.Fatal(err)
	}
	oidBefore := projBefore.GitByNektar[cUnanchored.CommitHash]

	// Anchor the commit (mutating only AnchorTxID & AnchorN) -> Git commit SHA-1 MUST NOT change!
	cAnchored := cUnanchored
	cAnchored.AnchorTxID = "aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111"
	cAnchored.AnchorN = 0

	projAfter, err := BuildGoGitRepo([]CommitObject{cAnchored}, trees, blobs, branches, nil, objs)
	if err != nil {
		t.Fatal(err)
	}
	oidAfter := projAfter.GitByNektar[cAnchored.CommitHash]
	if oidBefore != oidAfter {
		t.Fatalf("Git commit OID mutated after anchoring! before=%s after=%s", oidBefore, oidAfter)
	}

	// Verify anchor metadata is exposed cleanly via refs/notes/nektar!
	notes, ok := projAfter.Notes["refs/notes/nektar"]
	if !ok {
		t.Fatalf("expected refs/notes/nektar notes map after anchoring")
	}
	noteContent, ok := notes[oidAfter.String()]
	if !ok {
		t.Fatalf("expected note entry for %s in refs/notes/nektar", oidAfter.String())
	}
	if !strings.Contains(noteContent, "BSV-Anchor-UTXO: "+cAnchored.AnchorTxID+":0") {
		t.Fatalf("expected BSV-Anchor-UTXO in note, got %q", noteContent)
	}
}

func TestRCA_BuildEncryptedBlobZeroPlaintext(t *testing.T) {
	b, err := BuildEncryptedBlobWithMeta("secrets/key.bin", "application/octet-stream", 1024, "deadbeef", "", "grp1", 1, 0, []byte(`{"ct":"abc"}`), 0, "")
	if err != nil {
		t.Fatal(err)
	}
	if !b.Encrypted || len(b.Inline) != 0 || b.ChirpURL != "" || b.BorgGroup != "grp1" || !bytes.Equal(b.KeyedMeta, []byte(`{"ct":"abc"}`)) {
		t.Fatalf("unexpected encrypted blob: %+v", b)
	}
}
