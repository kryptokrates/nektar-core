package archive

import (
	"archive/zip"
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestArchiveHelpersAndPathTraversalDefense(t *testing.T) {
	for _, good := range []string{"MEMORY.md", "notes/000001.md", ".nektar/manifest.json"} {
		if err := validateArchiveEntryPath(good); err != nil {
			t.Fatalf("expected valid path %q, got %v", good, err)
		}
	}
	for _, bad := range []string{"", "../etc/passwd", "notes/../../secret", "/abs/path.md", `win\path.md`, "a\x00b.md"} {
		if err := validateArchiveEntryPath(bad); err == nil {
			t.Fatalf("SECURITY FAILURE: path traversal/unsafe entry %q was accepted", bad)
		}
	}

	if !IsSystemShard("__ontology__") || !IsSystemShard("__policies__") || IsSystemShard("finance") {
		t.Fatal("IsSystemShard classification mismatch")
	}

	d1 := RevocationKeyDigest("Key-A")
	d2 := RevocationKeyDigest("  key-a  ")
	if d1 != d2 {
		t.Fatal("RevocationKeyDigest must normalize case and whitespace")
	}

	h1 := ComputeJointPolicyHash(strings.Repeat("a", 64), strings.Repeat("b", 64))
	h2 := ComputeJointPolicyHash(strings.Repeat("a", 64), strings.Repeat("b", 64))
	if h1 != h2 || len(h1) != 64 {
		t.Fatalf("ComputeJointPolicyHash unexpected: %q vs %q", h1, h2)
	}
	if got := ComputeJointPolicyHash("", strings.Repeat("b", 64)); got != strings.Repeat("b", 64) {
		t.Fatalf("ComputeJointPolicyHash empty policyHash fallback mismatch: %q", got)
	}
	if IsNektarArchiveZIP([]byte("not a zip")) {
		t.Fatal("expected non-zip bytes to return false from IsNektarArchiveZIP")
	}
}

func FuzzVerifySpaceArchive(f *testing.F) {
	var emptyZip bytes.Buffer
	zw := zip.NewWriter(&emptyZip)
	_ = zw.Close()
	f.Add(emptyZip.Bytes())
	f.Add([]byte("PK\x03\x04corrupt"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, raw []byte) {
		rep, err := VerifySpaceArchive(context.Background(), raw, ArchiveVerifyOptions{OfflineStructural: true})
		if err == nil && rep != nil && rep.OK && rep.HeadCommit == "" && len(rep.Notes) == 0 && rep.Format == "" {
			t.Fatal("SECURITY FAILURE: empty/corrupt archive verified OK without format")
		}
	})
}
