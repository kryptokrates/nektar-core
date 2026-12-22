package memrepo

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"maps"
	"testing"

	"pgregory.net/rapid"

	"github.com/kryptokrates/nektar-core/store"
)

type gitDAGSM struct {
	db       *store.DB
	repo     string
	branches map[string]string
	files    map[string]map[string][]byte
	seq      int64
}

func (m *gitDAGSM) init(t *rapid.T) {
	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open memory store: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	m.db = db
	m.repo = "rapid-mem"
	m.branches = make(map[string]string)
	m.files = map[string]map[string][]byte{"main": make(map[string][]byte)}
	m.commitBranch(t, "main", "init", nil)
}

func (m *gitDAGSM) commitBranch(t *rapid.T, branch, msg string, extraParents []string) {
	fmap := m.files[branch]
	entries := make([]TreeEntry, 0, len(fmap))
	for p, raw := range fmap {
		b, _, err := BuildBlob(nil, p, "text/plain", raw, false)
		if err != nil {
			t.Fatalf("BuildBlob(%s): %v", p, err)
		}
		bBytes, err := EncodeBlobObjectCBOR(*b)
		if err != nil {
			t.Fatalf("EncodeBlobObjectCBOR: %v", err)
		}
		if err := m.db.PutMemObject(b.BlobHash, "blob", bBytes, 1); err != nil {
			t.Fatalf("PutMemObject blob: %v", err)
		}
		entries = append(entries, TreeEntry{Path: b.Path, BlobHash: b.BlobHash, Size: b.Size, MediaType: b.MediaType, Mode: "100644"})
	}
	var rootTree *TreeObject
	if len(entries) >= 8 {
		sharded, buckets, err := BuildShardedTree(entries)
		if err != nil {
			t.Fatalf("BuildShardedTree: %v", err)
		}
		for bh, bt := range buckets {
			btBytes, err := EncodeTreeObjectCBOR(bt)
			if err != nil {
				t.Fatalf("EncodeTreeObjectCBOR bucket: %v", err)
			}
			if err := m.db.PutMemObject(bh, "tree", btBytes, 1); err != nil {
				t.Fatalf("PutMemObject bucket: %v", err)
			}
		}
		rootTree = sharded
	} else {
		flat, err := BuildTree(entries)
		if err != nil {
			t.Fatalf("BuildTree: %v", err)
		}
		rootTree = flat
	}
	tBytes, err := EncodeTreeObjectCBOR(*rootTree)
	if err != nil {
		t.Fatalf("EncodeTreeObjectCBOR root: %v", err)
	}
	if err := m.db.PutMemObject(rootTree.TreeHash, "tree", tBytes, 1); err != nil {
		t.Fatalf("PutMemObject root: %v", err)
	}

	var parents []ParentRef
	if cur := m.branches[branch]; cur != "" {
		parents = append(parents, ParentRef{CommitHash: cur})
	}
	for _, ep := range extraParents {
		if ep != "" && (len(parents) == 0 || parents[0].CommitHash != ep) {
			parents = append(parents, ParentRef{CommitHash: ep})
		}
	}
	m.seq++
	c := CommitObject{
		Repo:      m.repo,
		Branch:    branch,
		Seq:       m.seq,
		TreeHash:  rootTree.TreeHash,
		Parents:   parents,
		AuthorPub: "02" + fmt.Sprintf("%064x", 1),
		ModelID:   "rapid-test",
		Message:   msg,
		Timestamp: 1700000000 + m.seq,
	}
	ch, err := ComputeCommitHash(c)
	if err != nil {
		t.Fatalf("ComputeCommitHash: %v", err)
	}
	c.CommitHash = ch
	pJSON, _ := json.Marshal(parents)
	if err := m.db.SaveMemCommit(store.MemCommitRow{
		CommitHash:  ch,
		Repo:        m.repo,
		Branch:      branch,
		Seq:         m.seq,
		TreeHash:    rootTree.TreeHash,
		MPERoot:     rootTree.TreeHash,
		ParentsJSON: pJSON,
		AuthorPub:   c.AuthorPub,
		ModelID:     c.ModelID,
		Message:     msg,
		Timestamp:   c.Timestamp,
	}); err != nil {
		t.Fatalf("SaveMemCommit: %v", err)
	}
	if err := m.db.UpsertMemBranch(store.MemBranchRow{
		Repo:       m.repo,
		Branch:     branch,
		HeadCommit: ch,
		UpdatedAt:  c.Timestamp,
	}); err != nil {
		t.Fatalf("UpsertMemBranch: %v", err)
	}
	m.branches[branch] = ch
}

func (m *gitDAGSM) WriteFile(t *rapid.T) {
	bNames := make([]string, 0, len(m.files))
	for b := range m.files {
		bNames = append(bNames, b)
	}
	br := rapid.SampledFrom(bNames).Draw(t, "branch")
	pathIdx := rapid.IntRange(0, 14).Draw(t, "pathIdx")
	path := fmt.Sprintf("docs/note-%02d.txt", pathIdx)
	content := rapid.StringN(1, 200, 200).Draw(t, "content")

	old := m.files[br][path]
	newBytes := []byte(content)
	if len(old) > 0 {
		dp, err := ComputeDelta(old, newBytes)
		if err != nil {
			t.Fatalf("ComputeDelta: %v", err)
		}
		gotNew, err := ApplyDelta(old, dp)
		if err != nil || !bytes.Equal(gotNew, newBytes) {
			t.Fatalf("ApplyDelta forward mismatch: err=%v", err)
		}
		inv, err := InvertDelta(dp)
		if err != nil {
			t.Fatalf("InvertDelta: %v", err)
		}
		gotOld, err := ApplyDelta(newBytes, inv)
		if err != nil || !bytes.Equal(gotOld, old) {
			t.Fatalf("InvertDelta reverse mismatch: err=%v", err)
		}
	}
	m.files[br][path] = newBytes
	m.commitBranch(t, br, "write "+path, nil)
}

func (m *gitDAGSM) DeleteFile(t *rapid.T) {
	bNames := make([]string, 0, len(m.files))
	for b := range m.files {
		bNames = append(bNames, b)
	}
	br := rapid.SampledFrom(bNames).Draw(t, "branch")
	if len(m.files[br]) == 0 {
		return
	}
	paths := make([]string, 0, len(m.files[br]))
	for p := range m.files[br] {
		paths = append(paths, p)
	}
	p := rapid.SampledFrom(paths).Draw(t, "delPath")
	delete(m.files[br], p)
	m.commitBranch(t, br, "delete "+p, nil)
}

func (m *gitDAGSM) CreateBranch(_ *rapid.T) {
	if len(m.files) >= 4 {
		return
	}
	name := fmt.Sprintf("fork/b%d", len(m.files))
	cp := make(map[string][]byte, len(m.files["main"]))
	for k, v := range m.files["main"] {
		cp[k] = append([]byte(nil), v...)
	}
	m.files[name] = cp
	m.branches[name] = m.branches["main"]
	_ = m.db.UpsertMemBranch(store.MemBranchRow{
		Repo:       m.repo,
		Branch:     name,
		HeadCommit: m.branches["main"],
		UpdatedAt:  1700000000 + m.seq,
	})
}

func (m *gitDAGSM) DiffAndCheckSharded(t *rapid.T) {
	if len(m.branches) < 2 {
		return
	}
	loadTree := func(h string) (*TreeObject, error) {
		_, body, err := m.db.GetMemObject(h)
		if err != nil {
			return nil, err
		}
		tr, err := DecodeTreeObjectCBOR(body)
		if err != nil {
			return nil, err
		}
		return &tr, nil
	}
	var heads []string
	for _, h := range m.branches {
		heads = append(heads, h)
	}
	cA, errA := m.db.GetMemCommit(heads[0])
	cB, errB := m.db.GetMemCommit(heads[1])
	if errA != nil || errB != nil {
		t.Fatalf("load commits for diff: %v / %v", errA, errB)
	}
	tA, err := loadTree(cA.TreeHash)
	if err != nil {
		t.Fatalf("loadTree A: %v", err)
	}
	tB, err := loadTree(cB.TreeHash)
	if err != nil {
		t.Fatalf("loadTree B: %v", err)
	}
	if _, err := DiffTreesWithLoader(tA, tB, loadTree); err != nil {
		t.Fatalf("DiffTreesWithLoader failed: %v", err)
	}
}

func (m *gitDAGSM) Check(t *rapid.T) {
	branches, err := m.db.ListMemBranches(m.repo)
	if err != nil {
		t.Fatalf("ListMemBranches error: %v", err)
	}
	for _, br := range branches {
		if br.HeadCommit == "" {
			continue
		}
		row, err := m.db.GetMemCommit(br.HeadCommit)
		if err != nil || row.CommitHash == "" {
			t.Fatalf("branch %s head commit %s missing: err=%v", br.Branch, br.HeadCommit, err)
		}
		if _, rawTree, err := m.db.GetMemObject(row.TreeHash); err != nil || len(rawTree) == 0 {
			t.Fatalf("commit %s root tree %s missing: len=%d err=%v", br.HeadCommit, row.TreeHash, len(rawTree), err)
		}
	}
}

func TestRapidStateMachineGitMemoryDAG(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		sm := &gitDAGSM{}
		sm.init(t)
		t.Repeat(rapid.StateMachineActions(sm))
	})
}

func TestDiffTreesWithLoaderHandlesTagTreeV2(t *testing.T) {
	var e1, e2 []TreeEntry
	for i := range 20 {
		p := fmt.Sprintf("f/%02d.txt", i)
		e1 = append(e1, TreeEntry{Path: p, BlobHash: fmt.Sprintf("%064x", i+1), Size: 10})
		e2 = append(e2, TreeEntry{Path: p, BlobHash: fmt.Sprintf("%064x", i+1), Size: 10})
	}
	e2[5].BlobHash = fmt.Sprintf("%064x", 9999)
	e2 = append(e2, TreeEntry{Path: "f/new.txt", BlobHash: fmt.Sprintf("%064x", 8888), Size: 5})

	t1, b1, err := BuildShardedTree(e1)
	if err != nil {
		t.Fatal(err)
	}
	t2, b2, err := BuildShardedTree(e2)
	if err != nil {
		t.Fatal(err)
	}
	storeMap := make(map[string]TreeObject)
	maps.Copy(storeMap, b1)
	maps.Copy(storeMap, b2)
	diffs, err := DiffTreesWithLoader(t1, t2, func(h string) (*TreeObject, error) {
		tr, ok := storeMap[h]
		if !ok {
			return nil, fmt.Errorf("missing %s", h)
		}
		return &tr, nil
	})
	if err != nil {
		t.Fatalf("DiffTreesWithLoader: %v", err)
	}
	if len(diffs) != 2 {
		t.Fatalf("expected 2 diffs across sharded TagTreeV2 trees (1 modified + 1 added), got %+v", diffs)
	}
}

func FuzzDeltaPatchBijection(f *testing.F) {
	f.Add([]byte("hello world\nline 2\n"), []byte("hello nektar\nline 2\nline 3\n"))
	f.Add([]byte{}, []byte("non-empty"))
	f.Add([]byte("shrink me"), []byte{})
	f.Fuzz(func(t *testing.T, oldBytes, newBytes []byte) {
		if len(oldBytes) > 4096 || len(newBytes) > 4096 {
			return
		}
		p, err := ComputeDelta(oldBytes, newBytes)
		if err != nil {
			return
		}
		enc, err := EncodeDeltaCBOR(*p)
		if err != nil {
			t.Fatalf("EncodeDeltaCBOR: %v", err)
		}
		dec, err := DecodeDeltaCBOR(enc)
		if err != nil {
			t.Fatalf("DecodeDeltaCBOR: %v", err)
		}
		got, err := ApplyDelta(oldBytes, dec)
		if err != nil || !bytes.Equal(got, newBytes) {
			t.Fatalf("ApplyDelta mismatch: err=%v", err)
		}
		inv, err := InvertDelta(dec)
		if err != nil {
			t.Fatalf("InvertDelta: %v", err)
		}
		back, err := ApplyDelta(newBytes, inv)
		if err != nil || !bytes.Equal(back, oldBytes) {
			t.Fatalf("InvertDelta round-trip mismatch: err=%v", err)
		}
	})
}

func FuzzDecodeDAGObjectsCBOR(f *testing.F) {
	f.Add([]byte{0xa0})
	f.Add([]byte("not-cbor"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 8192 {
			return
		}
		_, _ = DecodeBlobObjectCBOR(data)
		_, _ = DecodeTreeObjectCBOR(data)
		_, _ = DecodeDeltaCBOR(data)
	})
}

func FuzzReadEncryptedCapsuleStream(f *testing.F) {
	var key [32]byte
	_, _ = rand.Read(key[:])
	f.Add([]byte("NKT1\x01\x00\x00\x00"))
	f.Add([]byte("NKTS\x01\x01\x00\x00\x00\x00"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 16384 {
			return
		}
		_, _ = ReadCapsuleStream(bytes.NewReader(data), CapsuleVerifyOpts{
			MemoryMode:           true,
			AllowMissingExternal: true,
			UnwrapDEK: func(_ CapsuleEnvelopeHeader) ([]byte, error) {
				return key[:], nil
			},
		})
	})
}
