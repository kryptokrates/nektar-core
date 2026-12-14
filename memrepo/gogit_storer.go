package memrepo

import (
	"bytes"
	"crypto/sha1" //nolint:gosec // Git SHA-1 object ID computation (not used for cryptographic security)
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-core/bstack"
)

// GitOID is a standard 20-byte Git SHA-1 object identifier computed in pure Go.
type GitOID [20]byte

// String renders the lowercase 40-hex Git OID.
func (h GitOID) String() string { return hex.EncodeToString(h[:]) }

// IsZero reports whether h is all zeros.
func (h GitOID) IsZero() bool { return h == (GitOID{}) }

// TagRef represents an immutable signed Git/UTXO checkpoint tag pinned to a commit.
type TagRef struct {
	Repo       string `json:"repo"`
	Tag        string `json:"tag"`
	CommitHash string `json:"commitHash"`
	AnchorTxID string `json:"anchorTxid,omitempty"`
	AnchorN    int64  `json:"anchorN"`
	Message    string `json:"message,omitempty"`
	AuthorPub  string `json:"authorPub,omitempty"`
	Signature  string `json:"signature,omitempty"`
	CreatedAt  int64  `json:"createdAt"`
}

func isGitRefRune(c rune) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '/' || c == '.'
}

// NormalizeTagName validates a Git-compatible immutable checkpoint tag name (e.g. "v1.0-audit").
func NormalizeTagName(tag string) (string, error) {
	t := strings.TrimSpace(tag)
	if t == "" || len(t) > 96 || strings.Contains(t, "..") || strings.HasPrefix(t, "/") || strings.HasSuffix(t, "/") || strings.HasPrefix(t, "-") {
		return "", fmt.Errorf("memrepo: invalid tag name %q", tag)
	}
	for _, c := range t {
		if !isGitRefRune(c) {
			return "", fmt.Errorf("memrepo: invalid character in tag %q", tag)
		}
	}
	return t, nil
}

// GoGitProjection holds an in-memory pure-Go Git-compatible commit/tree/blob DAG projected from
// Nektar's content-addressed objects, along with immutable Git OIDs and refs/notes metadata.
type GoGitProjection struct {
	Commits     map[string]CommitObject
	CommitFiles map[string]map[string][]byte
	GitByNektar map[string]GitOID
	NektarByGit map[GitOID]CommitObject
	HeadGitHash GitOID
	Branches    map[string]GitOID
	Tags        map[string]GitOID
	Notes       map[string]map[string]string // refName -> gitOIDHex -> note body
}

// ResolveBlobBytes returns the canonical plaintext (or encrypted metadata placeholder) bytes for b.
func ResolveBlobBytes(b BlobObject, objects bstack.ObjectStore) []byte {
	if b.Forgotten {
		return nil
	}
	if b.Encrypted {
		meta, _ := json.MarshalIndent(map[string]any{
			"encrypted":     true,
			"borgGroup":     b.BorgGroup,
			"borgEpoch":     b.BorgEpoch,
			"contentSha256": b.ContentSHA256,
			"chirpUrl":      b.ChirpURL,
		}, "", "  ")
		return meta
	}
	if len(b.Inline) > 0 {
		return b.Inline
	}
	if b.ChirpURL != "" && objects != nil {
		if raw, err := bstack.ResolveChirp(objects, b.ChirpURL); err == nil {
			return raw
		}
	}
	if b.ChirpURL != "" {
		return []byte(fmt.Sprintf("nektar-volumetric-ref: %s\nsha256: %s\nsize: %d\n", b.ChirpURL, b.ContentSHA256, b.Size))
	}
	return nil
}

// BuildGoGitRepo projects Nektar's CommitObject DAG, TreeObjects, BlobObjects, branches, and tags
// into a pure-Go in-memory projection (zero disk I/O, zero CGO, zero go-git/v5 dependency).
// Git commit OIDs are strictly immutable across anchoring: anchor UTXO metadata is stored under
// Notes["refs/notes/nektar"] instead of mutating commit messages.
func BuildGoGitRepo(
	commits []CommitObject,
	trees map[string]TreeObject,
	blobs map[string]BlobObject,
	branches []BranchRef,
	tags []TagRef,
	objects bstack.ObjectStore,
) (*GoGitProjection, error) {
	proj := &GoGitProjection{
		Commits:     make(map[string]CommitObject, len(commits)),
		CommitFiles: make(map[string]map[string][]byte, len(commits)),
		GitByNektar: make(map[string]GitOID, len(commits)),
		NektarByGit: make(map[GitOID]CommitObject, len(commits)),
		Branches:    make(map[string]GitOID, len(branches)),
		Tags:        make(map[string]GitOID, len(tags)),
		Notes:       make(map[string]map[string]string),
	}

	ordered := topoSortCommits(commits)
	anchorNotes := make(map[string]string)
	revocationNotes := make(map[string]string)

	blobDataCache := make(map[string][]byte, len(blobs))
	blobOIDCache := make(map[string]GitOID, len(blobs))
	treeOIDCache := make(map[string]GitOID, len(trees))
	treeFilesCache := make(map[string]map[string][]byte, len(trees))

	for _, c := range ordered {
		proj.Commits[c.CommitHash] = c
		rootTreeOID, files := projectCommitTreeNative(c, trees, blobs, objects, blobDataCache, blobOIDCache, treeOIDCache, treeFilesCache)
		proj.CommitFiles[c.CommitHash] = files

		var parentHashes []GitOID
		for _, p := range c.Parents {
			if pOID, ok := proj.GitByNektar[p.CommitHash]; ok {
				parentHashes = append(parentHashes, pOID)
			}
		}
		gitOID := computeGitCommitOID(c, rootTreeOID, parentHashes)
		proj.GitByNektar[c.CommitHash] = gitOID
		proj.NektarByGit[gitOID] = c
		proj.HeadGitHash = gitOID

		if c.AnchorTxID != "" {
			anchorNotes[gitOID.String()] = string(formatAnchorNote(c))
		}
		if strings.HasPrefix(c.Message, "Forget ") || strings.HasPrefix(c.Message, "Tombstone ") {
			revocationNotes[gitOID.String()] = string(formatRevocationNote(c))
		}
	}

	if len(anchorNotes) > 0 {
		proj.Notes["refs/notes/nektar"] = anchorNotes
	}
	if len(revocationNotes) > 0 {
		proj.Notes["refs/notes/nektar/revocations"] = revocationNotes
	}
	populateNativeRefs(proj, branches, tags)
	return proj, nil
}

func projectCommitTreeNative(
	c CommitObject,
	trees map[string]TreeObject,
	blobs map[string]BlobObject,
	objects bstack.ObjectStore,
	blobDataCache map[string][]byte,
	blobOIDCache map[string]GitOID,
	treeOIDCache map[string]GitOID,
	treeFilesCache map[string]map[string][]byte,
) (GitOID, map[string][]byte) {
	if c.TreeHash != "" {
		if rootOID, ok := treeOIDCache[c.TreeHash]; ok {
			return rootOID, treeFilesCache[c.TreeHash]
		}
	}
	entries, _ := FlattenTreeFromMap(c.TreeHash, trees)
	fileOIDs := make(map[string]GitOID, len(entries))
	files := make(map[string][]byte, len(entries))
	for _, e := range entries {
		b, ok := blobs[e.BlobHash]
		if ok && b.Forgotten {
			continue
		}
		cacheKey := e.BlobHash
		if !ok {
			cacheKey = "__missing__"
		}
		oid, cached := blobOIDCache[cacheKey]
		data := blobDataCache[cacheKey]
		if !cached {
			if ok {
				data = ResolveBlobBytes(b, objects)
			}
			oid = computeGitBlobOID(data)
			blobDataCache[cacheKey] = data
			blobOIDCache[cacheKey] = oid
		}
		fileOIDs[e.Path] = oid
		files[e.Path] = data
	}
	rootOID := computeGitTreeOID(fileOIDs)
	if c.TreeHash != "" {
		treeOIDCache[c.TreeHash] = rootOID
		treeFilesCache[c.TreeHash] = files
	}
	return rootOID, files
}

type nativeGitSig struct {
	Name  string
	Email string
	When  time.Time
}

func (s nativeGitSig) format() string {
	_, off := s.When.Zone()
	sign := "+"
	if off < 0 {
		sign = "-"
		off = -off
	}
	hours := off / 3600
	mins := (off % 3600) / 60
	return fmt.Sprintf("%s <%s> %d %s%02d%02d", s.Name, s.Email, s.When.Unix(), sign, hours, mins)
}

func buildNativeCommitMeta(c CommitObject) (nativeGitSig, nativeGitSig, string) {
	if c.GitMeta != nil && c.GitMeta.AuthorName != "" {
		authorSig := nativeGitSig{
			Name:  c.GitMeta.AuthorName,
			Email: c.GitMeta.AuthorEmail,
			When:  time.Unix(c.GitMeta.AuthorWhen, 0).In(time.FixedZone("", c.GitMeta.AuthorOffsetSec)),
		}
		cName := c.GitMeta.CommitterName
		cEmail := c.GitMeta.CommitterEmail
		cWhen := c.GitMeta.CommitterWhen
		cOff := c.GitMeta.CommitterOffsetSec
		if cName == "" {
			cName = c.GitMeta.AuthorName
			cEmail = c.GitMeta.AuthorEmail
			cWhen = c.GitMeta.AuthorWhen
			cOff = c.GitMeta.AuthorOffsetSec
		}
		committerSig := nativeGitSig{
			Name:  cName,
			Email: cEmail,
			When:  time.Unix(cWhen, 0).In(time.FixedZone("", cOff)),
		}
		return authorSig, committerSig, c.GitMeta.RawMessage
	}
	authorName := "nektar-agent"
	if len(c.AuthorPub) >= 12 {
		authorName = "nektar-" + c.AuthorPub[:12]
	}
	when := time.Unix(c.Timestamp, 0).UTC()
	if c.Timestamp <= 0 {
		when = time.Unix(1, 0).UTC()
	}
	authorSig := nativeGitSig{
		Name:  authorName,
		Email: authorName + "@nektar.local",
		When:  when,
	}
	msg := strings.TrimSpace(c.Message)
	if msg == "" {
		msg = fmt.Sprintf("Commit %s", c.CommitHash[:min(12, len(c.CommitHash))])
	}
	var sb strings.Builder
	sb.WriteString(msg)
	sb.WriteString("\n\n")
	fmt.Fprintf(&sb, "Nektar-Commit: %s\n", c.CommitHash)
	if c.MPERoot != "" {
		fmt.Fprintf(&sb, "Nektar-MPE-Root: %s\n", c.MPERoot)
	}
	if c.ModelID != "" {
		fmt.Fprintf(&sb, "Model-Identity: %s\n", c.ModelID)
	}
	return authorSig, authorSig, sb.String()
}

func computeGitObjectOID(kind string, payload []byte) GitOID {
	h := sha1.New() //nolint:gosec // Git object ID digest format
	_, _ = fmt.Fprintf(h, "%s %d\x00", kind, len(payload))
	_, _ = h.Write(payload)
	var out GitOID
	copy(out[:], h.Sum(nil))
	return out
}

func computeGitBlobOID(data []byte) GitOID {
	return computeGitObjectOID("blob", data)
}

func computeGitCommitOID(c CommitObject, rootTreeOID GitOID, parents []GitOID) GitOID {
	authorSig, committerSig, msg := buildNativeCommitMeta(c)
	var b bytes.Buffer
	fmt.Fprintf(&b, "tree %s\n", rootTreeOID.String())
	for _, p := range parents {
		fmt.Fprintf(&b, "parent %s\n", p.String())
	}
	fmt.Fprintf(&b, "author %s\n", authorSig.format())
	fmt.Fprintf(&b, "committer %s\n\n", committerSig.format())
	b.WriteString(msg)
	return computeGitObjectOID("commit", b.Bytes())
}

type nativeTreeNode struct {
	files map[string]GitOID
	dirs  map[string]*nativeTreeNode
}

func newNativeTreeNode() *nativeTreeNode {
	return &nativeTreeNode{
		files: make(map[string]GitOID),
		dirs:  make(map[string]*nativeTreeNode),
	}
}

func computeGitTreeOID(flat map[string]GitOID) GitOID {
	root := newNativeTreeNode()
	for p, oid := range flat {
		parts := strings.Split(p, "/")
		cur := root
		for i := 0; i < len(parts)-1; i++ {
			seg := parts[i]
			if cur.dirs[seg] == nil {
				cur.dirs[seg] = newNativeTreeNode()
			}
			cur = cur.dirs[seg]
		}
		cur.files[parts[len(parts)-1]] = oid
	}
	return encodeNativeTreeNode(root)
}

func encodeNativeTreeNode(node *nativeTreeNode) GitOID {
	type sortEntry struct {
		sortKey string
		mode    string
		name    string
		oid     GitOID
	}
	items := make([]sortEntry, 0, len(node.files)+len(node.dirs))
	for name, h := range node.files {
		items = append(items, sortEntry{sortKey: name, mode: "100644", name: name, oid: h})
	}
	for name, sub := range node.dirs {
		items = append(items, sortEntry{sortKey: name + "/", mode: "40000", name: name, oid: encodeNativeTreeNode(sub)})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].sortKey < items[j].sortKey })
	var b bytes.Buffer
	for _, it := range items {
		b.WriteString(it.mode)
		b.WriteByte(' ')
		b.WriteString(it.name)
		b.WriteByte(0)
		b.Write(it.oid[:])
	}
	return computeGitObjectOID("tree", b.Bytes())
}

func formatAnchorNote(c CommitObject) []byte {
	var nb strings.Builder
	fmt.Fprintf(&nb, "BSV-Anchor-UTXO: %s:0\n", c.AnchorTxID)
	if c.AnchorN >= 0 {
		fmt.Fprintf(&nb, "Anchor-Batch: %d\n", c.AnchorN)
	}
	fmt.Fprintf(&nb, "Nektar-Commit: %s\n", c.CommitHash)
	return []byte(nb.String())
}

func formatRevocationNote(c CommitObject) []byte {
	var nb strings.Builder
	fmt.Fprintf(&nb, "Nektar-Revocation: non-destructive-tombstone\n")
	fmt.Fprintf(&nb, "Nektar-Commit: %s\n", c.CommitHash)
	if c.Message != "" {
		fmt.Fprintf(&nb, "Reason: %s\n", strings.TrimSpace(c.Message))
	}
	return []byte(nb.String())
}

func populateNativeRefs(proj *GoGitProjection, branches []BranchRef, tags []TagRef) {
	defaultHeadSet := false
	for _, br := range branches {
		if br.Branch == "" || br.HeadCommit == "" {
			continue
		}
		if oid, ok := proj.GitByNektar[br.HeadCommit]; ok {
			proj.Branches[br.Branch] = oid
			if br.Branch == DefaultBranch {
				proj.HeadGitHash = oid
				defaultHeadSet = true
			}
		}
	}
	if !defaultHeadSet && !proj.HeadGitHash.IsZero() {
		proj.Branches[DefaultBranch] = proj.HeadGitHash
	}
	for _, tg := range tags {
		if tg.Tag == "" || tg.CommitHash == "" {
			continue
		}
		if oid, ok := proj.GitByNektar[tg.CommitHash]; ok {
			proj.Tags[tg.Tag] = oid
		}
	}
}

func topoSortCommits(commits []CommitObject) []CommitObject {
	byHash := make(map[string]CommitObject, len(commits))
	for _, c := range commits {
		byHash[c.CommitHash] = c
	}
	keys := make([]string, 0, len(byHash))
	for h := range byHash {
		keys = append(keys, h)
	}
	sort.Slice(keys, func(i, j int) bool {
		ci, cj := byHash[keys[i]], byHash[keys[j]]
		if ci.Timestamp != cj.Timestamp {
			return ci.Timestamp < cj.Timestamp
		}
		return ci.CommitHash < cj.CommitHash
	})

	visited := make(map[string]bool, len(byHash))
	inStack := make(map[string]bool, len(byHash))
	out := make([]CommitObject, 0, len(byHash))
	var visit func(h string)
	visit = func(h string) {
		if visited[h] || inStack[h] {
			return
		}
		c, ok := byHash[h]
		if !ok {
			return
		}
		inStack[h] = true
		for _, p := range c.Parents {
			if _, exists := byHash[p.CommitHash]; exists {
				visit(p.CommitHash)
			}
		}
		inStack[h] = false
		visited[h] = true
		out = append(out, c)
	}
	for _, h := range keys {
		visit(h)
	}
	return out
}
