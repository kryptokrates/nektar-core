package sysutil

import (
	"bytes"
	"compress/zlib"
	"crypto/sha1" //nolint:gosec // Git loose object format requires SHA-1 object IDs
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// EnsurePathContained verifies targetPath stays strictly inside baseDir.
func EnsurePathContained(baseDir, targetPath string) error {
	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		return err
	}
	absTarget, err := filepath.Abs(targetPath)
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(absBase, absTarget)
	if err != nil {
		return err
	}
	if rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return fmt.Errorf("path %q escapes base %q", targetPath, baseDir)
	}
	return nil
}

// InitGitRepoLayout scaffolds `.git/{objects,refs/heads,refs/tags,HEAD,config}` inside absDir.
func InitGitRepoLayout(absDir, branch string) (gitDir, refsHeadsDir string, err error) {
	gitDir = filepath.Join(absDir, ".git")
	refsHeadsDir = filepath.Join(gitDir, "refs", "heads")
	for _, sub := range []string{filepath.Join(gitDir, "objects"), refsHeadsDir, filepath.Join(gitDir, "refs", "tags")} {
		if err = os.MkdirAll(sub, 0o750); err != nil {
			return "", "", fmt.Errorf("memrepo: mkdir git: %w", err)
		}
	}
	if err = os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/"+branch+"\n"), 0o600); err != nil {
		return "", "", err
	}
	const cfg = "[core]\n\trepositoryformatversion = 0\n\tfilemode = false\n\tbare = false\n\tlogallrefupdates = true\n"
	if err = os.WriteFile(filepath.Join(gitDir, "config"), []byte(cfg), 0o600); err != nil {
		return "", "", err
	}
	return gitDir, refsHeadsDir, nil
}

// WriteGitBranchRef writes headOID to `.git/refs/heads/<branch>` after verifying path containment.
func WriteGitBranchRef(refsHeadsDir, branch, headOID string) error {
	if headOID == "" {
		return nil
	}
	refPath := filepath.Join(refsHeadsDir, filepath.FromSlash(branch))
	if err := EnsurePathContained(refsHeadsDir, refPath); err != nil {
		return fmt.Errorf("memrepo: unsafe ref path for branch %q: %w", branch, err)
	}
	if err := os.MkdirAll(filepath.Dir(refPath), 0o750); err != nil {
		return err
	}
	return os.WriteFile(refPath, []byte(headOID+"\n"), 0o600)
}

// FormatGitTZ formats a UTC offset in seconds into standard Git `+HHMM` / `-HHMM` notation.
func FormatGitTZ(offsetSec int) string {
	sign := "+"
	if offsetSec < 0 {
		sign = "-"
		offsetSec = -offsetSec
	}
	return fmt.Sprintf("%s%02d%02d", sign, offsetSec/3600, (offsetSec%3600)/60)
}

func rejectSymlinkComponents(baseDir, cleanPosixPath string) error {
	cur := baseDir
	for seg := range strings.SplitSeq(cleanPosixPath, "/") {
		cur = filepath.Join(cur, seg)
		fi, err := os.Lstat(cur)
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("memrepo: refusing to traverse symlink %q", cur)
		}
	}
	return nil
}

type gitIndexEntry struct {
	path    string
	oid     [20]byte
	size    uint32
	mtimeS  uint32
	mtimeNs uint32
}

// MaterializeGitWorkingTree writes clean POSIX files into absDir (rejecting traversal & symlinks)
// and builds a valid Git v2 `.git/index` inside gitDir so `git status` is clean.
func MaterializeGitWorkingTree(absDir, gitDir string, headFiles map[string][]byte, normalizePath func(string) (string, error)) (int, error) {
	indexEntries := make([]gitIndexEntry, 0, len(headFiles))
	for rel, content := range headFiles {
		clean, err := normalizePath(rel)
		if err != nil {
			return 0, fmt.Errorf("memrepo: unsafe path in exported workspace %q: %w", rel, err)
		}
		dst := filepath.Join(absDir, filepath.FromSlash(clean))
		if err := EnsurePathContained(absDir, dst); err != nil {
			return 0, fmt.Errorf("memrepo: checkout path escape for %q: %w", rel, err)
		}
		if err := rejectSymlinkComponents(absDir, clean); err != nil {
			return 0, err
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
			return 0, err
		}
		if err := os.WriteFile(dst, content, 0o600); err != nil {
			return 0, err
		}
		hdr := fmt.Sprintf("blob %d\x00", len(content))
		sum := sha1.Sum(append([]byte(hdr), content...)) // #nosec G401 -- standard Git SHA-1 object ID
		var mtS, mtNs uint32
		if fi, sErr := os.Stat(dst); sErr == nil {
			mt := fi.ModTime()
			mtS = uint32(mt.Unix())      // #nosec G115 -- Git v2 index 32-bit timestamp
			mtNs = uint32(mt.Nanosecond()) // #nosec G115 -- bounded < 1e9
		}
		indexEntries = append(indexEntries, gitIndexEntry{
			path: clean, oid: sum, size: uint32(min(len(content), 0xffffffff)), // #nosec G115 -- clamped 32-bit
			mtimeS: mtS, mtimeNs: mtNs,
		})
	}
	if err := writeGitIndexV2(gitDir, indexEntries); err != nil {
		return 0, err
	}
	return len(indexEntries), nil
}

func writeGitIndexV2(gitDir string, indexEntries []gitIndexEntry) error {
	if len(indexEntries) == 0 {
		return nil
	}
	sort.Slice(indexEntries, func(i, j int) bool { return indexEntries[i].path < indexEntries[j].path })
	var idxBuf bytes.Buffer
	idxBuf.WriteString("DIRC")
	_ = binary.Write(&idxBuf, binary.BigEndian, uint32(2))
	_ = binary.Write(&idxBuf, binary.BigEndian, uint32(len(indexEntries))) // #nosec G115 -- bounded file count
	for _, ent := range indexEntries {
		start := idxBuf.Len()
		_ = binary.Write(&idxBuf, binary.BigEndian, ent.mtimeS)
		_ = binary.Write(&idxBuf, binary.BigEndian, ent.mtimeNs)
		_ = binary.Write(&idxBuf, binary.BigEndian, ent.mtimeS)
		_ = binary.Write(&idxBuf, binary.BigEndian, ent.mtimeNs)
		_ = binary.Write(&idxBuf, binary.BigEndian, uint32(0))
		_ = binary.Write(&idxBuf, binary.BigEndian, uint32(0))
		_ = binary.Write(&idxBuf, binary.BigEndian, uint32(0o100644))
		_ = binary.Write(&idxBuf, binary.BigEndian, uint32(0))
		_ = binary.Write(&idxBuf, binary.BigEndian, uint32(0))
		_ = binary.Write(&idxBuf, binary.BigEndian, ent.size)
		idxBuf.Write(ent.oid[:])
		nameLen := min(len(ent.path), 0x0fff)
		_ = binary.Write(&idxBuf, binary.BigEndian, uint16(nameLen)) // #nosec G115 -- clamped <= 0x0fff
		idxBuf.WriteString(ent.path)
		idxBuf.WriteByte(0)
		for (idxBuf.Len()-start)%8 != 0 {
			idxBuf.WriteByte(0)
		}
	}
	chk := sha1.Sum(idxBuf.Bytes()) // #nosec G401 -- standard Git v2 index checksum
	idxBuf.Write(chk[:])
	return os.WriteFile(filepath.Join(gitDir, "index"), idxBuf.Bytes(), 0o600)
}

type gitTreeNode struct {
	files map[string][]byte
	dirs  map[string]*gitTreeNode
}

// WriteGitTreeRecursive writes nested Git tree & blob loose objects under gitDir/objects.
func WriteGitTreeRecursive(gitDir string, flat map[string][]byte) (string, error) {
	root := &gitTreeNode{files: make(map[string][]byte), dirs: make(map[string]*gitTreeNode)}
	for p, data := range flat {
		parts := strings.Split(p, "/")
		cur := root
		for i := 0; i < len(parts)-1; i++ {
			seg := parts[i]
			if cur.dirs[seg] == nil {
				cur.dirs[seg] = &gitTreeNode{files: make(map[string][]byte), dirs: make(map[string]*gitTreeNode)}
			}
			cur = cur.dirs[seg]
		}
		cur.files[parts[len(parts)-1]] = data
	}
	return encodeGitTreeNode(gitDir, root)
}

func encodeGitTreeNode(gitDir string, node *gitTreeNode) (string, error) {
	type entry struct {
		sortName, mode, name string
		oidRaw               []byte
	}
	var entries []entry
	for name, data := range node.files {
		oidHex, err := WriteGitLooseObject(gitDir, "blob", data)
		if err != nil {
			return "", err
		}
		oidRaw, _ := hex.DecodeString(oidHex)
		entries = append(entries, entry{sortName: name, mode: "100644", name: name, oidRaw: oidRaw})
	}
	for name, sub := range node.dirs {
		oidHex, err := encodeGitTreeNode(gitDir, sub)
		if err != nil {
			return "", err
		}
		oidRaw, _ := hex.DecodeString(oidHex)
		entries = append(entries, entry{sortName: name + "/", mode: "40000", name: name, oidRaw: oidRaw})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].sortName < entries[j].sortName })
	var body bytes.Buffer
	for _, e := range entries {
		body.WriteString(e.mode)
		body.WriteByte(' ')
		body.WriteString(e.name)
		body.WriteByte(0)
		body.Write(e.oidRaw)
	}
	return WriteGitLooseObject(gitDir, "tree", body.Bytes())
}

// WriteGitLooseObject writes a zlib-compressed standard Git loose object under gitDir/objects.
func WriteGitLooseObject(gitDir, objType string, body []byte) (string, error) {
	header := fmt.Sprintf("%s %d\x00", objType, len(body))
	full := make([]byte, 0, len(header)+len(body))
	full = append(full, header...)
	full = append(full, body...)
	sum := sha1.Sum(full) // #nosec G401 -- standard Git SHA-1 object ID
	oid := hex.EncodeToString(sum[:])
	objDir := filepath.Join(gitDir, "objects", oid[:2])
	objPath := filepath.Join(objDir, oid[2:])
	if _, err := os.Stat(objPath); err == nil {
		return oid, nil
	}
	if err := os.MkdirAll(objDir, 0o750); err != nil {
		return "", err
	}
	var zbuf bytes.Buffer
	zw := zlib.NewWriter(&zbuf)
	if _, err := zw.Write(full); err != nil {
		_ = zw.Close()
		return "", err
	}
	if err := zw.Close(); err != nil {
		return "", err
	}
	if err := os.WriteFile(objPath, zbuf.Bytes(), 0o600); err != nil {
		return "", err
	}
	return oid, nil
}
