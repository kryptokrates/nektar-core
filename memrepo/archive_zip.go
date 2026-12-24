package memrepo

import (
	"archive/zip"
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	crand "crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	verifycore "github.com/kryptokrates/nektar-core/archive"
	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/store"

	"github.com/kryptokrates/nektar-core/merkle"
	"github.com/kryptokrates/nektar-core/protocol"
)

const (
	aeadStreamChunkSize = 256 << 10
	archiveTruthNote    = "This archive proves these records were saved and not changed since. It does not prove they are true."
)

type archiveProofPayload struct {
	Commits           []CommitObject                   `json:"commits,omitempty"`
	Trees             map[string]TreeObject            `json:"trees,omitempty"`
	Blobs             map[string]BlobObject            `json:"blobs,omitempty"`
	BlobFiles         map[string]string                `json:"blobFiles,omitempty"`
	Fragments         []store.FragmentRecord           `json:"fragments,omitempty"`
	FragmentFiles     map[int64]string                 `json:"fragmentFiles,omitempty"`
	Transitions       []core.TransitionRecord          `json:"transitions,omitempty"`
	Anchors           []store.BatchAnchor              `json:"anchors,omitempty"`
	BatchProofs       map[int64]*SubsetDisclosureProof `json:"batchProofs,omitempty"`
	AnchorConsistency *merkle.MMRConsistencyProof      `json:"anchorConsistency,omitempty"`
}

// --- Chunked AES-256-GCM Vault Cipher (Standard Encrypted .zip Envelope) ---

func sealVaultPayload(plain []byte, dek []byte, salt [4]byte, envBytes []byte) ([]byte, error) {
	blk, err := aes.NewCipher(dek)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	var idx uint64
	for offset := 0; ; {
		end := min(offset+aeadStreamChunkSize, len(plain))
		final := end == len(plain)
		var nonce [12]byte
		copy(nonce[:4], salt[:])
		binary.BigEndian.PutUint64(nonce[4:], idx)
		var fin byte
		if final {
			fin = 1
		}
		aad := core.Concat(core.TagArchiveVaultV2, envBytes, core.U64LE(idx), []byte{fin})
		ct := aead.Seal(nil, nonce[:], plain[offset:end], aad)
		var hdr [5]byte
		ctLen := len(ct)
		if ctLen < 0 || ctLen > aeadStreamChunkSize+64 {
			return nil, errors.New("memrepo: vault ciphertext chunk out of range")
		}
		binary.BigEndian.PutUint32(hdr[:4], uint32(ctLen)) //nolint:gosec // bounded above by aeadStreamChunkSize+64
		hdr[4] = fin
		out.Write(hdr[:])
		out.Write(ct)
		idx++
		offset = end
		if final {
			break
		}
	}
	return out.Bytes(), nil
}

func openVaultPayload(cipherBytes []byte, dek []byte, salt [4]byte, envBytes []byte) ([]byte, error) {
	blk, err := aes.NewCipher(dek)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	r := bytes.NewReader(cipherBytes)
	var out bytes.Buffer
	var idx uint64
	for {
		var hdr [5]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return nil, fmt.Errorf("memrepo: truncated vault frame header: %w", err)
		}
		ctLen := binary.BigEndian.Uint32(hdr[:4])
		final := hdr[4] == 1
		overhead := max(aead.Overhead(), 0)
		if hdr[4] > 1 || ctLen > uint32(aeadStreamChunkSize+64) || int(ctLen) < overhead {
			return nil, errors.New("memrepo: invalid vault frame header")
		}
		ct := make([]byte, ctLen)
		if _, err := io.ReadFull(r, ct); err != nil {
			return nil, fmt.Errorf("memrepo: truncated vault frame: %w", err)
		}
		var nonce [12]byte
		copy(nonce[:4], salt[:])
		binary.BigEndian.PutUint64(nonce[4:], idx)
		aad := core.Concat(core.TagArchiveVaultV2, envBytes, core.U64LE(idx), []byte{hdr[4]})
		pt, err := aead.Open(nil, nonce[:], ct, aad)
		if err != nil {
			return nil, fmt.Errorf("memrepo: vault decryption failed at chunk %d: %w", idx, err)
		}
		if int64(out.Len()+len(pt)) > MaxCapsuleDecodedBytes {
			return nil, errors.New("memrepo: decrypted vault exceeds maximum decoded size")
		}
		out.Write(pt)
		idx++
		if final {
			if r.Len() != 0 {
				return nil, errors.New("memrepo: trailing bytes after final vault frame")
			}
			return out.Bytes(), nil
		}
	}
}

// --- Open Memory Archive (.zip) Encoding ---

func sanitizeArchiveRelPath(raw string) string {
	p := strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/")
	p = strings.TrimLeft(p, "/")
	clean := path.Clean(p)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || clean == "" {
		return ""
	}
	return clean
}

func sanitizeArchiveSessionID(raw string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(raw) {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "session"
	}
	return b.String()
}

func resolveHeadTreeBlobMap(cap *MemoryCapsule) map[string]string {
	headBlobs := make(map[string]string)
	var headTreeHash string
	for _, c := range cap.Commits {
		if c.CommitHash == cap.HeadCommit {
			headTreeHash = c.TreeHash
			break
		}
	}
	if headTreeHash == "" && len(cap.Commits) > 0 {
		headTreeHash = cap.Commits[len(cap.Commits)-1].TreeHash
	}
	if headTreeHash == "" {
		return headBlobs
	}
	entries, err := FlattenTreeFromMap(headTreeHash, cap.Trees)
	if err != nil {
		return headBlobs
	}
	for _, e := range entries {
		if e.BlobHash != "" {
			if np := sanitizeArchiveRelPath(e.Path); np != "" {
				headBlobs[e.BlobHash] = np
			}
		}
	}
	return headBlobs
}

func buildArchiveReadme(cap *MemoryCapsule, noteCount, traceCount int) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n", cap.Repo)
	fmt.Fprintf(&b, "Portable, offline-verifiable **Nektar Space Archive** (`%s`, branch `%s`).\n\n", verifycore.ArchiveFormatV2, cap.Branch)
	fmt.Fprintf(&b, "- **Notes:** %d plain Markdown file(s) under `notes/`\n", noteCount)
	if traceCount > 0 {
		fmt.Fprintf(&b, "- **Execution Traces:** %d hash-chained step(s) under `traces/` (`.jsonl`)\n", traceCount)
	}
	if len(cap.Anchors) > 0 {
		fmt.Fprintf(&b, "- **BSV Anchors:** %d batch anchor proof(s) in `.nektar/proof.json`\n", len(cap.Anchors))
	}
	b.WriteString("\n## Open & Verify\n\n")
	b.WriteString("- **Read anywhere:** Unzip and open `MEMORY.md` or `notes/` in Obsidian, VS Code, Cursor, Claude, or any editor.\n")
	b.WriteString("- **Verify offline (CLI):** `nektar verify <this-file.zip>` or `nektar-memory verify <this-file.zip>`\n")
	b.WriteString("- **Adopt into your agent memory:** `nektar-memory adopt <this-file.zip>` (verified offline & quarantined)\n")
	b.WriteString("- **Import into Nektar:** `nektar import <this-file.zip>` (preserves full Git history & BSV proofs)\n\n")
	fmt.Fprintf(&b, "> **Honesty Notice:** %s\n", archiveTruthNote)
	return []byte(b.String())
}

func buildArchiveMemoryIndex(cap *MemoryCapsule, notePaths, tracePaths []string) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s — Memory Index\n\n", cap.Repo)
	if cap.HeadCommit != "" {
		fmt.Fprintf(&b, "- **Head Commit:** `%s`\n", cap.HeadCommit)
	}
	if cap.GenesisShardID != "" {
		fmt.Fprintf(&b, "- **Space Genesis ID:** `%s`\n", cap.GenesisShardID)
	}
	b.WriteString("\n## Notes\n\n")
	sort.Strings(notePaths)
	for _, p := range notePaths {
		label := strings.TrimPrefix(p, "notes/")
		fmt.Fprintf(&b, "- [%s](%s)\n", label, p)
	}
	if len(tracePaths) > 0 {
		sort.Strings(tracePaths)
		b.WriteString("\n## Execution Traces\n\n")
		for _, p := range tracePaths {
			label := strings.TrimPrefix(p, "traces/")
			fmt.Fprintf(&b, "- [%s](%s)\n", label, p)
		}
	}
	return []byte(b.String())
}

func buildArchiveVaultReadme(recipientPub string) []byte {
	var b strings.Builder
	b.WriteString("# Encrypted Nektar Space Backup\n\n")
	b.WriteString("This standard `.zip` contains an **AES-256-GCM + BRC-42** encrypted Nektar Space backup.\n\n")
	if recipientPub != "" {
		short := recipientPub
		if len(short) > 16 {
			short = short[:16] + "…"
		}
		fmt.Fprintf(&b, "- **Authorized Key:** `%s`\n", short)
	}
	b.WriteString("- **Unlock & Restore:** `nektar import <this-file.zip>` on a device holding the authorized key.\n")
	b.WriteString("- **Contents:** `.nektar/envelope.json` (key-wrap header) + `.nektar/vault.enc` (encrypted Space archive).\n")
	return []byte(b.String())
}

type archiveBuildState struct {
	entries       map[string][]byte
	shaToNotePath map[string]string
	notePaths     []string
	traceBufs     map[string]*bytes.Buffer
	traceLines    map[string]int
}

func newArchiveBuildState() *archiveBuildState {
	return &archiveBuildState{
		entries:       make(map[string][]byte),
		shaToNotePath: make(map[string]string),
		traceBufs:     make(map[string]*bytes.Buffer),
		traceLines:    make(map[string]int),
	}
}

func (st *archiveBuildState) placePayload(preferredNotePath string, data []byte, preferNote bool) string {
	sum := sha256.Sum256(data)
	shaHex := hex.EncodeToString(sum[:])
	if existing, ok := st.shaToNotePath[shaHex]; ok {
		return existing
	}
	if preferNote && preferredNotePath != "" && utf8.Valid(data) {
		cand := "notes/" + preferredNotePath
		if existingBytes, exists := st.entries[cand]; !exists {
			st.entries[cand] = data
			st.shaToNotePath[shaHex] = cand
			st.notePaths = append(st.notePaths, cand)
			return cand
		} else if bytes.Equal(existingBytes, data) {
			st.shaToNotePath[shaHex] = cand
			return cand
		}
	}
	histPath := ".nektar/history/" + shaHex
	if !utf8.Valid(data) && preferredNotePath != "" {
		histPath = "blobs/" + shaHex
	}
	if _, exists := st.entries[histPath]; !exists {
		st.entries[histPath] = data
	}
	st.shaToNotePath[shaHex] = histPath
	return histPath
}

func (st *archiveBuildState) encodeBlobs(cap *MemoryCapsule, opts CapsuleEncodeOpts) (map[string]BlobObject, map[string]string, error) {
	headPaths := resolveHeadTreeBlobMap(cap)
	blobsOut := make(map[string]BlobObject, len(cap.Blobs))
	blobFiles := make(map[string]string, len(cap.Blobs))

	hashes := make([]string, 0, len(cap.Blobs))
	for h := range cap.Blobs {
		hashes = append(hashes, h)
	}
	sort.Strings(hashes)

	for _, h := range hashes {
		b := cap.Blobs[h]
		if b.Redacted || b.Forgotten || b.Encrypted {
			blobsOut[h] = b
			continue
		}
		raw := b.Inline
		if len(raw) == 0 && opts.SelfContained && opts.Objects != nil && b.ChirpURL != "" {
			resolved, err := bstack.ResolveChirp(opts.Objects, b.ChirpURL)
			if err != nil {
				return nil, nil, fmt.Errorf("memrepo: resolve self-contained CHIRP blob %s (%s): %w", b.Path, b.ChirpURL, err)
			}
			raw = resolved
		}
		if len(raw) > 0 {
			headRel, isHead := headPaths[h]
			rel := headRel
			if rel == "" {
				rel = sanitizeArchiveRelPath(b.Path)
			}
			zipPath := st.placePayload(rel, raw, isHead)
			blobFiles[h] = zipPath
			b.Inline = nil
		}
		blobsOut[h] = b
	}
	return blobsOut, blobFiles, nil
}

func encodeTraceJSONLine(raw []byte) ([]byte, bool) {
	ct, err := protocol.DecodeCanonicalTransitionCBOR(raw)
	if err != nil {
		return nil, false
	}
	reEnc, err := protocol.EncodeCanonicalTransitionCBOR(ct)
	if err != nil || !bytes.Equal(reEnc, raw) {
		return nil, false
	}
	jLine, err := json.Marshal(ct)
	if err != nil {
		return nil, false
	}
	return jLine, true
}

func (st *archiveBuildState) encodeTraceFragment(cp *store.FragmentRecord) string {
	if jLine, ok := encodeTraceJSONLine(cp.Data); ok {
		sess := sanitizeArchiveSessionID(cp.SessionID)
		tPath := "traces/" + sess + ".jsonl"
		buf := st.traceBufs[tPath]
		if buf == nil {
			buf = &bytes.Buffer{}
			st.traceBufs[tPath] = buf
		}
		lineIdx := st.traceLines[tPath]
		buf.Write(jLine)
		buf.WriteByte('\n')
		st.traceLines[tPath] = lineIdx + 1
		return fmt.Sprintf("%s#%d", tPath, lineIdx)
	}
	sum := sha256.Sum256(cp.Data)
	histPath := ".nektar/history/" + hex.EncodeToString(sum[:]) + ".cbor"
	st.entries[histPath] = cp.Data
	return histPath
}

func (st *archiveBuildState) encodeFragments(cap *MemoryCapsule) ([]store.FragmentRecord, map[int64]string, int) {
	fragsOut := make([]store.FragmentRecord, 0, len(cap.Fragments))
	fragFiles := make(map[int64]string, len(cap.Fragments))
	traceCount := 0

	for _, f := range cap.Fragments {
		cp := f
		if cp.Forgotten || len(cp.Data) == 0 {
			fragsOut = append(fragsOut, cp)
			continue
		}
		if core.NormalizeRecordClass(cp.RecordClass) == core.RecordClassTrace {
			traceCount++
			fragFiles[cp.Seq] = st.encodeTraceFragment(&cp)
			cp.Data = nil
			fragsOut = append(fragsOut, cp)
			continue
		}

		rel := sanitizeArchiveRelPath(cp.Path)
		if rel == "" {
			rel = fmt.Sprintf("%06d.md", cp.Seq)
		}
		zipPath := st.placePayload(rel, cp.Data, true)
		fragFiles[cp.Seq] = zipPath
		cp.Data = nil
		fragsOut = append(fragsOut, cp)
	}
	return fragsOut, fragFiles, traceCount
}

func writeDeterministicZIP(w io.Writer, entries map[string][]byte, storeOnly map[string]bool, modTime time.Time) error {
	zw := zip.NewWriter(w)
	paths := make([]string, 0, len(entries))
	for p := range entries {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		method := zip.Deflate
		if storeOnly[p] {
			method = zip.Store
		}
		hdr := &zip.FileHeader{
			Name:     p,
			Method:   method,
			Modified: modTime,
		}
		ew, err := zw.CreateHeader(hdr)
		if err != nil {
			_ = zw.Close()
			return fmt.Errorf("memrepo: create zip entry %s: %w", p, err)
		}
		if _, err := ew.Write(entries[p]); err != nil {
			_ = zw.Close()
			return fmt.Errorf("memrepo: write zip entry %s: %w", p, err)
		}
	}
	return zw.Close()
}

func encodePlainSpaceArchiveBytes(cap *MemoryCapsule, opts CapsuleEncodeOpts) ([]byte, error) {
	st := newArchiveBuildState()
	blobsOut, blobFiles, err := st.encodeBlobs(cap, opts)
	if err != nil {
		return nil, err
	}
	fragsOut, fragFiles, traceCount := st.encodeFragments(cap)

	tracePaths := make([]string, 0, len(st.traceBufs))
	for tp, tb := range st.traceBufs {
		st.entries[tp] = tb.Bytes()
		tracePaths = append(tracePaths, tp)
	}

	st.entries["README.md"] = buildArchiveReadme(cap, len(st.notePaths), traceCount)
	st.entries["MEMORY.md"] = buildArchiveMemoryIndex(cap, st.notePaths, tracePaths)

	proofDoc := archiveProofPayload{
		Commits:           cap.Commits,
		Trees:             cap.Trees,
		Blobs:             blobsOut,
		BlobFiles:         blobFiles,
		Fragments:         fragsOut,
		FragmentFiles:     fragFiles,
		Transitions:       cap.Transitions,
		Anchors:           cap.Anchors,
		BatchProofs:       cap.BatchProofs,
		AnchorConsistency: cap.AnchorConsistency,
	}
	proofBytes, err := json.Marshal(proofDoc)
	if err != nil {
		return nil, fmt.Errorf("memrepo: marshal proof.json: %w", err)
	}
	st.entries[verifycore.ArchiveProofPath] = proofBytes

	fileHashes := make(map[string]string, len(st.entries))
	for p, raw := range st.entries {
		sum := sha256.Sum256(raw)
		fileHashes[p] = hex.EncodeToString(sum[:])
	}

	branch := cap.Branch
	if branch == "" {
		branch = DefaultBranch
	}
	manifest := verifycore.ArchiveManifest{
		Format:         verifycore.ArchiveFormatV2,
		Network:        cap.Network,
		Space:          cap.Repo,
		Branch:         branch,
		GenesisPub:     cap.GenesisPub,
		GenesisShardID: cap.GenesisShardID,
		OwnerPub:       cap.OwnerPub,
		BaseCommit:     cap.BaseCommit,
		HeadCommit:     cap.HeadCommit,
		BaseAnchorN:    cap.BaseAnchorN,
		BaseAnchorTxID: cap.BaseAnchorTxID,
		BaseStateQ:     cap.BaseStateQ,
		BasePhase:      cap.BasePhase,
		BaseMmrRoot:    cap.BaseMmrRoot,
		SelfContained:  opts.SelfContained || cap.SelfContained,
		IncludesTraces: traceCount > 0,
		ExportedAt:     cap.ExportedAt,
		Files:          fileHashes,
		TruthNote:      archiveTruthNote,
	}
	if opts.SignDigest != nil && strings.TrimSpace(opts.SignerPub) != "" {
		manifest.SignerPub = strings.TrimSpace(opts.SignerPub)
		digest, dErr := verifycore.ArchiveManifestDigest(manifest)
		if dErr != nil {
			return nil, fmt.Errorf("memrepo: manifest digest: %w", dErr)
		}
		sig, sErr := opts.SignDigest(digest)
		if sErr != nil {
			return nil, fmt.Errorf("memrepo: sign archive manifest: %w", sErr)
		}
		manifest.Signature = hex.EncodeToString(sig)
		cap.Trailer = &CapsuleTrailer{
			StreamDigest: digest,
			SignerPub:    manifest.SignerPub,
			Signature:    sig,
		}
	} else if digest, dErr := verifycore.ArchiveManifestDigest(manifest); dErr == nil {
		cap.Trailer = &CapsuleTrailer{
			StreamDigest: digest,
		}
	}
	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("memrepo: marshal manifest.json: %w", err)
	}
	st.entries[verifycore.ArchiveManifestPath] = manifestBytes

	modTime := time.Unix(cap.ExportedAt, 0).UTC()
	if cap.ExportedAt <= 0 {
		modTime = time.Unix(0, 0).UTC()
	}
	var out bytes.Buffer
	if err := writeDeterministicZIP(&out, st.entries, nil, modTime); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// WriteSpaceArchive writes cap as a standard Open Memory Archive (.zip) or encrypted vault .zip.
func WriteSpaceArchive(w io.Writer, cap *MemoryCapsule, opts CapsuleEncodeOpts) error {
	if cap == nil {
		return errors.New("memrepo: nil archive")
	}
	plainZip, err := encodePlainSpaceArchiveBytes(cap, opts)
	if err != nil {
		return err
	}
	if opts.WrapDEK == nil {
		_, err = w.Write(plainZip)
		return err
	}
	dek := make([]byte, 32)
	if _, err := io.ReadFull(crand.Reader, dek); err != nil {
		return fmt.Errorf("memrepo: generate vault DEK: %w", err)
	}
	var salt [4]byte
	if _, err := io.ReadFull(crand.Reader, salt[:]); err != nil {
		return fmt.Errorf("memrepo: generate vault salt: %w", err)
	}
	wrapped, recipPub, err := opts.WrapDEK(dek)
	if err != nil {
		return fmt.Errorf("memrepo: wrap vault DEK: %w", err)
	}
	if recipPub == "" {
		recipPub = opts.RecipientPub
	}
	env := verifycore.ArchiveVaultEnvelope{
		Format:       verifycore.ArchiveVaultFormatV2,
		KDF:          "BRC-42-ECDH",
		Cipher:       "AES-256-GCM",
		Compression:  "zip-deflate",
		Salt:         salt[:],
		WrappedDEK:   wrapped,
		RecipientPub: recipPub,
	}
	envBytes, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return fmt.Errorf("memrepo: marshal vault envelope: %w", err)
	}
	vaultEnc, err := sealVaultPayload(plainZip, dek, salt, envBytes)
	if err != nil {
		return fmt.Errorf("memrepo: seal vault payload: %w", err)
	}
	modTime := time.Unix(cap.ExportedAt, 0).UTC()
	if cap.ExportedAt <= 0 {
		modTime = time.Unix(0, 0).UTC()
	}
	outerEntries := map[string][]byte{
		"README.md":                         buildArchiveVaultReadme(recipPub),
		verifycore.ArchiveVaultEnvelopePath: envBytes,
		verifycore.ArchiveVaultPayloadPath:  vaultEnc,
	}
	storeOnly := map[string]bool{
		verifycore.ArchiveVaultPayloadPath: true,
	}
	return writeDeterministicZIP(w, outerEntries, storeOnly, modTime)
}

// WriteCapsuleStream writes cap as a standard Open Memory Archive (.zip).
func WriteCapsuleStream(w io.Writer, cap *MemoryCapsule, opts CapsuleEncodeOpts) error {
	return WriteSpaceArchive(w, cap, opts)
}

// --- Open Memory Archive (.zip) Decoding ---

func readSafeZIPFiles(raw []byte) (map[string][]byte, error) {
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return nil, fmt.Errorf("memrepo: invalid ZIP archive: %w", err)
	}
	if len(zr.File) > verifycore.MaxArchiveEntries {
		return nil, fmt.Errorf("memrepo: archive exceeds max entries (%d)", verifycore.MaxArchiveEntries)
	}
	files := make(map[string][]byte, len(zr.File))
	var total int64
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		if f.Name == "" || strings.HasPrefix(f.Name, "/") || strings.Contains(f.Name, "\\") {
			return nil, fmt.Errorf("memrepo: unsafe archive entry path %q", f.Name)
		}
		clean := path.Clean(f.Name)
		if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || clean != f.Name {
			return nil, fmt.Errorf("memrepo: unsafe archive entry path %q", f.Name)
		}
		if _, dup := files[f.Name]; dup {
			return nil, fmt.Errorf("memrepo: duplicate archive entry %q", f.Name)
		}
		rc, err := f.Open()
		if err != nil {
			return nil, fmt.Errorf("memrepo: open zip entry %q: %w", f.Name, err)
		}
		data, err := io.ReadAll(io.LimitReader(rc, verifycore.MaxArchiveEntryBytes+1))
		_ = rc.Close()
		if err != nil {
			return nil, fmt.Errorf("memrepo: read zip entry %q: %w", f.Name, err)
		}
		if int64(len(data)) > verifycore.MaxArchiveEntryBytes {
			return nil, fmt.Errorf("memrepo: archive entry %q exceeds size cap", f.Name)
		}
		total += int64(len(data))
		if total > MaxCapsuleDecodedBytes {
			return nil, errors.New("memrepo: archive exceeds maximum decoded size")
		}
		files[f.Name] = data
	}
	return files, nil
}

func resolveTraceLinePayload(filePath, lineSpec, ref string, files map[string][]byte) ([]byte, error) {
	raw, ok := files[filePath]
	if !ok {
		return nil, fmt.Errorf("memrepo: missing trace file %q", filePath)
	}
	var targetIdx int
	if _, err := fmt.Sscanf(lineSpec, "%d", &targetIdx); err != nil || targetIdx < 0 {
		return nil, fmt.Errorf("memrepo: invalid trace line ref %q", ref)
	}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 0, 64<<10), 16<<20)
	for idx := 0; sc.Scan(); idx++ {
		if idx != targetIdx {
			continue
		}
		var ct protocol.CanonicalTransition
		if err := json.Unmarshal(sc.Bytes(), &ct); err != nil {
			return nil, fmt.Errorf("memrepo: parse trace line %s: %w", ref, err)
		}
		return protocol.EncodeCanonicalTransitionCBOR(ct)
	}
	return nil, fmt.Errorf("memrepo: trace line %s not found", ref)
}

func resolveArchivePayloadRef(ref string, files map[string][]byte) ([]byte, error) {
	if filePath, lineSpec, hasHash := strings.Cut(ref, "#"); hasHash {
		return resolveTraceLinePayload(filePath, lineSpec, ref, files)
	}
	raw, ok := files[ref]
	if !ok {
		return nil, fmt.Errorf("memrepo: missing archive file %q", ref)
	}
	return raw, nil
}

func readCapsuleStreamInternal(r io.Reader, opts CapsuleVerifyOpts) (*MemoryCapsule, bool, error) {
	raw, err := io.ReadAll(io.LimitReader(r, MaxCapsuleDecodedBytes+1))
	if err != nil {
		return nil, false, fmt.Errorf("memrepo: read archive stream: %w", err)
	}
	if int64(len(raw)) > MaxCapsuleDecodedBytes {
		return nil, false, errors.New("memrepo: archive stream exceeds maximum allowed size")
	}
	return decodeArchiveBytesInternal(raw, opts, false)
}

func unwrapVaultArchive(envRaw []byte, files map[string][]byte, opts CapsuleVerifyOpts, encrypted bool) ([]byte, error) {
	if encrypted {
		return nil, errors.New("memrepo: nested encrypted vault archives are not allowed")
	}
	if opts.UnwrapDEK == nil {
		return nil, errors.New("memrepo: encrypted vault archive requires UnwrapDEK")
	}
	var env verifycore.ArchiveVaultEnvelope
	if jErr := json.Unmarshal(envRaw, &env); jErr != nil || env.Format != verifycore.ArchiveVaultFormatV2 {
		return nil, errors.New("memrepo: invalid vault envelope header")
	}
	if len(env.Salt) != 4 {
		return nil, errors.New("memrepo: invalid vault salt length")
	}
	hdr := CapsuleEnvelopeHeader{
		Version:      2,
		KDF:          env.KDF,
		Cipher:       env.Cipher,
		Compression:  env.Compression,
		Salt:         env.Salt,
		WrappedDEK:   env.WrappedDEK,
		RecipientPub: env.RecipientPub,
	}
	dek, uErr := opts.UnwrapDEK(hdr)
	if uErr != nil {
		return nil, fmt.Errorf("memrepo: unwrap vault DEK: %w", uErr)
	}
	vaultEnc, hasEnc := files[verifycore.ArchiveVaultPayloadPath]
	if !hasEnc {
		return nil, errors.New("memrepo: encrypted vault missing .nektar/vault.enc")
	}
	var salt [4]byte
	copy(salt[:], env.Salt)
	return openVaultPayload(vaultEnc, dek, salt, envRaw)
}

func verifyAndParseArchiveManifest(files map[string][]byte) (verifycore.ArchiveManifest, error) {
	manifestRaw, ok := files[verifycore.ArchiveManifestPath]
	if !ok {
		return verifycore.ArchiveManifest{}, errors.New("memrepo: ZIP is not a Nektar archive (missing .nektar/manifest.json)")
	}
	var m verifycore.ArchiveManifest
	if err := json.Unmarshal(manifestRaw, &m); err != nil {
		return verifycore.ArchiveManifest{}, fmt.Errorf("memrepo: parse manifest.json: %w", err)
	}
	if m.Format != verifycore.ArchiveFormatV2 {
		return verifycore.ArchiveManifest{}, fmt.Errorf("memrepo: unsupported archive format %q", m.Format)
	}
	for p, wantHex := range m.Files {
		data, exists := files[p]
		if !exists {
			return verifycore.ArchiveManifest{}, fmt.Errorf("memrepo: manifest file %q missing from archive", p)
		}
		sum := sha256.Sum256(data)
		if !strings.EqualFold(hex.EncodeToString(sum[:]), strings.TrimSpace(wantHex)) {
			return verifycore.ArchiveManifest{}, fmt.Errorf("memrepo: tampering detected (SHA-256 mismatch for %q)", p)
		}
	}
	for p := range files {
		if p == verifycore.ArchiveManifestPath {
			continue
		}
		if _, listed := m.Files[p]; !listed {
			return verifycore.ArchiveManifest{}, fmt.Errorf("memrepo: unlisted file %q injected into archive", p)
		}
	}
	return m, nil
}

func rehydrateArchiveProof(proof *archiveProofPayload, files map[string][]byte) (map[string]BlobObject, map[string]TreeObject, error) {
	blobs := proof.Blobs
	if blobs == nil {
		blobs = make(map[string]BlobObject)
	}
	for bh, ref := range proof.BlobFiles {
		b, exists := blobs[bh]
		if !exists {
			continue
		}
		data, rErr := resolveArchivePayloadRef(ref, files)
		if rErr != nil {
			return nil, nil, rErr
		}
		b.Inline = data
		blobs[bh] = b
	}
	for i := range proof.Fragments {
		f := &proof.Fragments[i]
		if len(f.Data) > 0 || f.Forgotten {
			continue
		}
		ref := proof.FragmentFiles[f.Seq]
		if ref == "" {
			continue
		}
		data, rErr := resolveArchivePayloadRef(ref, files)
		if rErr != nil {
			return nil, nil, rErr
		}
		f.Data = data
	}
	trees := proof.Trees
	if trees == nil {
		trees = make(map[string]TreeObject)
	}
	return blobs, trees, nil
}

func decodeArchiveBytesInternal(raw []byte, opts CapsuleVerifyOpts, encrypted bool) (*MemoryCapsule, bool, error) {
	files, err := readSafeZIPFiles(raw)
	if err != nil {
		return nil, encrypted, err
	}
	if envRaw, isVault := files[verifycore.ArchiveVaultEnvelopePath]; isVault {
		innerZip, uErr := unwrapVaultArchive(envRaw, files, opts, encrypted)
		if uErr != nil {
			return nil, true, uErr
		}
		return decodeArchiveBytesInternal(innerZip, opts, true)
	}

	m, err := verifyAndParseArchiveManifest(files)
	if err != nil {
		return nil, encrypted, err
	}
	proofRaw, hasProof := files[verifycore.ArchiveProofPath]
	if !hasProof {
		return nil, encrypted, errors.New("memrepo: missing .nektar/proof.json")
	}
	var proof archiveProofPayload
	if err := json.Unmarshal(proofRaw, &proof); err != nil {
		return nil, encrypted, fmt.Errorf("memrepo: parse proof.json: %w", err)
	}
	blobs, trees, err := rehydrateArchiveProof(&proof, files)
	if err != nil {
		return nil, encrypted, err
	}
	digest, err := verifycore.ArchiveManifestDigest(m)
	if err != nil {
		return nil, encrypted, fmt.Errorf("memrepo: manifest digest: %w", err)
	}
	var sigBytes []byte
	if m.Signature != "" {
		sigBytes, err = hex.DecodeString(strings.TrimSpace(m.Signature))
		if err != nil {
			return nil, encrypted, fmt.Errorf("memrepo: invalid manifest signature hex: %w", err)
		}
	}
	capObj := &MemoryCapsule{
		Format:            m.Format,
		Network:           m.Network,
		Repo:              m.Space,
		Branch:            m.Branch,
		GenesisPub:        m.GenesisPub,
		GenesisShardID:    m.GenesisShardID,
		OwnerPub:          m.OwnerPub,
		BaseCommit:        m.BaseCommit,
		HeadCommit:        m.HeadCommit,
		BaseAnchorN:       m.BaseAnchorN,
		BaseAnchorTxID:    m.BaseAnchorTxID,
		BaseStateQ:        m.BaseStateQ,
		BasePhase:         m.BasePhase,
		BaseMmrRoot:       m.BaseMmrRoot,
		SelfContained:     m.SelfContained,
		ExportedAt:        m.ExportedAt,
		Commits:           proof.Commits,
		Trees:             trees,
		Blobs:             blobs,
		Transitions:       proof.Transitions,
		Anchors:           proof.Anchors,
		AnchorConsistency: proof.AnchorConsistency,
		Fragments:         proof.Fragments,
		BatchProofs:       proof.BatchProofs,
		Trailer: &CapsuleTrailer{
			StreamDigest: digest,
			SignerPub:    m.SignerPub,
			Signature:    sigBytes,
		},
	}
	return capObj, encrypted, nil
}

// ReadSpaceArchive decodes and integrity-checks a standard Open Memory Archive (.zip) or vault .zip.
func ReadSpaceArchive(r io.Reader, opts CapsuleVerifyOpts) (*MemoryCapsule, error) {
	capObj, _, err := readCapsuleStreamInternal(r, opts)
	return capObj, err
}

// ReadCapsuleStream decodes a standard Open Memory Archive (.zip) from r.
func ReadCapsuleStream(r io.Reader, opts CapsuleVerifyOpts) (*MemoryCapsule, error) {
	return ReadSpaceArchive(r, opts)
}

func verifyTrailerSignature(tr *CapsuleTrailer, required bool) error {
	if tr == nil || len(tr.StreamDigest) != 32 {
		return errors.New("memrepo: archive missing verified manifest digest")
	}
	if len(tr.Signature) == 0 {
		if required {
			return errors.New("memrepo: archive missing required exporter signature")
		}
		return nil
	}
	if strings.TrimSpace(tr.SignerPub) == "" {
		return errors.New("memrepo: archive signature present without signerPub")
	}
	if err := core.FastVerifyStrictBytes(tr.SignerPub, tr.Signature, tr.StreamDigest); err != nil {
		return fmt.Errorf("memrepo: archive manifest signature invalid: %w", err)
	}
	return nil
}

// WriteFlatMarkdown formats all active plaintext notes of cap into a clean standalone Markdown file.
func WriteFlatMarkdown(cap *MemoryCapsule, objects bstack.ObjectStore) ([]byte, error) {
	if cap == nil {
		return nil, errors.New("memrepo: nil archive")
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n", cap.Repo)
	if cap.Branch != "" || cap.HeadCommit != "" {
		fmt.Fprintf(&b, "> Branch: `%s`", cap.Branch)
		if cap.HeadCommit != "" {
			short := cap.HeadCommit
			if len(short) > 12 {
				short = short[:12]
			}
			fmt.Fprintf(&b, " · Head: `%s`", short)
		}
		b.WriteString("\n\n")
	}
	wrote := 0
	for _, f := range cap.Fragments {
		if f.Forgotten || core.NormalizeRecordClass(f.RecordClass) == core.RecordClassTrace {
			continue
		}
		data := f.Data
		if len(data) == 0 && f.BlobHash != "" {
			if bl, ok := cap.Blobs[f.BlobHash]; ok && !bl.Redacted && !bl.Encrypted {
				data = ResolveBlobBytes(bl, objects)
			}
		}
		if len(data) == 0 || !utf8.Valid(data) {
			continue
		}
		title := strings.TrimSpace(f.Path)
		if title == "" {
			title = fmt.Sprintf("Note #%d", f.Seq)
		}
		fmt.Fprintf(&b, "## %s\n\n%s\n\n", title, strings.TrimSpace(string(data)))
		wrote++
	}
	if wrote == 0 {
		b.WriteString("_No shareable plaintext notes in this Space._\n\n")
	}
	fmt.Fprintf(&b, "---\n\n_%s_\n", archiveTruthNote)
	return []byte(b.String()), nil
}
