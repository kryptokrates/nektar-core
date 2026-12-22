package archive

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"path"
	"strings"
	"unicode/utf8"

	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/chaintracker"
	"github.com/lightwebinc/bcommon/guard"

	"github.com/kryptokrates/nektar-core/contracts"
	"github.com/kryptokrates/nektar-core/core"
)

const (
	// ArchiveFormatV2 identifies a standard Open Memory Archive (.zip).
	ArchiveFormatV2 = "nektar-archive/v2"
	// ArchiveVaultFormatV2 identifies an encrypted vault wrapper (.zip).
	ArchiveVaultFormatV2 = "nektar-vault/v2"

	// ArchiveManifestPath is the canonical signed manifest inside every Space .zip archive.
	ArchiveManifestPath = ".nektar/manifest.json"
	// ArchiveProofPath is the deduplicated cryptographic proof document inside every Space .zip archive.
	ArchiveProofPath = ".nektar/proof.json"
	// ArchiveVaultEnvelopePath is the plaintext JSON AEAD header inside an encrypted vault .zip.
	ArchiveVaultEnvelopePath = ".nektar/envelope.json"
	// ArchiveVaultPayloadPath is the chunked AES-256-GCM ciphertext inside an encrypted vault .zip.
	ArchiveVaultPayloadPath = ".nektar/vault.enc"

	// MaxArchiveDecodedBytes caps total decompressed bytes read from a Space .zip archive (256 MiB).
	MaxArchiveDecodedBytes int64 = 256 << 20
	// MaxArchiveEntryBytes caps any single entry inside a Space .zip archive (64 MiB).
	MaxArchiveEntryBytes int64 = 64 << 20
	// MaxArchiveEntries caps total ZIP entries to prevent file-table DoS.
	MaxArchiveEntries = 20000

	archiveTruthNote = "This archive proves these records were saved and not changed since. It does not prove they are true."
)

// ArchiveManifest is the signed `.nektar/manifest.json` index inside every standard Space `.zip`.
type ArchiveManifest struct {
	Format         string            `json:"format"`
	Network        string            `json:"network,omitempty"`
	Space          string            `json:"space"`
	Branch         string            `json:"branch"`
	GenesisPub     string            `json:"genesisPub,omitempty"`
	GenesisShardID string            `json:"genesisShardId,omitempty"`
	OwnerPub       string            `json:"ownerPub,omitempty"`
	BaseCommit     string            `json:"baseCommit,omitempty"`
	HeadCommit     string            `json:"headCommit,omitempty"`
	BaseAnchorN    int64             `json:"baseAnchorN"`
	BaseAnchorTxID string            `json:"baseAnchorTxid,omitempty"`
	BaseStateQ     []byte            `json:"baseStateQ,omitempty"`
	BaseMmrRoot    []byte            `json:"baseMmrRoot,omitempty"`
	SelfContained  bool              `json:"selfContained,omitempty"`
	IncludesTraces bool              `json:"includesTraces,omitempty"`
	ExportedAt     int64             `json:"exportedAt"`
	Files          map[string]string `json:"files"` // relative ZIP path -> lowercase SHA-256 hex
	SignerPub      string            `json:"signerPub,omitempty"`
	Signature      string            `json:"signature,omitempty"` // hex DER ECDSA over DSHA256(TagArchiveManifestV2 || canonicalJSON)
	TruthNote      string            `json:"truthNote"`
}

// ArchiveVaultEnvelope is the authenticated plaintext `.nektar/envelope.json` header of an encrypted vault `.zip`.
type ArchiveVaultEnvelope struct {
	Format       string `json:"format"`
	KDF          string `json:"kdf"`
	Cipher       string `json:"cipher"`
	Compression  string `json:"compression"`
	Salt         []byte `json:"salt"`
	WrappedDEK   []byte `json:"wrappedDek"`
	RecipientPub string `json:"recipientPub,omitempty"`
}

// ArchiveFragmentProof holds the cryptographic metadata for one Note or Execution Trace in `.nektar/proof.json`.
// Plaintext bytes live once in `notes/*` or `traces/*.jsonl` (referenced by FragmentFiles) to prevent duplication.
type ArchiveFragmentProof struct {
	Shard          string   `json:"shard"`
	Seq            int64    `json:"seq"`
	HDP            string   `json:"hdp"`
	Leaf           string   `json:"leaf"`
	Data           []byte   `json:"data,omitempty"`
	Ciphertext     []byte   `json:"ciphertext,omitempty"`
	KeyedMeta      []byte   `json:"keyedMeta,omitempty"`
	Provenance     []byte   `json:"provenance,omitempty"`
	Level          int      `json:"level"`
	Class          string   `json:"class,omitempty"`
	BorgGroup      string   `json:"borgGroup,omitempty"`
	LatticeEpoch   uint64   `json:"latticeEpoch,omitempty"`
	BatchN         int64    `json:"batchN"`
	LeafIndex      int      `json:"leafIndex"`
	AnchorTxID     string   `json:"anchorTxid,omitempty"`
	Forgotten      bool     `json:"forgotten,omitempty"`
	CreatedAt      int64    `json:"createdAt,omitempty"`
	Path           string   `json:"path,omitempty"`
	ContentSHA256  string   `json:"contentSha256,omitempty"`
	MPERoot        string   `json:"mpeRoot,omitempty"`
	CommitHash     string   `json:"commitHash,omitempty"`
	TransitionHash string   `json:"transitionHash,omitempty"`
	RecordClass    string   `json:"recordClass,omitempty"`
	SessionID      string   `json:"sessionId,omitempty"`
	TraceID        string   `json:"traceId,omitempty"`
}

// ArchiveAnchorProof holds one BSV NektarAnchor batch proof inside `.nektar/proof.json`.
type ArchiveAnchorProof struct {
	Shard         string `json:"shard"`
	ShardID       string `json:"shardId,omitempty"`
	N             int64  `json:"n"`
	Size          int    `json:"size"`
	RootHex       string `json:"R"`
	ChainedHex    string `json:"Rp"`
	StateHash     string `json:"stateHash,omitempty"`
	MmrRoot       string `json:"mmrRoot,omitempty"`
	BatchMetaJSON []byte `json:"batchMetaJson,omitempty"`
	TxID          string `json:"txid"`
	Beef          []byte `json:"beef,omitempty"`
	Settled       bool   `json:"settled,omitempty"`
	BlockHeight   int64  `json:"blockHeight,omitempty"`
	CreatedAt     int64  `json:"createdAt,omitempty"`
}

// ArchiveProofDoc is the `.nektar/proof.json` subset verified offline by verifycore (CLI & browser WASM).
type ArchiveProofDoc struct {
	Fragments         []ArchiveFragmentProof                `json:"fragments,omitempty"`
	FragmentFiles     map[int64]string                      `json:"fragmentFiles,omitempty"` // seq -> ZIP path (or "traces/<s>.jsonl#<line>")
	Transitions       []core.TransitionRecord               `json:"transitions,omitempty"`
	Anchors           []ArchiveAnchorProof                  `json:"anchors,omitempty"`
	BatchProofs       map[int64]*core.SubsetDisclosureProof `json:"batchProofs,omitempty"`
	AnchorConsistency *core.MMRConsistencyProof             `json:"anchorConsistency,omitempty"`
}

// VerifiedArchiveNote summarizes one verified Markdown note inside a Space `.zip` archive.
type VerifiedArchiveNote struct {
	Seq         int64  `json:"seq"`
	Path        string `json:"path"`
	ArchivePath string `json:"archivePath,omitempty"`
	Snippet     string `json:"snippet,omitempty"`
	Text        string `json:"text,omitempty"`
	Anchored    bool   `json:"anchored"`
	BlockHeight int64  `json:"blockHeight,omitempty"`
	CreatedAt   int64  `json:"createdAt,omitempty"`
}

// ArchiveVerifyOptions configures offline verification of an Open Memory Archive `.zip`.
type ArchiveVerifyOptions struct {
	Tracker           chaintracker.ChainTracker
	OfflineStructural bool
	RequireSignature  bool
	ExpectedNetwork   string
}

// ArchiveVerifyReport summarizes standalone offline verification of a Space `.zip` archive.
type ArchiveVerifyReport struct {
	OK                  bool                  `json:"ok"`
	Verdict             string                `json:"verdict"`            // green | amber | red
	Finality            string                `json:"finality,omitempty"` // local_signed | mempool_accepted | block_settled | reorged_orphaned
	LatencyNote         string                `json:"latencyNote,omitempty"`
	NotBeforeMinHeight  uint32                `json:"notBeforeMinHeight,omitempty"`
	AnchoredMaxHeight   int64                 `json:"anchoredMaxHeight,omitempty"`
	ReorgedAnchors      int                   `json:"reorgedAnchors,omitempty"`
	RenewalsVerified    int                   `json:"renewalsVerified,omitempty"`
	Format              string                `json:"format"`
	Space               string                `json:"space,omitempty"`
	Branch              string                `json:"branch,omitempty"`
	Network             string                `json:"network,omitempty"`
	HeadCommit          string                `json:"headCommit,omitempty"`
	GenesisShardID      string                `json:"genesisShardId,omitempty"`
	SignerPub           string                `json:"signerPub,omitempty"`
	ManifestSigned      bool                  `json:"manifestSigned"`
	EncryptedVault      bool                  `json:"encryptedVault,omitempty"`
	FilesVerified       int                   `json:"filesVerified"`
	NotesVerified       int                   `json:"notesVerified"`
	TracesVerified      int                   `json:"tracesVerified"`
	TransitionsVerified int                   `json:"transitionsVerified,omitempty"`
	AnchorsVerified     int                   `json:"anchorsVerified"`
	SettledAnchors      int                   `json:"settledAnchors"`
	Notes               []VerifiedArchiveNote `json:"notes,omitempty"`
	Reason              string                `json:"reason,omitempty"`
	TruthNote           string                `json:"truthNote"`
}

// ArchiveManifestDigest computes the canonical digest signed in `.nektar/manifest.json`.
func ArchiveManifestDigest(m ArchiveManifest) ([]byte, error) {
	m.Signature = ""
	raw, err := core.CanonicalJSON(m)
	if err != nil {
		return nil, err
	}
	return core.DSHA256(core.Concat(core.TagArchiveManifestV2, raw)), nil
}

// IsNektarArchiveZIP reports whether raw is a ZIP archive containing a Nektar Open Memory Archive
// (`.nektar/manifest.json`) or encrypted vault wrapper (`.nektar/envelope.json`).
func IsNektarArchiveZIP(raw []byte) bool {
	if len(raw) < 4 || raw[0] != 'P' || raw[1] != 'K' || raw[2] != 0x03 || raw[3] != 0x04 {
		return false
	}
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return false
	}
	for _, f := range zr.File {
		if f.Name == ArchiveManifestPath || f.Name == ArchiveVaultEnvelopePath || f.Name == ArchiveRenewalPath {
			return true
		}
	}
	return false
}

func validateArchiveEntryPath(name string) error {
	if name == "" || strings.HasPrefix(name, "/") || strings.HasPrefix(name, "\\") || strings.Contains(name, "\\") || strings.ContainsRune(name, '\x00') {
		return fmt.Errorf("invalid archive entry path %q", name)
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("control character in archive entry path %q", name)
		}
	}
	clean := path.Clean(name)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || clean != strings.TrimSuffix(name, "/") {
		return fmt.Errorf("unsafe archive entry path %q", name)
	}
	return nil
}

func readSafeZIPMap(zipBytes []byte) (map[string][]byte, error) {
	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		return nil, fmt.Errorf("not a valid ZIP archive: %w", err)
	}
	if len(zr.File) > MaxArchiveEntries {
		return nil, fmt.Errorf("archive exceeds max entry count (%d)", MaxArchiveEntries)
	}
	files := make(map[string][]byte, len(zr.File))
	var total int64
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		if err := validateArchiveEntryPath(f.Name); err != nil {
			return nil, err
		}
		if _, dup := files[f.Name]; dup {
			return nil, fmt.Errorf("duplicate archive entry %q", f.Name)
		}
		rc, err := f.Open()
		if err != nil {
			return nil, fmt.Errorf("open archive entry %q: %w", f.Name, err)
		}
		data, err := io.ReadAll(io.LimitReader(rc, MaxArchiveEntryBytes+1))
		_ = rc.Close()
		if err != nil {
			return nil, fmt.Errorf("read archive entry %q: %w", f.Name, err)
		}
		if int64(len(data)) > MaxArchiveEntryBytes {
			return nil, fmt.Errorf("archive entry %q exceeds %d byte cap", f.Name, MaxArchiveEntryBytes)
		}
		total += int64(len(data))
		if total > MaxArchiveDecodedBytes {
			return nil, fmt.Errorf("archive decompressed size exceeds %d byte cap", MaxArchiveDecodedBytes)
		}
		files[f.Name] = data
	}
	return files, nil
}

func failArchive(rep *ArchiveVerifyReport, reason string) *ArchiveVerifyReport {
	rep.OK = false
	rep.Verdict = "red"
	rep.Reason = reason
	return rep
}

func verifyArchiveManifestAndFiles(files map[string][]byte, opts ArchiveVerifyOptions, rep *ArchiveVerifyReport) (*ArchiveManifest, bool) {
	manifestRaw, ok := files[ArchiveManifestPath]
	if !ok {
		failArchive(rep, "missing .nektar/manifest.json")
		return nil, false
	}
	var m ArchiveManifest
	if err := json.Unmarshal(manifestRaw, &m); err != nil {
		failArchive(rep, "invalid .nektar/manifest.json: "+err.Error())
		return nil, false
	}
	if m.Format != ArchiveFormatV2 {
		failArchive(rep, fmt.Sprintf("unsupported archive format %q (expected %s)", m.Format, ArchiveFormatV2))
		return nil, false
	}
	rep.Format = m.Format
	rep.Space = m.Space
	rep.Branch = m.Branch
	rep.Network = m.Network
	rep.HeadCommit = m.HeadCommit
	rep.GenesisShardID = m.GenesisShardID
	rep.SignerPub = m.SignerPub
	if m.TruthNote != "" {
		rep.TruthNote = m.TruthNote
	}
	if opts.ExpectedNetwork != "" && m.Network != "" && !strings.EqualFold(opts.ExpectedNetwork, m.Network) {
		failArchive(rep, fmt.Sprintf("archive network %q does not match expected %q", m.Network, opts.ExpectedNetwork))
		return nil, false
	}
	if m.Signature != "" || opts.RequireSignature {
		if m.SignerPub == "" || m.Signature == "" {
			failArchive(rep, "archive manifest missing required signature or signerPub")
			return nil, false
		}
		sigBytes, sErr := hex.DecodeString(strings.TrimSpace(m.Signature))
		if sErr != nil || len(sigBytes) == 0 {
			failArchive(rep, "malformed archive manifest signature hex")
			return nil, false
		}
		digest, dErr := ArchiveManifestDigest(m)
		if dErr != nil {
			failArchive(rep, "compute manifest digest: "+dErr.Error())
			return nil, false
		}
		if err := core.FastVerifyStrictBytes(m.SignerPub, sigBytes, digest); err != nil {
			failArchive(rep, "archive manifest signature invalid: "+err.Error())
			return nil, false
		}
		rep.ManifestSigned = true
	}
	for p, wantHex := range m.Files {
		raw, exists := files[p]
		if !exists {
			failArchive(rep, fmt.Sprintf("manifest file %q is missing from archive", p))
			return nil, false
		}
		sum := sha256.Sum256(raw)
		if !strings.EqualFold(hex.EncodeToString(sum[:]), strings.TrimSpace(wantHex)) {
			failArchive(rep, fmt.Sprintf("tampering detected: SHA-256 mismatch for %q", p))
			return nil, false
		}
		rep.FilesVerified++
	}
	for p := range files {
		if p == ArchiveManifestPath {
			continue
		}
		if _, listed := m.Files[p]; !listed {
			failArchive(rep, fmt.Sprintf("unlisted file %q injected into archive", p))
			return nil, false
		}
	}
	return &m, true
}

func resolveTraceLineJSON(filePath, lineSpec, ref string, seq int64, files map[string][]byte) ([]byte, error) {
	raw, ok := files[filePath]
	if !ok {
		return nil, fmt.Errorf("missing trace file %q for seq=%d", filePath, seq)
	}
	var targetIdx int
	if _, err := fmt.Sscanf(lineSpec, "%d", &targetIdx); err != nil || targetIdx < 0 {
		return nil, fmt.Errorf("invalid trace line ref %q for seq=%d", ref, seq)
	}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 0, 64<<10), 16<<20)
	for idx := 0; sc.Scan(); idx++ {
		if idx != targetIdx {
			continue
		}
		var ct core.CanonicalTransition
		if err := json.Unmarshal(sc.Bytes(), &ct); err != nil {
			return nil, fmt.Errorf("parse trace line %s: %w", ref, err)
		}
		return core.EncodeCanonicalTransitionCBOR(ct)
	}
	return nil, fmt.Errorf("trace line %s not found", ref)
}

func resolveArchiveFragmentData(frag ArchiveFragmentProof, ref string, files map[string][]byte) ([]byte, error) {
	if len(frag.Data) > 0 || ref == "" {
		return frag.Data, nil
	}
	if filePath, lineSpec, hasHash := strings.Cut(ref, "#"); hasHash {
		return resolveTraceLineJSON(filePath, lineSpec, ref, frag.Seq, files)
	}
	raw, ok := files[ref]
	if !ok {
		return nil, fmt.Errorf("missing archive payload %q for seq=%d", ref, frag.Seq)
	}
	return raw, nil
}

type archiveAnchorState struct {
	expectedN int64
	isInc     bool
	prevRp    []byte
	prevTx    *transaction.Transaction
	anchorByN map[int64]ArchiveAnchorProof
	heightByN map[int64]int64
	manifest  *ArchiveManifest
	proof     *ArchiveProofDoc
	opts      ArchiveVerifyOptions
	rep       *ArchiveVerifyReport
}

func verifyArchiveAnchorBUMP(ctx context.Context, a ArchiveAnchorProof, tx *transaction.Transaction, cur *archiveAnchorState) bool {
	if tx.MerklePath == nil {
		return true
	}
	root, rErr := tx.MerklePath.ComputeRoot(tx.TxID())
	if rErr != nil || root == nil {
		failArchive(cur.rep, fmt.Sprintf("anchor n=%d invalid BUMP", a.N))
		return false
	}
	if !cur.opts.OfflineStructural && cur.opts.Tracker != nil {
		valid, vErr := cur.opts.Tracker.IsValidRootForHeight(ctx, root, tx.MerklePath.BlockHeight)
		if vErr != nil {
			failArchive(cur.rep, fmt.Sprintf("anchor n=%d header lookup failed: %v", a.N, vErr))
			return false
		}
		if !valid {
			cur.rep.ReorgedAnchors++
			cur.rep.Finality = "reorged_orphaned"
			failArchive(cur.rep, fmt.Sprintf("anchor n=%d BUMP root rejected by PoW headers (orphaned/reorged branch)", a.N))
			return false
		}
	}
	cur.rep.SettledAnchors++
	cur.heightByN[a.N] = int64(tx.MerklePath.BlockHeight)
	recordArchiveSettledHeight(int64(tx.MerklePath.BlockHeight), cur.rep)
	return true
}

func verifySingleArchiveAnchor(ctx context.Context, idx int, a ArchiveAnchorProof, cur *archiveAnchorState) bool {
	if a.N != cur.expectedN || a.N < 0 || a.Size < 0 {
		failArchive(cur.rep, fmt.Sprintf("anchor batch gap or invalid counts: expected n=%d got %d", cur.expectedN, a.N))
		return false
	}
	if isSponsored, _, bh, sErr := VerifySponsoredBatchAnchor(ctx, a.RootHex, a.TxID, a.Size, a.BatchMetaJSON, a.Beef, CompositeVerifyOptions{
		Tracker:           cur.opts.Tracker,
		OfflineStructural: cur.opts.OfflineStructural,
		AllowUnsettled:    true,
	}); isSponsored {
		if sErr != nil {
			failArchive(cur.rep, fmt.Sprintf("anchor n=%d sponsored verification failed: %v", a.N, sErr))
			return false
		}
		rBytes, err1 := hex.DecodeString(strings.TrimSpace(a.RootHex))
		rpBytes, err2 := hex.DecodeString(strings.TrimSpace(a.ChainedHex))
		if err1 != nil || err2 != nil || len(rBytes) != 32 || len(rpBytes) != 32 {
			failArchive(cur.rep, fmt.Sprintf("anchor n=%d sponsored anchor invalid R/Rp hex", a.N))
			return false
		}
		if idx == 0 && cur.isInc {
			mmrBytes, err3 := hex.DecodeString(strings.TrimSpace(a.MmrRoot))
			if err3 != nil || len(mmrBytes) != 32 || cur.proof.AnchorConsistency == nil || len(cur.manifest.BaseMmrRoot) != 32 {
				failArchive(cur.rep, fmt.Sprintf("incremental sponsored archive at anchor n=%d missing MMR consistency proof", a.N))
				return false
			}
			if cErr := core.VerifyMMRConsistency(cur.manifest.BaseMmrRoot, mmrBytes, cur.proof.AnchorConsistency); cErr != nil {
				failArchive(cur.rep, fmt.Sprintf("anchor n=%d sponsored MMR consistency proof invalid: %v", a.N, cErr))
				return false
			}
		} else {
			wantRp := core.ChainRp(cur.prevRp, rBytes, uint64(a.Size)) //nolint:gosec // a.Size >= 0 checked above
			if !core.EqualBytes(wantRp, rpBytes) {
				failArchive(cur.rep, fmt.Sprintf("anchor n=%d sponsored R' chain link broken", a.N))
				return false
			}
		}
		if bh > 0 {
			cur.rep.SettledAnchors++
			cur.heightByN[a.N] = int64(bh)
			recordArchiveSettledHeight(int64(bh), cur.rep)
		}
		cur.anchorByN[a.N] = a
		cur.prevTx = nil
		cur.prevRp = rpBytes
		cur.expectedN++
		cur.rep.AnchorsVerified++
		return true
	}
	if len(a.Beef) == 0 {
		failArchive(cur.rep, fmt.Sprintf("anchor n=%d missing BEEF", a.N))
		return false
	}
	parsedBeef, tx, txHash, err := guard.ParseBEEF(a.Beef, guard.DefaultBound)
	if err != nil || tx == nil || txHash == nil || len(tx.Outputs) == 0 || tx.Outputs[0].LockingScript == nil {
		failArchive(cur.rep, fmt.Sprintf("anchor n=%d invalid BEEF", a.N))
		return false
	}
	if !contracts.IsSpendableNektarAnchorScript(*tx.Outputs[0].LockingScript) {
		// Historical pre-v4 non-spendable anchor prior to a verified legacy_script_upgrade.
		hasLegacyUpgrade := false
		for j := idx + 1; j < len(cur.proof.Anchors); j++ {
			var nextMeta core.BatchAnchorMeta
			if len(cur.proof.Anchors[j].BatchMetaJSON) > 0 && json.Unmarshal(cur.proof.Anchors[j].BatchMetaJSON, &nextMeta) == nil &&
				nextMeta.ReanchorReason == core.ReanchorLegacyScriptUpgrade {
				hasLegacyUpgrade = true
				break
			}
		}
		if !hasLegacyUpgrade || idx == len(cur.proof.Anchors)-1 {
			failArchive(cur.rep, fmt.Sprintf("anchor n=%d invalid NektarAnchor script (not spendable v4)", a.N))
			return false
		}
		rBytes, err1 := hex.DecodeString(strings.TrimSpace(a.RootHex))
		rpBytes, err2 := hex.DecodeString(strings.TrimSpace(a.ChainedHex))
		if err1 != nil || err2 != nil || len(rBytes) != 32 || len(rpBytes) != 32 {
			failArchive(cur.rep, fmt.Sprintf("anchor n=%d legacy anchor invalid R/Rp hex", a.N))
			return false
		}
		if idx != 0 || !cur.isInc {
			wantRp := core.ChainRp(cur.prevRp, rBytes, uint64(a.Size)) //nolint:gosec // a.Size >= 0 checked above
			if !core.EqualBytes(wantRp, rpBytes) {
				failArchive(cur.rep, fmt.Sprintf("anchor n=%d legacy R' chain link broken", a.N))
				return false
			}
		}
		if !verifyArchiveAnchorBUMP(ctx, a, tx, cur) {
			return false
		}
		cur.anchorByN[a.N] = a
		cur.prevTx = nil
		cur.prevRp = rpBytes
		cur.expectedN++
		cur.rep.AnchorsVerified++
		return true
	}
	st, err := contracts.DecodeNektarAnchor(*tx.Outputs[0].LockingScript)
	if err != nil {
		failArchive(cur.rep, fmt.Sprintf("anchor n=%d invalid NektarAnchor script: %v", a.N, err))
		return false
	}
	if st.N != uint64(a.N) || st.Size != uint64(a.Size) || //nolint:gosec // a.N >= 0 && a.Size >= 0 checked above
		!strings.EqualFold(hex.EncodeToString(st.R), a.RootHex) ||
		!strings.EqualFold(hex.EncodeToString(st.Rp), a.ChainedHex) ||
		(txHash.String() != a.TxID && a.TxID != "") {
		failArchive(cur.rep, fmt.Sprintf("anchor n=%d state mismatch vs NektarAnchor output", a.N))
		return false
	}
	if !verifyArchiveAnchorLink(idx, a, st, cur) {
		return false
	}
	if cur.prevTx != nil {
		var meta core.BatchAnchorMeta
		_ = json.Unmarshal(a.BatchMetaJSON, &meta)
		if meta.ReanchorReason == core.ReanchorCustodyHandoff {
			prevSt, pErr := contracts.DecodeNektarAnchor(*cur.prevTx.Outputs[0].LockingScript)
			if pErr != nil || prevSt.Shard != st.Shard || prevSt.OwnerPub != st.OwnerPub || bytes.Equal(prevSt.OwnerPKH, st.OwnerPKH) {
				failArchive(cur.rep, fmt.Sprintf("anchor n=%d invalid custody_handoff boundary", a.N))
				return false
			}
		} else if lErr := contracts.VerifyAnchorUTXOLineageWithBEEF(cur.prevTx, tx, parsedBeef); lErr != nil {
			failArchive(cur.rep, fmt.Sprintf("anchor n=%d UTXO lineage broken: %v", a.N, lErr))
			return false
		}
	}
	if !verifyArchiveAnchorBUMP(ctx, a, tx, cur) {
		return false
	}
	cur.anchorByN[a.N] = a
	cur.prevTx = tx
	cur.prevRp = st.Rp
	cur.expectedN++
	cur.rep.AnchorsVerified++
	return true
}

func verifyArchiveAnchorLink(idx int, a ArchiveAnchorProof, st *contracts.AnchorState, cur *archiveAnchorState) bool {
	if idx == 0 && cur.isInc {
		if cur.proof.AnchorConsistency == nil || len(cur.manifest.BaseMmrRoot) != 32 {
			failArchive(cur.rep, fmt.Sprintf("incremental archive at anchor n=%d missing MMR consistency proof", a.N))
			return false
		}
		if cErr := core.VerifyMMRConsistency(cur.manifest.BaseMmrRoot, st.MmrRoot, cur.proof.AnchorConsistency); cErr != nil {
			failArchive(cur.rep, fmt.Sprintf("anchor n=%d MMR consistency proof invalid: %v", a.N, cErr))
			return false
		}
		return true
	}
	wantRp := core.ChainRpWithTag(st.Tag, cur.prevRp, st.R, st.Size)
	if !core.EqualBytes(wantRp, st.Rp) {
		failArchive(cur.rep, fmt.Sprintf("anchor n=%d R' chain link broken", a.N))
		return false
	}
	return true
}

func verifyArchiveAnchors(
	ctx context.Context,
	m *ArchiveManifest,
	proof *ArchiveProofDoc,
	opts ArchiveVerifyOptions,
	rep *ArchiveVerifyReport,
) (map[int64]ArchiveAnchorProof, map[int64]int64, bool) {
	isInc := m.BaseAnchorN >= 0 && len(proof.Anchors) > 0 && proof.Anchors[0].N == m.BaseAnchorN+1
	cur := &archiveAnchorState{
		isInc:     isInc,
		prevRp:    core.Zero32Bytes(),
		anchorByN: make(map[int64]ArchiveAnchorProof, len(proof.Anchors)),
		heightByN: make(map[int64]int64, len(proof.Anchors)),
		manifest:  m,
		proof:     proof,
		opts:      opts,
		rep:       rep,
	}
	if isInc {
		cur.expectedN = m.BaseAnchorN + 1
	}
	for idx, a := range proof.Anchors {
		if !verifySingleArchiveAnchor(ctx, idx, a, cur) {
			return nil, nil, false
		}
	}
	return cur.anchorByN, cur.heightByN, true
}

func verifyArchiveTraceLeaf(f ArchiveFragmentProof, data, hdpBytes []byte, rep *ArchiveVerifyReport) (string, bool) {
	transBytes, tErr := hex.DecodeString(strings.TrimSpace(f.TransitionHash))
	if tErr != nil || len(transBytes) != 32 {
		failArchive(rep, fmt.Sprintf("trace seq=%d missing 32-byte transitionHash", f.Seq))
		return "", false
	}
	if len(data) > 0 {
		if err := core.VerifyTraceRecordPayload(data, f.Class, transBytes); err != nil {
			failArchive(rep, fmt.Sprintf("trace seq=%d %v", f.Seq, err))
			return "", false
		}
	}
	wantLeaf := core.ToHex(core.ComputeTraceLeafEnvelope(hdpBytes, core.ComputeEH(f.Ciphertext), transBytes))
	if !strings.EqualFold(f.Leaf, wantLeaf) {
		failArchive(rep, fmt.Sprintf("trace seq=%d 0x02 leaf commitment mismatch", f.Seq))
		return "", false
	}
	return wantLeaf, true
}

func verifyArchiveNoteLeaf(f ArchiveFragmentProof, hdpBytes []byte, rep *ArchiveVerifyReport) (string, bool) {
	mpeBytes, mErr := hex.DecodeString(strings.TrimSpace(f.MPERoot))
	if mErr != nil || len(mpeBytes) != 32 {
		failArchive(rep, fmt.Sprintf("note seq=%d missing 32-byte MPE root", f.Seq))
		return "", false
	}
	var contentBytes, commitBytes, transBytes []byte
	if s := strings.TrimSpace(f.ContentSHA256); s != "" {
		b, cErr := hex.DecodeString(s)
		if cErr != nil || len(b) != 32 {
			failArchive(rep, fmt.Sprintf("note seq=%d invalid contentSha256", f.Seq))
			return "", false
		}
		contentBytes = b
	}
	if cb, cErr := hex.DecodeString(strings.TrimSpace(f.CommitHash)); cErr == nil && len(cb) == 32 {
		commitBytes = cb
	}
	if tb, tErr := hex.DecodeString(strings.TrimSpace(f.TransitionHash)); tErr == nil && len(tb) == 32 {
		transBytes = tb
	}
	wantLeaf := core.ToHex(core.ComputeLeaf(core.Fragment{
		HDP:            hdpBytes,
		Ciphertext:     f.Ciphertext,
		MPERoot:        mpeBytes,
		ContentSHA256:  contentBytes,
		CommitHash:     commitBytes,
		TransitionHash: transBytes,
	}))
	if !strings.EqualFold(f.Leaf, wantLeaf) {
		failArchive(rep, fmt.Sprintf("note seq=%d leaf commitment mismatch", f.Seq))
		return "", false
	}
	return wantLeaf, true
}

func verifyArchiveFragmentLeaf(f ArchiveFragmentProof, ref string, data []byte, rep *ArchiveVerifyReport) (string, bool) {
	hdpBytes, err := hex.DecodeString(strings.TrimSpace(f.HDP))
	if err != nil || len(hdpBytes) != 32 {
		failArchive(rep, fmt.Sprintf("record seq=%d invalid 32-byte HDP", f.Seq))
		return "", false
	}
	if (f.BorgGroup == "" && f.LatticeEpoch == 0) || strings.TrimSpace(ref) != "" || len(f.Data) > 0 {
		if len(f.Provenance) == 0 || !core.VerifyHDP(data, f.Provenance, hdpBytes) {
			failArchive(rep, fmt.Sprintf("record seq=%d content/provenance tampering detected", f.Seq))
			return "", false
		}
	}
	if core.NormalizeRecordClass(f.RecordClass) == core.RecordClassTrace {
		return verifyArchiveTraceLeaf(f, data, hdpBytes, rep)
	}
	return verifyArchiveNoteLeaf(f, hdpBytes, rep)
}

func appendVerifiedArchiveNote(f ArchiveFragmentProof, ref string, data []byte, heightByN map[int64]int64, rep *ArchiveVerifyReport) {
	rep.NotesVerified++
	if !utf8.Valid(data) {
		return
	}
	txt := string(data)
	snip := strings.Join(strings.Fields(txt), " ")
	if r := []rune(snip); len(r) > 120 {
		snip = string(r[:120]) + "…"
	}
	rep.Notes = append(rep.Notes, VerifiedArchiveNote{
		Seq:         f.Seq,
		Path:        f.Path,
		ArchivePath: ref,
		Snippet:     snip,
		Text:        txt,
		Anchored:    f.BatchN >= 0,
		BlockHeight: heightByN[f.BatchN],
		CreatedAt:   f.CreatedAt,
	})
}

func verifyArchiveBatchRoots(proof *ArchiveProofDoc, fragsByBatch map[int64]map[int]string, anchorByN map[int64]ArchiveAnchorProof, rep *ArchiveVerifyReport) bool {
	for n, batchMap := range fragsByBatch {
		anc, ok := anchorByN[n]
		if !ok {
			failArchive(rep, fmt.Sprintf("missing anchor batch n=%d", n))
			return false
		}
		if sp := proof.BatchProofs[n]; sp != nil {
			if !verifyArchiveSingleSubsetBatch(n, anc, sp, batchMap, rep) {
				return false
			}
			continue
		}
		if !verifyArchiveSingleFullBatch(n, anc, batchMap, rep) {
			return false
		}
	}
	return true
}

func verifyArchiveSingleSubsetBatch(n int64, anc ArchiveAnchorProof, sp *core.SubsetDisclosureProof, batchMap map[int]string, rep *ArchiveVerifyReport) bool {
	if err := core.VerifySubsetProof(anc.RootHex, anc.Size, sp); err != nil {
		failArchive(rep, fmt.Sprintf("batch n=%d subset Merkle proof invalid: %v", n, err))
		return false
	}
	proofByIdx := make(map[int]string, len(sp.Leaves))
	for _, lp := range sp.Leaves {
		proofByIdx[lp.Index] = strings.ToLower(lp.Leaf)
	}
	for idx, lHex := range batchMap {
		if proofByIdx[idx] != lHex {
			failArchive(rep, fmt.Sprintf("record batch n=%d leafIndex=%d not proven in subset proof", n, idx))
			return false
		}
	}
	return true
}

func verifyArchiveSingleFullBatch(n int64, anc ArchiveAnchorProof, batchMap map[int]string, rep *ArchiveVerifyReport) bool {
	if len(batchMap) != anc.Size {
		failArchive(rep, fmt.Sprintf("batch n=%d has %d/%d leaves without subset proof", n, len(batchMap), anc.Size))
		return false
	}
	ordered := make([][]byte, anc.Size)
	for idx := range anc.Size {
		lb, err := hex.DecodeString(batchMap[idx])
		if err != nil || len(lb) != 32 {
			failArchive(rep, fmt.Sprintf("batch n=%d missing leafIndex %d", n, idx))
			return false
		}
		ordered[idx] = lb
	}
	root, err := core.MerkleRoot(ordered)
	if err != nil || !strings.EqualFold(hex.EncodeToString(root), anc.RootHex) {
		failArchive(rep, fmt.Sprintf("batch n=%d Merkle root mismatch vs anchor R", n))
		return false
	}
	return true
}

func recordArchiveBatchLeaf(f ArchiveFragmentProof, leafHex string, anchorByN map[int64]ArchiveAnchorProof, fragsByBatch map[int64]map[int]string, rep *ArchiveVerifyReport) bool {
	if f.BatchN < 0 {
		return true
	}
	anc, hasAnc := anchorByN[f.BatchN]
	if !hasAnc || f.LeafIndex < 0 || f.LeafIndex >= anc.Size {
		failArchive(rep, fmt.Sprintf("record seq=%d references missing or out-of-range anchor batch n=%d", f.Seq, f.BatchN))
		return false
	}
	if fragsByBatch[f.BatchN] == nil {
		fragsByBatch[f.BatchN] = make(map[int]string)
	}
	fragsByBatch[f.BatchN][f.LeafIndex] = strings.ToLower(leafHex)
	return true
}

func verifyArchiveFragmentsAndBatches(
	proof *ArchiveProofDoc,
	files map[string][]byte,
	anchorByN map[int64]ArchiveAnchorProof,
	heightByN map[int64]int64,
	rep *ArchiveVerifyReport,
) bool {
	fragsByBatch := make(map[int64]map[int]string)
	for _, f := range proof.Fragments {
		if f.Forgotten {
			lHex := strings.ToLower(strings.TrimSpace(f.Leaf))
			if b, err := hex.DecodeString(lHex); err != nil || len(b) != 32 {
				failArchive(rep, fmt.Sprintf("forgotten record seq=%d has invalid leaf digest", f.Seq))
				return false
			}
			if !recordArchiveBatchLeaf(f, lHex, anchorByN, fragsByBatch, rep) {
				return false
			}
			continue
		}
		ref := proof.FragmentFiles[f.Seq]
		data, err := resolveArchiveFragmentData(f, ref, files)
		if err != nil {
			failArchive(rep, err.Error())
			return false
		}
		wantLeaf, ok := verifyArchiveFragmentLeaf(f, ref, data, rep)
		if !ok || !recordArchiveBatchLeaf(f, wantLeaf, anchorByN, fragsByBatch, rep) || !recordFragmentTimeBounds(f, heightByN, rep) {
			return false
		}
		if core.NormalizeRecordClass(f.RecordClass) == core.RecordClassTrace {
			rep.TracesVerified++
			continue
		}
		appendVerifiedArchiveNote(f, ref, data, heightByN, rep)
	}
	return verifyArchiveBatchRoots(proof, fragsByBatch, anchorByN, rep)
}

// VerifySpaceArchive verifies a standard Open Memory Archive (`.zip`) completely offline
// (zero SQLite, zero daemon, zero Zstd — runs identically in `nektar verify` and browser WASM).
func VerifySpaceArchive(ctx context.Context, zipBytes []byte, opts ArchiveVerifyOptions) (*ArchiveVerifyReport, error) {
	return verifySpaceArchiveDepth(ctx, zipBytes, opts, 0)
}

func verifySpaceArchiveDepth(ctx context.Context, zipBytes []byte, opts ArchiveVerifyOptions, depth int) (*ArchiveVerifyReport, error) {
	rep := &ArchiveVerifyReport{
		OK:        true,
		Verdict:   "green",
		Format:    ArchiveFormatV2,
		TruthNote: archiveTruthNote,
	}
	files, err := readSafeZIPMap(zipBytes)
	if err != nil {
		return failArchive(rep, err.Error()), nil //nolint:nilerr // verification failure is returned in ArchiveVerifyReport
	}
	if _, isRenewal := files[ArchiveRenewalPath]; isRenewal {
		return verifyRenewedArchive(ctx, files, opts, depth, rep)
	}
	if envRaw, isVault := files[ArchiveVaultEnvelopePath]; isVault {
		var env ArchiveVaultEnvelope
		if jErr := json.Unmarshal(envRaw, &env); jErr != nil || env.Format != ArchiveVaultFormatV2 {
			return failArchive(rep, "malformed encrypted vault envelope (.nektar/envelope.json)"), nil //nolint:nilerr // verification failure is returned in ArchiveVerifyReport
		}
		rep.Format = env.Format
		rep.EncryptedVault = true
		rep.OK = false
		rep.Verdict = "amber"
		rep.Reason = "Encrypted vault archive (unlock on an authorized device with `nektar import <file.zip>`)."
		return rep, nil
	}
	m, ok := verifyArchiveManifestAndFiles(files, opts, rep)
	if !ok {
		return rep, nil
	}
	proofRaw, hasProof := files[ArchiveProofPath]
	if !hasProof {
		return failArchive(rep, "missing .nektar/proof.json"), nil
	}
	var proof ArchiveProofDoc
	if err := json.Unmarshal(proofRaw, &proof); err != nil {
		return failArchive(rep, "invalid .nektar/proof.json: "+err.Error()), nil //nolint:nilerr // verification failure is returned in ArchiveVerifyReport
	}
	if len(proof.Transitions) > 0 {
		baseQ := m.BaseStateQ
		if len(baseQ) == 0 {
			baseQ = core.Zero32Bytes()
		}
		if _, err := core.VerifyTransitionChain(baseQ, proof.Transitions); err != nil {
			return failArchive(rep, "Merkle automaton transition replay failed: "+err.Error()), nil //nolint:nilerr // verification failure is returned in ArchiveVerifyReport
		}
		rep.TransitionsVerified = len(proof.Transitions)
	}
	anchorByN, heightByN, ok := verifyArchiveAnchors(ctx, m, &proof, opts, rep)
	if !ok {
		return rep, nil
	}
	if !verifyArchiveFragmentsAndBatches(&proof, files, anchorByN, heightByN, rep) {
		return rep, nil
	}
	finalizeArchiveVerdictAndFinality(rep, opts)
	return rep, nil
}
