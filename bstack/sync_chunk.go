package bstack

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	// SyncChunkSize is the uniform raw chunk size (160 KiB) used for every shard delta across
	// both Direct P2P QUIC and Hub Mailboxes. Base64-encoded (~218.5 KiB) plus <500 B envelope
	// metadata fits strictly inside a 256 KiB encrypted sync frame and keeps BSV Desktop BRC-104
	// signing fast for every payload size from 500 B to 64 MiB.
	SyncChunkSize = 160 << 10

	// MaxSyncPayloadBytes caps a single reassembled shard delta payload (64 MiB).
	MaxSyncPayloadBytes = 64 << 20

	// MaxSyncTransferChunks bounds chunk counts for a single transfer.
	MaxSyncTransferChunks = (MaxSyncPayloadBytes / SyncChunkSize) + 2

	// MaxSyncStagingBytes bounds total partial multi-chunk staging bytes on disk (128 MiB).
	MaxSyncStagingBytes = 128 << 20

	syncPayloadMagic    = "NKSZ"
	maxDomainsJSONBytes = 16 << 20
)

var syncTransferIDRe = regexp.MustCompile(`^[0-9a-f]{32,64}$`)

// IsValidSyncTransferID reports whether id is a valid 32..64 lowercase hex transfer identifier.
func IsValidSyncTransferID(id string) bool {
	return syncTransferIDRe.MatchString(strings.ToLower(strings.TrimSpace(id)))
}

// PackSyncPayload packs domainsByHDP (gzip-compressed JSON) and the Open Memory Archive (.zip)
// into a single self-delimiting NKSZ binary blob so even 50,000-fragment domain maps never
// overflow outer JSON frame headers.
func PackSyncPayload(domains map[string]string, archiveZip []byte) (payload []byte, payloadSHA256, transferID string, err error) {
	if len(archiveZip) == 0 {
		return nil, "", "", errors.New("sync chunk: empty archive payload")
	}
	var domBuf bytes.Buffer
	if len(domains) > 0 {
		domJSON, mErr := json.Marshal(domains)
		if mErr != nil {
			return nil, "", "", fmt.Errorf("sync chunk: marshal domains: %w", mErr)
		}
		gz, gErr := gzip.NewWriterLevel(&domBuf, gzip.BestSpeed)
		if gErr != nil {
			return nil, "", "", gErr
		}
		if _, wErr := gz.Write(domJSON); wErr != nil {
			_ = gz.Close()
			return nil, "", "", wErr
		}
		if cErr := gz.Close(); cErr != nil {
			return nil, "", "", cErr
		}
	}
	domCompressed := domBuf.Bytes()
	totalLen := 4 + 4 + len(domCompressed) + len(archiveZip)
	if totalLen > MaxSyncPayloadBytes {
		return nil, "", "", fmt.Errorf("sync chunk: payload size %d exceeds max %d bytes", totalLen, MaxSyncPayloadBytes)
	}
	out := make([]byte, totalLen)
	copy(out[:4], syncPayloadMagic)
	binary.BigEndian.PutUint32(out[4:8], uint32(len(domCompressed))) //nolint:gosec // bounded by MaxSyncPayloadBytes
	copy(out[8:8+len(domCompressed)], domCompressed)
	copy(out[8+len(domCompressed):], archiveZip)

	sum := sha256.Sum256(out)
	payloadSHA256 = hex.EncodeToString(sum[:])
	transferID = payloadSHA256[:32]
	return out, payloadSHA256, transferID, nil
}

// UnpackSyncPayload decodes a verified NKSZ binary blob back into domainsByHDP and raw archive .zip bytes.
func UnpackSyncPayload(payload []byte) (domains map[string]string, archiveZip []byte, err error) {
	if len(payload) < 8 || string(payload[:4]) != syncPayloadMagic {
		return nil, nil, errors.New("sync chunk: invalid NKSZ payload header")
	}
	domLen := int(binary.BigEndian.Uint32(payload[4:8]))
	if domLen < 0 || 8+domLen > len(payload) {
		return nil, nil, errors.New("sync chunk: truncated NKSZ domains header")
	}
	if domLen > 0 {
		gz, gErr := gzip.NewReader(bytes.NewReader(payload[8 : 8+domLen]))
		if gErr != nil {
			return nil, nil, fmt.Errorf("sync chunk: gunzip domains: %w", gErr)
		}
		domJSON, rErr := io.ReadAll(io.LimitReader(gz, maxDomainsJSONBytes+1))
		_ = gz.Close()
		if rErr != nil {
			return nil, nil, fmt.Errorf("sync chunk: read domains: %w", rErr)
		}
		if len(domJSON) > maxDomainsJSONBytes {
			return nil, nil, errors.New("sync chunk: domains map exceeds safety cap")
		}
		if err := json.Unmarshal(domJSON, &domains); err != nil {
			return nil, nil, fmt.Errorf("sync chunk: decode domains: %w", err)
		}
	}
	zipBytes := payload[8+domLen:]
	if len(zipBytes) == 0 {
		return nil, nil, errors.New("sync chunk: empty archive bytes inside NKSZ payload")
	}
	outZip := make([]byte, len(zipBytes))
	copy(outZip, zipBytes)
	return domains, outZip, nil
}

// EncodeSyncShardChunks packs (domains, archiveZip) and splits it into 1..N uniform 160 KiB
// SyncDeltaEnvelope chunks — the single streaming format used identically by Direct P2P QUIC
// and Hub Mailboxes for both 500 B edits (N=1) and 32 MiB+ Rules archives (N>1).
func EncodeSyncShardChunks(
	meta SyncDeltaEnvelope,
	domains map[string]string,
	archiveZip []byte,
) (chunks []SyncDeltaEnvelope, transferID string, totalPayloadBytes int, err error) {
	payload, payloadSHA256, tid, err := PackSyncPayload(domains, archiveZip)
	if err != nil {
		return nil, "", 0, err
	}
	total := max((len(payload)+SyncChunkSize-1)/SyncChunkSize, 1)
	if total > MaxSyncTransferChunks {
		return nil, "", 0, fmt.Errorf("sync chunk: chunk count %d exceeds max %d", total, MaxSyncTransferChunks)
	}
	chunks = make([]SyncDeltaEnvelope, total)
	for i := range total {
		start := i * SyncChunkSize
		end := min(start+SyncChunkSize, len(payload))
		c := meta
		c.Kind = "shard_delta"
		c.DomainsByHDP = nil
		c.CapsuleB64 = ""
		c.TransferID = tid
		c.PayloadSHA256 = payloadSHA256
		c.PayloadBytes = len(payload)
		c.ChunkIndex = i
		c.TotalChunks = total
		c.ChunkB64 = base64.StdEncoding.EncodeToString(payload[start:end])
		chunks[i] = c
	}
	return chunks, tid, len(payload), nil
}

type memChunkTransfer struct {
	totalChunks int
	updatedAt   time.Time
	chunks      map[int][]byte
}

// SyncChunkAssembler reassembles single-chunk (zero-disk fast path) and multi-chunk
// (disk-backed resumable) shard_delta envelopes arriving over Direct P2P QUIC and/or Hub Mailbox.
type SyncChunkAssembler struct {
	stagingDir string
	mu         sync.Mutex
	inMem      map[string]*memChunkTransfer
}

// NewSyncChunkAssembler constructs a unified chunk assembler. When stagingDir is non-empty,
// multi-chunk (>160 KiB) transfers are staged on disk so partial downloads survive daemon restarts
// and even seamlessly bridge QUIC -> Hub Mailbox handoffs under the same content-addressed TransferID.
func NewSyncChunkAssembler(stagingDir string) *SyncChunkAssembler {
	return &SyncChunkAssembler{
		stagingDir: strings.TrimSpace(stagingDir),
		inMem:      make(map[string]*memChunkTransfer),
	}
}

// Accept ingests one shard_delta envelope (single-chunk, multi-chunk, or legacy v1 CapsuleB64).
// Returns complete=true with unpacked (domains, archiveZip) once all chunks verify against PayloadSHA256.
func (a *SyncChunkAssembler) Accept(env SyncDeltaEnvelope) (domains map[string]string, archiveZip []byte, complete bool, err error) {
	// Legacy rolling-upgrade v1 single-frame envelope fallback.
	if env.ChunkB64 == "" && env.CapsuleB64 != "" {
		raw, dErr := base64.StdEncoding.DecodeString(strings.TrimSpace(env.CapsuleB64))
		if dErr != nil || len(raw) == 0 {
			return nil, nil, false, errors.New("sync chunk: malformed legacy capsuleB64")
		}
		return env.DomainsByHDP, raw, true, nil
	}
	if env.ChunkB64 == "" {
		return nil, nil, false, errors.New("sync chunk: missing chunkB64 payload")
	}
	chunkRaw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(env.ChunkB64))
	if err != nil || len(chunkRaw) == 0 {
		return nil, nil, false, errors.New("sync chunk: malformed chunkB64")
	}
	if len(chunkRaw) > SyncChunkSize {
		return nil, nil, false, fmt.Errorf("sync chunk: chunk size %d exceeds %d", len(chunkRaw), SyncChunkSize)
	}

	// Fast path (N <= 1): zero disk I/O, verify and unpack directly in memory.
	if env.TotalChunks <= 1 {
		if err := verifyReassembledPayload(chunkRaw, env.PayloadBytes, env.PayloadSHA256); err != nil {
			return nil, nil, false, err
		}
		dom, zipBytes, uErr := UnpackSyncPayload(chunkRaw)
		if uErr != nil {
			return nil, nil, false, uErr
		}
		return dom, zipBytes, true, nil
	}

	if env.TotalChunks > MaxSyncTransferChunks {
		return nil, nil, false, fmt.Errorf("sync chunk: totalChunks %d exceeds max %d", env.TotalChunks, MaxSyncTransferChunks)
	}
	if env.ChunkIndex < 0 || env.ChunkIndex >= env.TotalChunks {
		return nil, nil, false, fmt.Errorf("sync chunk: chunkIndex %d out of range 0..%d", env.ChunkIndex, env.TotalChunks-1)
	}
	if env.PayloadBytes <= 0 || env.PayloadBytes > MaxSyncPayloadBytes {
		return nil, nil, false, fmt.Errorf("sync chunk: payloadBytes %d out of bounds", env.PayloadBytes)
	}
	tid := strings.ToLower(strings.TrimSpace(env.TransferID))
	if !IsValidSyncTransferID(tid) {
		return nil, nil, false, errors.New("sync chunk: invalid transferId")
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	var full []byte
	if a.stagingDir != "" {
		full, complete, err = a.acceptDiskLocked(tid, env.ChunkIndex, env.TotalChunks, env.PayloadBytes, chunkRaw)
	} else {
		full, complete, err = a.acceptMemLocked(tid, env.ChunkIndex, env.TotalChunks, env.PayloadBytes, chunkRaw)
	}
	if err != nil || !complete {
		return nil, nil, false, err
	}
	if err := verifyReassembledPayload(full, env.PayloadBytes, env.PayloadSHA256); err != nil {
		return nil, nil, false, err
	}
	dom, zipBytes, uErr := UnpackSyncPayload(full)
	if uErr != nil {
		return nil, nil, false, uErr
	}
	return dom, zipBytes, true, nil
}

func verifyReassembledPayload(full []byte, wantBytes int, wantSHA string) error {
	if wantBytes > 0 && len(full) != wantBytes {
		return fmt.Errorf("sync chunk: payload size mismatch (got %d, want %d)", len(full), wantBytes)
	}
	sum := sha256.Sum256(full)
	gotSHA := hex.EncodeToString(sum[:])
	if wantSHA != "" && !strings.EqualFold(gotSHA, strings.TrimSpace(wantSHA)) {
		return fmt.Errorf("sync chunk: payload sha256 mismatch (got %s, want %s)", gotSHA, wantSHA)
	}
	return nil
}

func (a *SyncChunkAssembler) acceptMemLocked(tid string, idx, total, totalBytes int, chunkRaw []byte) ([]byte, bool, error) {
	tr, ok := a.inMem[tid]
	if !ok || tr.totalChunks != total {
		tr = &memChunkTransfer{
			totalChunks: total,
			chunks:      make(map[int][]byte, total),
		}
		a.inMem[tid] = tr
	}
	tr.updatedAt = time.Now()
	tr.chunks[idx] = append([]byte(nil), chunkRaw...)
	if len(tr.chunks) < total {
		return nil, false, nil
	}
	out := make([]byte, 0, totalBytes)
	for i := range total {
		c, exists := tr.chunks[i]
		if !exists {
			return nil, false, nil
		}
		out = append(out, c...)
	}
	delete(a.inMem, tid)
	return out, true, nil
}

func chunkFileName(idx int) string {
	return fmt.Sprintf("chunk-%04d.bin", idx)
}

func (a *SyncChunkAssembler) acceptDiskLocked(tid string, idx, total, totalBytes int, chunkRaw []byte) ([]byte, bool, error) {
	tDir := filepath.Join(a.stagingDir, tid)
	if err := os.MkdirAll(tDir, 0o700); err != nil {
		return nil, false, fmt.Errorf("sync chunk: mkdir staging: %w", err)
	}
	dst := filepath.Join(tDir, chunkFileName(idx))
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, chunkRaw, 0o600); err != nil {
		return nil, false, fmt.Errorf("sync chunk: write staging chunk: %w", err)
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return nil, false, fmt.Errorf("sync chunk: commit staging chunk: %w", err)
	}

	// Verify whether all chunks 0..total-1 exist on disk.
	for i := range total {
		if _, sErr := os.Stat(filepath.Join(tDir, chunkFileName(i))); sErr != nil {
			if os.IsNotExist(sErr) {
				return nil, false, nil
			}
			return nil, false, fmt.Errorf("sync chunk: stat staging chunk %d: %w", i, sErr)
		}
	}
	out := make([]byte, 0, totalBytes)
	for i := range total {
		raw, rErr := os.ReadFile(filepath.Join(tDir, chunkFileName(i)))
		if rErr != nil {
			return nil, false, fmt.Errorf("sync chunk: read staging chunk %d: %w", i, rErr)
		}
		out = append(out, raw...)
	}
	_ = os.RemoveAll(tDir)
	return out, true, nil
}

// PruneStale garbage-collects abandoned partial transfers older than maxAge and enforces
// the 128 MiB MaxSyncStagingBytes ceiling on disk.
func (a *SyncChunkAssembler) PruneStale(maxAge time.Duration) {
	if a == nil {
		return
	}
	if maxAge <= 0 {
		maxAge = 24 * time.Hour
	}
	cutoff := time.Now().Add(-maxAge)

	a.mu.Lock()
	defer a.mu.Unlock()

	for tid, tr := range a.inMem {
		if tr.updatedAt.Before(cutoff) {
			delete(a.inMem, tid)
		}
	}
	if a.stagingDir == "" {
		return
	}
	entries, err := os.ReadDir(a.stagingDir)
	if err != nil {
		return
	}
	type stagedDir struct {
		path    string
		modTime time.Time
		size    int64
	}
	var kept []stagedDir
	var totalBytes int64
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		full := filepath.Join(a.stagingDir, e.Name())
		info, iErr := e.Info()
		if iErr != nil {
			continue
		}
		if info.ModTime().Before(cutoff) {
			_ = os.RemoveAll(full)
			continue
		}
		sz := dirSizeBytes(full)
		totalBytes += sz
		kept = append(kept, stagedDir{path: full, modTime: info.ModTime(), size: sz})
	}
	if totalBytes > MaxSyncStagingBytes {
		sort.Slice(kept, func(i, j int) bool { return kept[i].modTime.Before(kept[j].modTime) })
		for _, d := range kept {
			if totalBytes <= MaxSyncStagingBytes {
				break
			}
			_ = os.RemoveAll(d.path)
			totalBytes -= d.size
		}
	}
}

func dirSizeBytes(dir string) int64 {
	var total int64
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	for _, e := range entries {
		if info, err := e.Info(); err == nil {
			total += info.Size()
		}
	}
	return total
}
