package backup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/lightwebinc/bcommon/chirp"

	"github.com/kryptokrates/nektar-core/bstack"

	"github.com/kryptokrates/nektar-core/sysutil"
)

// ObjectInfo describes one stored encrypted backup archive in a Sink.
type ObjectInfo struct {
	Key          string    `json:"key"`
	Size         int64     `json:"size"`
	LastModified time.Time `json:"lastModified"`
	RootHex      string    `json:"rootHex,omitempty"`
}

// Sink is the storage backend interface for encrypted Nektar backup archives (.nktbak).
type Sink interface {
	Name() string
	Put(ctx context.Context, key string, data []byte) (location string, err error)
	Get(ctx context.Context, key string) ([]byte, error)
	List(ctx context.Context) ([]ObjectInfo, error)
	Prune(ctx context.Context, keep int) (deleted int, err error)
}

// LocalDirSink writes encrypted .nktbak files atomically to a local directory with 0o600 permissions.
type LocalDirSink struct {
	Dir string
}

// NewLocalDirSink returns a LocalDirSink rooted at dir.
func NewLocalDirSink(dir string) (*LocalDirSink, error) {
	clean := strings.TrimSpace(dir)
	if clean == "" {
		return nil, errors.New("backup: local backup directory is required")
	}
	if err := os.MkdirAll(clean, 0o700); err != nil {
		return nil, fmt.Errorf("backup: mkdir %s: %w", clean, err)
	}
	return &LocalDirSink{Dir: filepath.Clean(clean)}, nil
}

func (s *LocalDirSink) Name() string { return "local:" + s.Dir }

func (s *LocalDirSink) Put(_ context.Context, key string, data []byte) (string, error) {
	base := filepath.Base(strings.TrimSpace(key))
	if base == "" || base == "." || base == ".." {
		return "", errors.New("backup: invalid backup key")
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return "", err
	}
	dst := filepath.Join(s.Dir, base)
	tmpFile, err := os.CreateTemp(s.Dir, ".nktbak-*.tmp")
	if err != nil {
		return "", fmt.Errorf("backup: create temp file: %w", err)
	}
	tmpPath := tmpFile.Name()
	_, wErr := tmpFile.Write(data)
	sErr := tmpFile.Sync()
	cErr := tmpFile.Close()
	if wErr != nil || sErr != nil || cErr != nil {
		_ = os.Remove(tmpPath)
		if wErr != nil {
			return "", wErr
		}
		if sErr != nil {
			return "", sErr
		}
		return "", cErr
	}
	_ = os.Chmod(tmpPath, 0o600)
	if err := os.Rename(tmpPath, dst); err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("backup: atomic rename: %w", err)
	}
	sum := sha256.Sum256(data)
	_ = WriteChecksumCard(dst, hex.EncodeToString(sum[:]))
	return dst, nil
}

// PutFile streams srcPath into s.Dir atomically in O(1) RAM without loading the entire archive into memory.
func (s *LocalDirSink) PutFile(_ context.Context, key, srcPath string) (string, error) {
	base := filepath.Base(strings.TrimSpace(key))
	if base == "" || base == "." || base == ".." {
		return "", errors.New("backup: invalid backup key")
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return "", err
	}
	in, err := os.Open(srcPath)
	if err != nil {
		return "", err
	}
	defer in.Close()

	dst := filepath.Join(s.Dir, base)
	tmpFile, err := os.CreateTemp(s.Dir, ".nktbak-*.tmp")
	if err != nil {
		return "", fmt.Errorf("backup: create temp file: %w", err)
	}
	tmpPath := tmpFile.Name()
	buf := make([]byte, 64<<10)
	_, cpyErr := io.CopyBuffer(tmpFile, in, buf)
	sErr := tmpFile.Sync()
	cErr := tmpFile.Close()
	if cpyErr != nil || sErr != nil || cErr != nil {
		_ = os.Remove(tmpPath)
		if cpyErr != nil {
			return "", cpyErr
		}
		if sErr != nil {
			return "", sErr
		}
		return "", cErr
	}
	_ = os.Chmod(tmpPath, 0o600)
	if err := os.Rename(tmpPath, dst); err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("backup: atomic rename: %w", err)
	}
	if sumHex, hErr := ComputeFileSHA256Hex(dst); hErr == nil {
		_ = WriteChecksumCard(dst, sumHex)
	}
	return dst, nil
}

func (s *LocalDirSink) Get(_ context.Context, key string) ([]byte, error) {
	base := filepath.Base(strings.TrimSpace(key))
	if base == "" || base == "." || base == ".." {
		return nil, errors.New("backup: invalid backup key")
	}
	return os.ReadFile(filepath.Join(s.Dir, base))
}

func (s *LocalDirSink) List(_ context.Context) ([]ObjectInfo, error) {
	entries, err := os.ReadDir(s.Dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []ObjectInfo
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".nktbak") {
			continue
		}
		fi, fErr := ent.Info()
		if fErr != nil {
			continue
		}
		out = append(out, ObjectInfo{
			Key:          ent.Name(),
			Size:         fi.Size(),
			LastModified: fi.ModTime().UTC(),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return compareObjectInfoNewestFirst(out[i], out[j])
	})
	return out, nil
}

// compareObjectInfoNewestFirst orders backup objects newest-first by embedded UTC timestamp
// (`YYYYMMDDTHHMMSSZ[-rNN]`) when present in both keys so node identity-prefix changes never
// sort older backups ahead of newer ones, falling back to LastModified and lexicographic Key.
func compareObjectInfoNewestFirst(a, b ObjectInfo) bool {
	ta := extractArchiveTimestampSuffix(a.Key)
	tb := extractArchiveTimestampSuffix(b.Key)
	if ta != "" && tb != "" && ta != tb {
		return ta > tb
	}
	if !a.LastModified.Equal(b.LastModified) {
		return a.LastModified.After(b.LastModified)
	}
	return a.Key > b.Key
}

func extractArchiveTimestampSuffix(key string) string {
	name := strings.TrimSuffix(filepath.Base(strings.TrimSpace(key)), ".nktbak")
	for i := 0; i+16 <= len(name); i++ {
		if isArchiveUTCTimestamp(name[i : i+16]) {
			return name[i:]
		}
	}
	return ""
}

func isArchiveUTCTimestamp(s string) bool {
	if len(s) != 16 || s[8] != 'T' || s[15] != 'Z' {
		return false
	}
	for idx := range 16 {
		if idx == 8 || idx == 15 {
			continue
		}
		if s[idx] < '0' || s[idx] > '9' {
			return false
		}
	}
	return true
}

func (s *LocalDirSink) Prune(ctx context.Context, keep int) (int, error) {
	if keep <= 0 {
		return 0, nil
	}
	objs, err := s.List(ctx)
	if err != nil || len(objs) <= keep {
		return 0, err
	}
	deleted := 0
	for _, obj := range objs[keep:] {
		p := filepath.Join(s.Dir, filepath.Base(obj.Key))
		if err := os.Remove(p); err == nil {
			_ = os.Remove(ChecksumCardPath(p))
			deleted++
		}
	}
	return deleted, nil
}

// BstoreSinkConfig configures content-addressed remote/local backup storage over LightBSV `bstore` + `bcommon/chirp`.
type BstoreSinkConfig struct {
	ProviderURL string             // LightBSV bstore-provider URL serving BRC-167 /chirp/v1/{root}/objects/{sha256}
	HubURL      string             // Deprecated alias for ProviderURL
	Bucket      string             // Optional S3 bucket name
	Store       bstack.ObjectStore // Optional local bstore/backend.Native or ObjectStore
	IndexPath   string             // Local JSON index tracking archive key -> CHIRP root hash & metadata
	HTTPClient  *http.Client
	Now         func() time.Time
}

// BstoreSink stores encrypted `.nktbak` archives as verified `bcommon/chirp` (BRC-167) content-addressed closures
// on LightBSV `bstore` (`bstore/backend.Native` + `bstore/provider`).
type BstoreSink struct {
	mu          sync.Mutex
	cfg         BstoreSinkConfig
	providerURL string
	hc          *http.Client
	now         func() time.Time
	entries     map[string]ObjectInfo
}

// NewBstoreSink constructs a LightBSV `bstore` + CHIRP backup Sink.
func NewBstoreSink(cfg BstoreSinkConfig, network string) (*BstoreSink, error) {
	provURL := strings.TrimRight(strings.TrimSpace(cfg.ProviderURL), "/")
	if provURL == "" {
		provURL = strings.TrimRight(strings.TrimSpace(cfg.HubURL), "/")
	}
	cfg.ProviderURL = provURL
	cfg.IndexPath = strings.TrimSpace(cfg.IndexPath)
	if provURL == "" && cfg.Store == nil {
		return nil, errors.New("backup: bstore sink requires ProviderURL or ObjectStore")
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = sysutil.SafeHTTPClientForNetwork(network, 60*time.Second)
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	s := &BstoreSink{
		cfg:         cfg,
		providerURL: provURL,
		hc:          hc,
		now:         nowFn,
		entries:     make(map[string]ObjectInfo),
	}
	if cfg.IndexPath != "" {
		if raw, err := os.ReadFile(cfg.IndexPath); err == nil {
			var list []ObjectInfo
			if json.Unmarshal(raw, &list) == nil {
				for _, it := range list {
					if it.Key != "" && it.RootHex != "" {
						s.entries[it.Key] = it
					}
				}
			}
		}
	}
	return s, nil
}

func (s *BstoreSink) Name() string {
	if s.providerURL != "" {
		return "bstore:" + s.providerURL
	}
	return "bstore:local"
}

func (s *BstoreSink) persistIndexLocked() error {
	if s.cfg.IndexPath == "" {
		return nil
	}
	list := s.sortedEntriesLocked()
	raw, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.cfg.IndexPath), 0o700); err != nil {
		return err
	}
	tmp := s.cfg.IndexPath + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.cfg.IndexPath)
}

func (s *BstoreSink) sortedEntriesLocked() []ObjectInfo {
	out := make([]ObjectInfo, 0, len(s.entries))
	for _, it := range s.entries {
		out = append(out, it)
	}
	sort.Slice(out, func(i, j int) bool {
		return compareObjectInfoNewestFirst(out[i], out[j])
	})
	return out
}

func (s *BstoreSink) getChunk(ctx context.Context, root, hash [32]byte) ([]byte, error) {
	if s.cfg.Store != nil {
		return s.cfg.Store.GetObject(hash)
	}
	if s.providerURL == "" {
		return nil, chirp.ErrMissing
	}
	return bstack.FetchChirpObject(ctx, s.hc, s.providerURL, root, hash)
}

// Put builds a verified `bcommon/chirp` DAG closure, stages and commits it onto `bstore`
// via BRC-104/167 upload sessions (`/chirp/v1/uploads`), and records the archive's root hash in the sink index.
func (s *BstoreSink) Put(ctx context.Context, key string, data []byte) (string, error) {
	base := filepath.Base(strings.TrimSpace(key))
	if base == "" || base == "." || base == ".." {
		return "", errors.New("backup: invalid backup key")
	}
	memStore := s.cfg.Store
	if memStore == nil {
		memStore = bstack.NewMemoryObjectStore()
	}
	chirpURL, rootHash, hashes, err := bstack.StoreChirpWithHashes(memStore, data)
	if err != nil {
		return "", fmt.Errorf("backup: chirp build: %w", err)
	}
	if s.providerURL != "" {
		if uErr := bstack.UploadChirpClosure(ctx, nil, s.hc, s.providerURL, rootHash, memStore, hashes, 30*24*3600); uErr != nil {
			return "", fmt.Errorf("backup: bstore upload: %w", uErr)
		}
	}
	rootHex := hex.EncodeToString(rootHash[:])
	s.mu.Lock()
	s.entries[base] = ObjectInfo{
		Key:          base,
		Size:         int64(len(data)),
		LastModified: s.now().UTC(),
		RootHex:      rootHex,
	}
	pErr := s.persistIndexLocked()
	s.mu.Unlock()
	if pErr != nil {
		return "", pErr
	}
	return chirpURL, nil
}

// PutFile reads srcPath and uploads its CHIRP closure to `bstore`.
func (s *BstoreSink) PutFile(ctx context.Context, key, srcPath string) (string, error) {
	raw, err := os.ReadFile(srcPath)
	if err != nil {
		return "", err
	}
	return s.Put(ctx, key, raw)
}

// Get verifies and reassembles the CHIRP closure for `key` from `bstore` via `bcommon/chirp.Verify`.
func (s *BstoreSink) Get(ctx context.Context, key string) ([]byte, error) {
	base := filepath.Base(strings.TrimSpace(key))
	s.mu.Lock()
	ent, ok := s.entries[base]
	s.mu.Unlock()
	if !ok || ent.RootHex == "" {
		return nil, os.ErrNotExist
	}
	rootBytes, err := hex.DecodeString(ent.RootHex)
	if err != nil || len(rootBytes) != 32 {
		return nil, errors.New("backup: corrupt bstore root hex")
	}
	var root [32]byte
	copy(root[:], rootBytes)
	maxLen := uint64(max(ent.Size+1024, int64(bstack.MaxChirpTotalBytes)))
	held := make(map[[32]byte][]byte)
	closure, err := chirp.Verify(root, func(h [32]byte) ([]byte, error) {
		b, gErr := s.getChunk(ctx, root, h)
		if gErr != nil {
			return nil, gErr
		}
		held[h] = b
		return b, nil
	}, chirp.Limits{
		MaxReferences: 4096,
		MaxLength:     maxLen,
	})
	if err != nil {
		return nil, fmt.Errorf("backup: chirp verify: %w", err)
	}
	out := make([]byte, 0, ent.Size)
	for _, blobRef := range closure.Blobs {
		b, ok := held[blobRef.Hash]
		if !ok {
			return nil, errors.New("backup: missing verified blob in chirp closure")
		}
		out = append(out, b...)
	}
	return out, nil
}

func (s *BstoreSink) List(_ context.Context) ([]ObjectInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sortedEntriesLocked(), nil
}

func (s *BstoreSink) Prune(_ context.Context, keep int) (int, error) {
	if keep <= 0 {
		return 0, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sorted := s.sortedEntriesLocked()
	if len(sorted) <= keep {
		return 0, nil
	}
	deleted := 0
	for _, old := range sorted[keep:] {
		delete(s.entries, old.Key)
		deleted++
	}
	if err := s.persistIndexLocked(); err != nil {
		return deleted, err
	}
	return deleted, nil
}

// NewSinkFromEnv resolves the configured backup Sink from NEKTAR_BACKUP_BSTORE_URL or NEKTAR_BACKUP_DIR.
// Returns (nil, nil) if neither backup target is configured.
func NewSinkFromEnv(network string) (Sink, error) {
	if hubURL := strings.TrimSpace(os.Getenv("NEKTAR_BACKUP_BSTORE_URL")); hubURL != "" {
		idxPath := strings.TrimSpace(os.Getenv("NEKTAR_BACKUP_INDEX_PATH"))
		if idxPath == "" {
			if dataDir := strings.TrimSpace(os.Getenv("NEKTAR_DATA_DIR")); dataDir != "" {
				idxPath = filepath.Join(dataDir, "backups-bstore-index.json")
			}
		}
		return NewBstoreSink(BstoreSinkConfig{
			HubURL:    hubURL,
			IndexPath: idxPath,
		}, network)
	}
	if dir := strings.TrimSpace(os.Getenv("NEKTAR_BACKUP_DIR")); dir != "" {
		return NewLocalDirSink(dir)
	}
	return nil, nil
}
