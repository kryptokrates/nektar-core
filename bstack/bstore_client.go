package bstack

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"github.com/lightwebinc/bstore/backend"

	"github.com/kryptokrates/nektar-core/sysutil"
)

// NativeBackendStore adapts Lightweb's stock content-addressed `bstore/backend.Native`
// (atomic write-sync-chmod-rename + BRC-167 Profile 1 4 MiB objects + streaming Open)
// to Nektar's ObjectStore + ObjectDeleter interfaces across Linux, macOS, and Windows.
type NativeBackendStore struct {
	mu        sync.Mutex
	dir       string
	native    *backend.Native
	maxBytes  int64
	usedBytes int64
}

var (
	_ ObjectStore   = (*NativeBackendStore)(nil)
	_ ObjectDeleter = (*NativeBackendStore)(nil)
)

// OpenNativeBackendStore opens Lightweb's stock `bstore/backend.Native` store under dir,
// advertising BRC-167 object URLs under baseURL and enforcing Nektar's CHIRP disk quota.
func OpenNativeBackendStore(dir, baseURL string) (*NativeBackendStore, error) {
	n, err := backend.OpenNative(dir, baseURL)
	if err != nil {
		return nil, fmt.Errorf("bstore backend: open native store: %w", err)
	}
	var used int64
	_ = n.Walk(func(_ [32]byte, size int64) {
		used += size
	})
	quota := DefaultChirpStoreQuotaBytes
	if v := strings.TrimSpace(os.Getenv("NEKTAR_CHIRP_QUOTA_MB")); v != "" {
		var mb int64
		if _, sErr := fmt.Sscanf(v, "%d", &mb); sErr == nil && mb > 0 {
			quota = mb << 20
		}
	}
	return &NativeBackendStore{
		dir:       dir,
		native:    n,
		maxBytes:  quota,
		usedBytes: used,
	}, nil
}

// FileObjectStore aliases NativeBackendStore (`bstore/backend.Native`) for callers opening `<dir>/chirp`.
type FileObjectStore = NativeBackendStore

// NewFileObjectStore opens a `NativeBackendStore` (`bstore/backend.Native`) under `<dir>/chirp`.
func NewFileObjectStore(dir string) (*NativeBackendStore, error) {
	return OpenNativeBackendStore(filepath.Join(dir, "chirp"), "")
}

// Native exposes the underlying stock `bstore/backend.Native` hold backend.
func (s *NativeBackendStore) Native() *backend.Native {
	if s == nil {
		return nil
	}
	return s.native
}

// PutObject validates SHA-256, checks disk quota, and persists data atomically via `bstore/backend.Native.Put`.
func (s *NativeBackendStore) PutObject(hash [32]byte, data []byte) error {
	if s == nil || s.native == nil {
		return errors.New("bstore backend: store unavailable")
	}
	if len(data) > MaxChirpObjectBytes {
		return fmt.Errorf("chirp: object size %d exceeds max %d", len(data), MaxChirpObjectBytes)
	}
	if sha256.Sum256(data) != hash {
		return errors.New("chirp: object data sha256 mismatch")
	}
	if s.native.Has(hash) {
		return nil
	}
	if err := sysutil.CheckDiskCircuitBreaker(s.dir, 256<<20, 0.02); err != nil {
		return err
	}
	s.mu.Lock()
	if s.maxBytes > 0 && s.usedBytes+int64(len(data)) > s.maxBytes {
		used, maxB := s.usedBytes, s.maxBytes
		s.mu.Unlock()
		return fmt.Errorf("chirp: object store quota exceeded (%d + %d > %d)", used, len(data), maxB)
	}
	s.mu.Unlock()

	err := s.native.Put(hash, data)
	if err != nil && runtime.GOOS == "windows" {
		// Upstream bstore/backend.Native.PutHashed writes, fsyncs, and atomically renames the file,
		// then calls syncDir() (os.Open(dir).Sync()), which Windows rejects with ERROR_ACCESS_DENIED
		// on directory handles. Verify the object landed intact at its canonical path before accepting.
		var pe *os.PathError
		if errors.As(err, &pe) && pe.Op == "sync" && s.native.Size(hash) == int64(len(data)) {
			err = nil
		}
	}
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.usedBytes += int64(len(data))
	s.mu.Unlock()
	return nil
}

// GetObject reads the full verified object from `bstore/backend.Native` (with fallback to legacy `<dir>/<ab>/<cd>/<hex>` layout).
func (s *NativeBackendStore) GetObject(hash [32]byte) ([]byte, error) {
	if s == nil || s.native == nil {
		return nil, ErrChirpObjectMissing
	}
	sz := s.native.Size(hash)
	if sz >= 0 {
		data, err := s.native.Get(hash, 0, uint64(sz))
		if errors.Is(err, backend.ErrMissing) {
			return nil, ErrChirpObjectMissing
		}
		return data, err
	}
	hx := hex.EncodeToString(hash[:])
	for _, legacy := range []string{
		filepath.Join(s.dir, hx[:2], hx[2:4], hx),
		filepath.Join(s.dir, hx),
	} {
		if raw, err := os.ReadFile(legacy); err == nil && len(raw) <= MaxChirpObjectBytes && sha256.Sum256(raw) == hash {
			return raw, nil
		}
	}
	return nil, ErrChirpObjectMissing
}

// DeleteObject removes hash from disk and updates quota accounting (making read-only 0o444 files writable first for Windows).
func (s *NativeBackendStore) DeleteObject(hash [32]byte) error {
	if s == nil || s.native == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var freed int64
	if sz := s.native.Size(hash); sz > 0 {
		freed += sz
		_ = os.Chmod(s.native.Path(hash), 0o600)
		if err := s.native.Delete(hash); err != nil {
			return err
		}
	}
	hx := hex.EncodeToString(hash[:])
	for _, legacy := range []string{
		filepath.Join(s.dir, hx[:2], hx[2:4], hx),
		filepath.Join(s.dir, hx),
	} {
		if info, err := os.Stat(legacy); err == nil {
			_ = os.Chmod(legacy, 0o600)
			if rErr := os.Remove(legacy); rErr == nil {
				freed += info.Size()
			}
		}
	}
	if s.usedBytes >= freed {
		s.usedBytes -= freed
	} else {
		s.usedBytes = 0
	}
	return nil
}

// Open opens the underlying read-only object file for streaming HTTP Range responses.
func (s *NativeBackendStore) Open(hash [32]byte) (*os.File, error) {
	if s == nil || s.native == nil {
		return nil, ErrChirpObjectMissing
	}
	f, err := s.native.Open(hash)
	if errors.Is(err, backend.ErrMissing) {
		return nil, ErrChirpObjectMissing
	}
	return f, err
}

// Has reports whether hash is held on disk.
func (s *NativeBackendStore) Has(hash [32]byte) bool {
	return s != nil && s.native != nil && s.native.Has(hash)
}

// ServeURL returns the canonical BRC-167 URL for root on this backend.
func (s *NativeBackendStore) ServeURL(root [32]byte) string {
	if s == nil || s.native == nil {
		return ""
	}
	return s.native.ServeURL(root)
}
