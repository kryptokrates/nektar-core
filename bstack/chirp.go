package bstack

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"

	"github.com/lightwebinc/bcommon/chirp"
)

// ErrChirpObjectMissing is returned when a referenced CHIRP object is unavailable in the store.
var ErrChirpObjectMissing = chirp.ErrMissing

// ObjectStore is a content-addressed CHIRP (BRC-167) store backed by lightwebinc/bstore/backend.Native.
type ObjectStore interface {
	PutObject(hash [32]byte, data []byte) error
	GetObject(hash [32]byte) ([]byte, error)
}

const (
	// MaxChirpObjectBytes caps any single CHIRP block/blob stored or served (4 MiB Profile 1 max).
	MaxChirpObjectBytes = 4 << 20
	// MaxChirpTotalBytes caps any single reassembled CHIRP closure (64 MiB, aligned with memrepo.MaxCapsuleDecodedBytes).
	MaxChirpTotalBytes = 64 << 20
	// MaxChirpReferences caps total DAG references followed during CHIRP verification.
	MaxChirpReferences = 512
	// DefaultChirpStoreQuotaBytes caps total disk usage of NativeBackendStore (16 GiB default, overridable via NEKTAR_CHIRP_QUOTA_MB).
	DefaultChirpStoreQuotaBytes int64 = 16 << 30
)

// DefaultChirpLimits returns bounded bcommon/chirp verification limits against DAG amplification.
func DefaultChirpLimits() chirp.Limits {
	return chirp.Limits{
		MaxReferences: MaxChirpReferences,
		MaxLength:     MaxChirpTotalBytes,
	}
}

// MemoryObjectStore is an in-memory CHIRP object store for fast tests.
type MemoryObjectStore struct {
	mu   sync.RWMutex
	objs map[[32]byte][]byte
}

func NewMemoryObjectStore() *MemoryObjectStore {
	return &MemoryObjectStore{objs: make(map[[32]byte][]byte)}
}

func (s *MemoryObjectStore) PutObject(hash [32]byte, data []byte) error {
	if len(data) > MaxChirpObjectBytes {
		return fmt.Errorf("chirp: object size %d exceeds max %d", len(data), MaxChirpObjectBytes)
	}
	if sha256.Sum256(data) != hash {
		return errors.New("chirp: object data sha256 mismatch")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := make([]byte, len(data))
	copy(cp, data)
	s.objs[hash] = cp
	return nil
}

func (s *MemoryObjectStore) GetObject(hash [32]byte) ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	b, ok := s.objs[hash]
	if !ok {
		return nil, os.ErrNotExist
	}
	cp := make([]byte, len(b))
	copy(cp, b)
	return cp, nil
}

// DeleteObject removes hash from the in-memory store (used by Forget() shredding).
func (s *MemoryObjectStore) DeleteObject(hash [32]byte) error {
	s.mu.Lock()
	delete(s.objs, hash)
	s.mu.Unlock()
	return nil
}

// ObjectDeleter is an optional extension implemented by CHIRP stores that support shredding objects.
type ObjectDeleter interface {
	DeleteObject(hash [32]byte) error
}

// DeleteChirp collects all DAG hashes referenced by url and deletes them from store if it implements ObjectDeleter.
func DeleteChirp(store ObjectStore, url string) ([][32]byte, error) {
	if store == nil || strings.TrimSpace(url) == "" {
		return nil, nil
	}
	hashes, err := CollectChirpHashes(store, url)
	if err != nil {
		rootHash, pErr := chirp.ParseURL(url)
		if pErr != nil {
			return nil, err
		}
		hashes = [][32]byte{rootHash}
	}
	if del, ok := store.(ObjectDeleter); ok {
		var delErrs []error
		for _, h := range hashes {
			if dErr := del.DeleteObject(h); dErr != nil {
				delErrs = append(delErrs, fmt.Errorf("chirp: delete object %x: %w", h[:8], dErr))
			}
		}
		if len(delErrs) > 0 {
			return hashes, errors.Join(delErrs...)
		}
	}
	return hashes, nil
}

// StoreChirpWithHashes stores a CHIRP closure and returns every object hash in the DAG
// so callers publishing public packs/sales can allowlist exact object hashes for unauthenticated reads.
func StoreChirpWithHashes(store ObjectStore, content []byte) (string, [32]byte, [][32]byte, error) {
	built, err := chirp.Build(content, nil)
	if err != nil {
		return "", [32]byte{}, nil, fmt.Errorf("chirp: build: %w", err)
	}
	hashes := make([][32]byte, 0, len(built.Blobs)+len(built.Branches)+1)
	for _, blob := range built.Blobs {
		h := sha256.Sum256(blob)
		if err := store.PutObject(h, blob); err != nil {
			return "", [32]byte{}, nil, err
		}
		hashes = append(hashes, h)
	}
	for _, br := range built.Branches {
		h := sha256.Sum256(br)
		if err := store.PutObject(h, br); err != nil {
			return "", [32]byte{}, nil, err
		}
		hashes = append(hashes, h)
	}
	if err := store.PutObject(built.RootHash, built.Root); err != nil {
		return "", [32]byte{}, nil, err
	}
	hashes = append(hashes, built.RootHash)
	return chirp.URL(built.RootHash), built.RootHash, hashes, nil
}

// ResolveChirp resolves a chirp:// URL from store, verifies every object & closure via bcommon/chirp.Verify
// with bounded DAG limits, and reassembles the exact verified byte stream.
func ResolveChirp(store ObjectStore, url string) ([]byte, error) {
	rootHash, err := chirp.ParseURL(url)
	if err != nil {
		return nil, fmt.Errorf("chirp: parse url: %w", err)
	}
	held := make(map[[32]byte][]byte)
	closure, err := chirp.Verify(rootHash, func(h [32]byte) ([]byte, error) {
		b, err := store.GetObject(h)
		if err != nil {
			return nil, err
		}
		held[h] = b
		return b, nil
	}, DefaultChirpLimits())
	if err != nil {
		return nil, fmt.Errorf("chirp: verify closure: %w", err)
	}
	var out []byte
	for _, blobRef := range closure.Blobs {
		b, ok := held[blobRef.Hash]
		if !ok {
			return nil, errors.New("chirp: missing verified blob in closure")
		}
		if len(out)+len(b) > MaxChirpTotalBytes {
			return nil, fmt.Errorf("chirp: reassembled closure exceeds max %d bytes", MaxChirpTotalBytes)
		}
		out = append(out, b...)
	}
	return out, nil
}

// CollectChirpHashes verifies a stored chirp:// closure and returns every object hash in its DAG
// so public packs/listings can restore their exact unauthenticated object allowlist on restart.
func CollectChirpHashes(store ObjectStore, url string) ([][32]byte, error) {
	rootHash, err := chirp.ParseURL(url)
	if err != nil {
		return nil, fmt.Errorf("chirp: parse url: %w", err)
	}
	seen := make(map[[32]byte]struct{})
	hashes := make([][32]byte, 0, 8)
	_, err = chirp.Verify(rootHash, func(h [32]byte) ([]byte, error) {
		b, err := store.GetObject(h)
		if err != nil {
			return nil, err
		}
		if _, ok := seen[h]; !ok {
			seen[h] = struct{}{}
			hashes = append(hashes, h)
		}
		return b, nil
	}, DefaultChirpLimits())
	if err != nil {
		return nil, fmt.Errorf("chirp: verify closure: %w", err)
	}
	return hashes, nil
}
