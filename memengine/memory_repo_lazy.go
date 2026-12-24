package memengine

import (
	"context"
	"fmt"

	policy "github.com/kryptokrates/nektar-core/guard"
	"github.com/kryptokrates/nektar-core/memrepo"
)

// sqliteLazyObjectSource implements memrepo.LazyObjectSource directly over SQLite + CHIRP
// with per-request Cedar read authorization and lazy CLKA/Borg decryption (zero shared RAM cache).
type sqliteLazyObjectSource struct {
	ctx           context.Context
	svc           *Service
	repo          string
	principal     policy.Principal
	disallowBorg  bool
	polText       string
	redactedMap   map[string]bool
	overlayCommit map[string]memrepo.CommitObject
	overlayTrees  map[string]memrepo.TreeObject
	overlayBlobs  map[string]memrepo.BlobObject
}

func (s *Service) newLazyObjectSource(
	ctx context.Context,
	repo string,
	principal policy.Principal,
	disallowBorg bool,
	capOverlay *memrepo.MemoryCapsule,
) *sqliteLazyObjectSource {
	if principal.ID == "" {
		principal = ownerPrincipal()
	}
	s.mu.RLock()
	polText := s.policyText
	s.mu.RUnlock()
	redactedMap, _ := s.db.ListRedactedBlobs()
	src := &sqliteLazyObjectSource{
		ctx:          ctx,
		svc:          s,
		repo:         repo,
		principal:    principal,
		disallowBorg: disallowBorg,
		polText:      polText,
		redactedMap:  redactedMap,
	}
	if capOverlay != nil {
		src.overlayCommit = make(map[string]memrepo.CommitObject, len(capOverlay.Commits))
		for _, c := range capOverlay.Commits {
			src.overlayCommit[c.CommitHash] = c
		}
		src.overlayTrees = capOverlay.Trees
		src.overlayBlobs = capOverlay.Blobs
	}
	return src
}

func (l *sqliteLazyObjectSource) LoadCommit(commitHash string) (memrepo.CommitObject, bool, error) {
	if l.overlayCommit != nil {
		if c, ok := l.overlayCommit[commitHash]; ok {
			return c, true, nil
		}
	}
	row, err := l.svc.db.GetMemCommit(commitHash)
	if err != nil {
		return memrepo.CommitObject{}, false, nil //nolint:nilerr // cache miss signals not-found via bool
	}
	return commitFromRow(row), true, nil
}

func (l *sqliteLazyObjectSource) LoadTreeEntries(treeHash string) ([]memrepo.TreeEntry, error) {
	if treeHash == "" {
		return nil, nil
	}
	if l.overlayTrees != nil {
		if entries, err := memrepo.FlattenTreeFromMap(treeHash, l.overlayTrees); err == nil && len(entries) > 0 {
			return entries, nil
		}
		if tr, ok := l.overlayTrees[treeHash]; ok {
			return tr.Entries, nil
		}
	}
	tr, err := l.svc.loadTreeObject(treeHash)
	if err != nil || tr == nil {
		return nil, nil //nolint:nilerr // missing tree yields empty entries
	}
	return tr.Entries, nil
}

func (l *sqliteLazyObjectSource) loadBlob(blobHash string) (*memrepo.BlobObject, error) {
	if l.overlayBlobs != nil {
		if b, ok := l.overlayBlobs[blobHash]; ok {
			cp := b
			return &cp, nil
		}
	}
	return l.svc.loadBlobObject(blobHash)
}

func (l *sqliteLazyObjectSource) ResolveAuthorizedBlob(commitHash string, entry memrepo.TreeEntry) ([]byte, bool, error) {
	b, err := l.loadBlob(entry.BlobHash)
	if err != nil || b == nil {
		return nil, false, nil //nolint:nilerr // missing blob signals unauthorized/unavailable via bool
	}
	if b.Forgotten || b.Redacted || l.redactedMap[b.BlobHash] {
		return nil, false, nil
	}
	if l.disallowBorg && b.BorgGroup != "" {
		return nil, false, nil
	}
	short := commitHash
	if len(short) > 12 {
		short = short[:12]
	}
	lvl, cls := resolveEntryLevelAndClass(entry, *b)
	dec, aErr := l.svc.AuthorizeAction(l.principal, "read", policy.Resource{
		Type:  "Fragment",
		ID:    fmt.Sprintf("%s@%s:%s", l.repo, short, entry.Path),
		Level: int64(lvl),
		Shard: l.repo,
		Class: cls,
	})
	if aErr != nil || !dec.Allow {
		return nil, false, nil //nolint:nilerr // policy error fails closed by returning ok=false
	}
	if b.Encrypted {
		if pt, opened := l.svc.openBlobPlaintext(l.ctx, *b, openPlaintextOpts{
			principal:    l.principal,
			disallowBorg: l.disallowBorg,
		}); opened {
			return pt, true, nil
		}
	}
	return memrepo.ResolveBlobBytes(*b, l.svc.objects), true, nil
}
