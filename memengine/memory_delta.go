package memengine

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-core/core"
	policy "github.com/kryptokrates/nektar-core/guard"
	"github.com/kryptokrates/nektar-core/memrepo"
	"github.com/kryptokrates/nektar-core/store"
)

// EditFragmentInput specifies a non-destructive delta-encoded revision M_i -> M_{i+1} (Paper §5 & §8)
// preserving Modality, Refines lineage, clearance Level, and storing an invertible memrepo.DeltaPatch.
type EditFragmentInput struct {
	Shard         string
	Seq           int64
	Branch        string
	NewText       string
	CommitMessage string
	Principal     *policy.Principal
	AutoAnchor    bool
}

// EditFragment commits a non-destructive superseding revision of (in.Shard, in.Seq), computing and
// persisting an algebraically invertible memrepo.DeltaPatch in mem_objects ("delta") while inheriting
// the prior fragment's Modality, Level, Class, Public flag, Path, and non-superseding Refines edges.
func (s *Service) EditFragment(ctx context.Context, in EditFragmentInput) (*RememberResult, *memrepo.DeltaPatch, error) {
	if err := ValidateShardName(in.Shard, false); err != nil {
		return nil, nil, err
	}
	if strings.TrimSpace(in.NewText) == "" {
		return nil, nil, errors.New("memory: EditFragment requires non-empty newText")
	}
	principal := ownerPrincipal()
	if in.Principal != nil && in.Principal.ID != "" {
		principal = *in.Principal
	}
	prev, err := s.db.GetFragment(in.Shard, in.Seq)
	if err != nil || prev.Forgotten {
		return nil, nil, fmt.Errorf("memory: target fragment %s#%d missing or forgotten", in.Shard, in.Seq)
	}
	res := policy.Resource{
		Type:  "Fragment",
		ID:    fmt.Sprintf("%s#%d", prev.Shard, prev.Seq),
		Level: int64(prev.Level),
		Shard: prev.Shard,
		Class: prev.Class,
	}
	if dec, aErr := s.AuthorizeAction(principal, "read", res); aErr != nil || !dec.Allow {
		return nil, nil, errors.New("memory: policy denied read on target fragment for delta edit")
	}
	if dec, aErr := s.AuthorizeAction(principal, "write", res); aErr != nil || !dec.Allow {
		return nil, nil, errors.New("memory: policy denied write on target fragment for delta edit")
	}

	callerPub := ""
	if s.port != nil {
		callerPub = s.port.IdentityPubHex()
	}
	oldBytes, ok := s.openFragmentPlaintext(ctx, prev, openPlaintextOpts{principal: principal, callerPub: callerPub})
	if !ok {
		return nil, nil, fmt.Errorf("memory: unable to open target fragment %s#%d for delta computation", in.Shard, in.Seq)
	}
	patch, err := s.computeAndPersistDeltaPatch(oldBytes, []byte(in.NewText))
	if err != nil {
		return nil, nil, err
	}

	inheritedModality, inheritedRefines := inheritFragmentProvenance(prev.Provenance)
	remRes, err := s.Remember(ctx, RememberInput{
		Shard:         in.Shard,
		Branch:        in.Branch,
		Path:          prev.Path,
		MediaType:     prev.MediaType,
		Text:          in.NewText,
		CommitMessage: in.CommitMessage,
		Level:         prev.Level,
		Class:         prev.Class,
		Public:        prev.Public,
		BorgGroup:     prev.BorgGroup,
		Modality:      inheritedModality,
		Refines:       inheritedRefines,
		Supersedes:    prev.Seq,
		Principal:     &principal,
		AutoAnchor:    in.AutoAnchor,
		Extra:         map[string]string{"deltaPatchHash": patch.PatchHash},
	})
	if err != nil {
		return nil, nil, err
	}
	remRes.DeltaPatchHash = patch.PatchHash
	return remRes, patch, nil
}

func inheritFragmentProvenance(raw []byte) (*core.Modality, []core.RefinementEdge) {
	if len(raw) == 0 {
		return nil, nil
	}
	prov, err := core.ParseProvenance(raw)
	if err != nil {
		return nil, nil
	}
	var mod *core.Modality
	if prov.Modality != nil {
		cp := *prov.Modality
		mod = &cp
	}
	var refines []core.RefinementEdge
	for _, re := range prov.Refines {
		if re.Kind != core.RefinementSupersedes && re.Kind != core.RefinementContradicts {
			refines = append(refines, re)
		}
	}
	return mod, refines
}

func (s *Service) computeAndPersistDeltaPatch(oldBytes, newBytes []byte) (*memrepo.DeltaPatch, error) {
	patch, err := memrepo.ComputeDelta(oldBytes, newBytes)
	if err != nil {
		return nil, err
	}
	raw, err := memrepo.EncodeDeltaCBOR(*patch)
	if err != nil {
		return nil, err
	}
	if err := s.db.RunRepoTx(func(rtx *store.RepoTx) error {
		return rtx.PutMemObject(patch.PatchHash, "delta", raw, time.Now().Unix())
	}); err != nil {
		return nil, err
	}
	return patch, nil
}

// LoadDeltaPatch loads and cryptographically verifies a persisted CBOR memrepo.DeltaPatch by its 64-hex PatchHash.
func (s *Service) LoadDeltaPatch(patchHash string) (*memrepo.DeltaPatch, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("memory: store unavailable")
	}
	kind, raw, err := s.db.GetMemObject(strings.ToLower(strings.TrimSpace(patchHash)))
	if err != nil {
		return nil, err
	}
	if kind != "delta" {
		return nil, fmt.Errorf("memory: object %s has kind %q, want delta", patchHash, kind)
	}
	return memrepo.DecodeDeltaCBOR(raw)
}

// ReconstructPriorFromDelta applies InvertDelta(LoadDeltaPatch(patchHash)) to newBytes, proving lossless
// backward state reconstruction M_{i+1} -> M_i (§5).
func (s *Service) ReconstructPriorFromDelta(newBytes []byte, patchHash string) ([]byte, error) {
	patch, err := s.LoadDeltaPatch(patchHash)
	if err != nil {
		return nil, err
	}
	inv, err := memrepo.InvertDelta(patch)
	if err != nil {
		return nil, err
	}
	return memrepo.ApplyDelta(newBytes, inv)
}

func (s *Service) maybeAttachPathDelta(ctx context.Context, in *RememberInput, normPath string) string {
	if s == nil || s.db == nil || normPath == "" || IsSystemShard(in.Shard) || len(in.Blob) > 0 || strings.TrimSpace(in.Text) == "" {
		return ""
	}
	if in.Extra != nil && in.Extra["deltaPatchHash"] != "" {
		return in.Extra["deltaPatchHash"]
	}
	frags, err := s.db.ListFragments(in.Shard)
	if err != nil || len(frags) == 0 {
		return ""
	}
	var prev *store.FragmentRecord
	for _, f := range slices.Backward(frags) {
		if !f.Forgotten && f.Path == normPath {
			cp := f
			prev = &cp
			break
		}
	}
	if prev == nil {
		return ""
	}
	principal := ownerPrincipal()
	if in.Principal != nil && in.Principal.ID != "" {
		principal = *in.Principal
	}
	if int64(prev.Level) > principal.Level {
		return ""
	}
	callerPub := ""
	if s.port != nil {
		callerPub = s.port.IdentityPubHex()
	}
	oldBytes, ok := s.openFragmentPlaintext(ctx, *prev, openPlaintextOpts{principal: principal, callerPub: callerPub})
	if !ok {
		return ""
	}
	if len(prev.Provenance) > 0 && in.Modality == nil {
		if prov, pErr := core.ParseProvenance(prev.Provenance); pErr == nil && prov.Modality != nil {
			cp := *prov.Modality
			in.Modality = &cp
		}
	}
	patch, err := s.computeAndPersistDeltaPatch(oldBytes, []byte(in.Text))
	if err != nil || patch == nil {
		return ""
	}
	if in.Extra == nil {
		in.Extra = make(map[string]string, 1)
	}
	in.Extra["deltaPatchHash"] = patch.PatchHash
	return patch.PatchHash
}
