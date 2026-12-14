package bstack

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/lightwebinc/bcommon/cbor"
	bstore "github.com/lightwebinc/bcommon/store"

	"github.com/kryptokrates/nektar-core/core"
)

const (
	// PremiseStoreName is the canonical LightBSV bcommon/store sub-store identifier
	// committing a derived memory fragment to its ordered set of active premise HDPs.
	PremiseStoreName = "premises"

	// PremiseMemberType is the manifest member media type for committed Nektar premise records.
	PremiseMemberType = "application/vnd.nektar.premise"

	maxPremiseManifestBytes = 64 << 10
)

// PremiseMemberSpec describes one premise record committed into a derived note's PremiseStoreRef.
type PremiseMemberSpec struct {
	Coord  string   // canonical coordinate, e.g. "fitness#1" or "fitness#1#0"
	HDP    [32]byte // 32-byte committed HDPv2 digest
	Length uint64   // premise payload byte length
}

// ParsePremiseMemberHDP parses a 64-hex HDP string into a PremiseMemberSpec.
func ParsePremiseMemberHDP(coord, hdpHex string, length uint64) (PremiseMemberSpec, error) {
	raw, err := hex.DecodeString(strings.ToLower(strings.TrimSpace(hdpHex)))
	if err != nil || len(raw) != 32 {
		return PremiseMemberSpec{}, fmt.Errorf("premise store: invalid 64-hex HDP for %q", coord)
	}
	name := strings.TrimSpace(coord)
	if len(name) > bstore.MaxRefName {
		name = name[:bstore.MaxRefName]
	}
	var h [32]byte
	copy(h[:], raw)
	return PremiseMemberSpec{
		Coord:  name,
		HDP:    h,
		Length: length,
	}, nil
}

// BuildPremiseStoreRef constructs a canonical LightBSV `bcommon/store` Manifest and Ref
// (backed by RFC 6962 `bcommon/commit` domain-separated Merkle hashing) over specs.
func BuildPremiseStoreRef(specs []PremiseMemberSpec) (*bstore.Manifest, bstore.Ref, error) {
	if len(specs) == 0 {
		return nil, bstore.Ref{}, errors.New("premise store: at least one premise member is required")
	}
	norm := make([]PremiseMemberSpec, 0, len(specs))
	seen := make(map[string]struct{}, len(specs))
	for _, sp := range specs {
		c := strings.TrimSpace(sp.Coord)
		if len(c) > bstore.MaxRefName {
			c = c[:bstore.MaxRefName]
		}
		key := c + "|" + hex.EncodeToString(sp.HDP[:])
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		sp.Coord = c
		norm = append(norm, sp)
	}
	if len(norm) > bstore.MaxMembers {
		return nil, bstore.Ref{}, fmt.Errorf("premise store: member count %d exceeds max %d", len(norm), bstore.MaxMembers)
	}
	slices.SortFunc(norm, func(a, b PremiseMemberSpec) int {
		if cmp := strings.Compare(a.Coord, b.Coord); cmp != 0 {
			return cmp
		}
		return bytes.Compare(a.HDP[:], b.HDP[:])
	})

	members := make([]bstore.Member, 0, len(norm))
	for _, sp := range norm {
		members = append(members, bstore.Member{
			C:    sp.HDP,
			Name: sp.Coord,
			Size: sp.Length,
			Type: PremiseMemberType,
		})
	}
	manifest := &bstore.Manifest{Members: members}
	bodyMap, err := manifest.Body(maxPremiseManifestBytes)
	if err != nil {
		return nil, bstore.Ref{}, fmt.Errorf("premise store: manifest body: %w", err)
	}

	var head [32]byte
	if len(members) == 1 {
		// Per bcommon/store contract: a one-member store is its own head and its root is commit.LeafHash(head).
		head = members[0].C
	} else {
		rawManifest, encErr := cbor.Encode(bodyMap)
		if encErr != nil {
			return nil, bstore.Ref{}, fmt.Errorf("premise store: encode manifest: %w", encErr)
		}
		head = sha256.Sum256(rawManifest)
	}
	ref := bstore.Ref{
		Name:  PremiseStoreName,
		Count: uint64(len(members)),
		Head:  &head,
	}
	ref.Root = bstore.Root(ref, manifest.Leaves())
	return manifest, ref, nil
}

// VerifyPremiseStoreRef checks that ref is an unextended `premises` store reference matching specs.
func VerifyPremiseStoreRef(ref bstore.Ref, specs []PremiseMemberSpec) bool {
	if ref.Extended() || ref.Name != PremiseStoreName || ref.Count == 0 {
		return false
	}
	_, want, err := BuildPremiseStoreRef(specs)
	if err != nil {
		return false
	}
	if ref.Count != want.Count || ref.Root != want.Root {
		return false
	}
	if ref.Head != nil && want.Head != nil && *ref.Head != *want.Head {
		return false
	}
	return true
}

// EncodePremiseStoreRefCBOR serializes ref via canonical `bcommon/store.EncodeRefs` + `core.EncodeCBOR`.
func EncodePremiseStoreRefCBOR(ref bstore.Ref) ([]byte, error) {
	vals, err := bstore.EncodeRefs([]bstore.Ref{ref})
	if err != nil {
		return nil, err
	}
	return core.EncodeCBOR(vals)
}

// DecodePremiseStoreRefCBOR decodes and validates a single canonical `premises` `bcommon/store.Ref`.
func DecodePremiseStoreRefCBOR(raw []byte) (bstore.Ref, error) {
	val, err := core.DecodeCBOR(raw)
	if err != nil {
		return bstore.Ref{}, err
	}
	refs, err := bstore.DecodeRefs(val)
	if err != nil {
		return bstore.Ref{}, err
	}
	if len(refs) != 1 || refs[0].Name != PremiseStoreName || refs[0].Extended() {
		return bstore.Ref{}, errors.New("premise store: expected single unextended premises ref")
	}
	return refs[0], nil
}
