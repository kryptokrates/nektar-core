package bstack

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/keyed"
	"github.com/lightwebinc/borg/enforce"

	"github.com/kryptokrates/nektar-core/core"
)

const ShardKeyDomain = "nektar:bsecret:shard:v1"

// SealedEnvelope is a BRC-369 keyed content envelope (bcommon/keyed) wrapped to a borg group epoch.
type SealedEnvelope struct {
	ContentID     string `json:"contentId"`     // 32-byte hex content identifier
	KeyCommitment string `json:"keyCommitment"` // BRC-369 keyed.Commitment(k)
	Salt          string `json:"salt"`          // 4-byte BRC-369 segment salt hex
	Ciphertext    string `json:"ciphertext"`    // BRC-369 sealed segment hex
	EpochWrap     string `json:"epochWrap"`     // content key wrapped under borg group epoch symmetric key
	GroupID       string `json:"groupId"`
	Epoch         int64  `json:"epoch"`
}

// SealForEpoch encrypts plaintext under a fresh BRC-369 random content scalar k,
// and wraps k under the borg group's epoch symmetric key using bcommon/keyed.
func SealForEpoch(groupID string, epoch int64, epochSym, contentID [32]byte, plaintext []byte) (*SealedEnvelope, [32]byte, error) {
	k, err := keyed.SampleKey(rand.Reader)
	if err != nil {
		return nil, [32]byte{}, fmt.Errorf("vault: sample BRC-369 key: %w", err)
	}
	salt, err := keyed.SampleSalt(rand.Reader)
	if err != nil {
		return nil, [32]byte{}, fmt.Errorf("vault: sample salt: %w", err)
	}
	ct, err := keyed.SealSegment(k, salt, plaintext)
	if err != nil {
		return nil, [32]byte{}, fmt.Errorf("vault: seal segment: %w", err)
	}
	commit := keyed.Commitment(k)
	wrap, err := keyed.WrapToEpoch(ShardKeyDomain, epochSym, contentID, k, rand.Reader)
	if err != nil {
		return nil, [32]byte{}, fmt.Errorf("vault: wrap to epoch: %w", err)
	}
	return &SealedEnvelope{
		ContentID:     hex.EncodeToString(contentID[:]),
		KeyCommitment: hex.EncodeToString(commit[:]),
		Salt:          hex.EncodeToString(salt[:]),
		Ciphertext:    hex.EncodeToString(ct),
		EpochWrap:     hex.EncodeToString(wrap),
		GroupID:       groupID,
		Epoch:         epoch,
	}, k, nil
}

// OpenWithEpoch unwraps the BRC-369 content key using epochSym (verifying against KeyCommitment),
// then decrypts the sealed segment.
func OpenWithEpoch(env *SealedEnvelope, epochSym [32]byte) ([]byte, error) {
	cidBytes, err := hex.DecodeString(env.ContentID)
	if err != nil || len(cidBytes) != 32 {
		return nil, errors.New("vault: invalid contentId")
	}
	commitBytes, err := hex.DecodeString(env.KeyCommitment)
	if err != nil || len(commitBytes) != 32 {
		return nil, errors.New("vault: invalid keyCommitment")
	}
	saltBytes, err := hex.DecodeString(env.Salt)
	if err != nil || len(saltBytes) != keyed.SaltLen {
		return nil, errors.New("vault: invalid salt")
	}
	ct, err := hex.DecodeString(env.Ciphertext)
	if err != nil {
		return nil, err
	}
	wrap, err := hex.DecodeString(env.EpochWrap)
	if err != nil {
		return nil, err
	}
	var cid, commit [32]byte
	var salt [keyed.SaltLen]byte
	copy(cid[:], cidBytes)
	copy(commit[:], commitBytes)
	copy(salt[:], saltBytes)

	k, err := keyed.UnwrapFromEpoch(ShardKeyDomain, epochSym, cid, wrap, commit)
	if err != nil {
		return nil, fmt.Errorf("vault: BRC-369 unwrap/commitment check failed: %w", err)
	}
	defer core.Zero32Array(&k)
	return keyed.OpenSegment(k, salt, ct)
}

// BorgGroup models a borg-aligned access group for shared Nektar memory shards.
// Removing any member forces an epoch bump with a brand-new symmetric key (bsecret revocation pattern),
// permanently retiring custom SMT revocation shards.
type BorgGroup struct {
	GroupID      string             `json:"groupId"`
	Name         string             `json:"name"`
	CurrentEpoch int64              `json:"currentEpoch"`
	Members      map[string]string  `json:"members"` // pubHex -> role (owner|writer|reader)
	Revoked      map[string]int64   `json:"revoked"` // pubHex -> revokedAt unix
	Epochs       map[int64][32]byte `json:"-"`       // epoch -> symmetric key (kept local/wrapped)
	EpochMembers map[int64][]string `json:"epochMembers"`
}

// GroupPersistence persists BorgGroup state + epoch keys across restarts.
type GroupPersistence interface {
	LoadBorgGroups() ([]*BorgGroup, error)
	SaveBorgGroup(g *BorgGroup) error
}

// GroupRegistry manages borg groups & epoch keys for Nektar shards, backed by Lightweb's
// cryptographic github.com/lightwebinc/borg/{borgrec,reader,enforce} (fail-closed on live networks).
type GroupRegistry struct {
	mu             sync.RWMutex
	groups         map[string]*BorgGroup
	enforcers      map[string]*enforce.Enforcer
	epochGuard     *BorgEpochGuard
	requireOnChain bool
	persist        GroupPersistence
}

func NewGroupRegistry() *GroupRegistry {
	return &GroupRegistry{
		groups:    make(map[string]*BorgGroup),
		enforcers: make(map[string]*enforce.Enforcer),
	}
}

// AttachBorgEnforcer attaches a Lightweb borg/enforce.Enforcer to groupID so AuthorizeEpochKey
// verifies live on-chain borg hall membership & policy receipts before releasing epoch keys.
func (r *GroupRegistry) AttachBorgEnforcer(groupID string, e *enforce.Enforcer) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.enforcers == nil {
		r.enforcers = make(map[string]*enforce.Enforcer)
	}
	if e == nil {
		delete(r.enforcers, groupID)
		return
	}
	r.enforcers[groupID] = e
}

// AuthorizeEpochKey enforces Lightweb's borg/enforce.Enforcer (mandatory on live networks when
// requireOnChain is true, failing closed on any missing enforcer, deny, or verification error),
// checks local member write role when permission == "write", and returns the BRC-369 epoch symmetric key.
func (r *GroupRegistry) AuthorizeEpochKey(ctx context.Context, groupID, pubHex, permission string, epoch int64) ([32]byte, *enforce.Verdict, error) {
	verdict, err := r.CheckBorgPermission(ctx, groupID, pubHex, permission)
	if err != nil {
		return [32]byte{}, verdict, err
	}
	if permission == "write" {
		if role, ok := r.RoleOf(groupID, pubHex); ok && role != "owner" && role != "writer" {
			return [32]byte{}, verdict, fmt.Errorf("borg: %s role %q lacks write permission in %q", pubHex, role, groupID)
		}
		if epoch > 0 {
			if err := r.ObserveGroupEpoch(groupID, epoch, time.Time{}); err != nil {
				return [32]byte{}, verdict, err
			}
		}
	}
	sym, err := r.EpochKey(groupID, pubHex, epoch)
	return sym, verdict, err
}

// RoleOf returns the active member role ("owner"|"writer"|"reader") for pubHex in groupID.
func (r *GroupRegistry) RoleOf(groupID, pubHex string) (string, bool) {
	if r == nil {
		return "", false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	g, ok := r.groups[groupID]
	if !ok {
		return "", false
	}
	role, active := g.Members[pubHex]
	return role, active
}

// SetPersistence attaches a durable store, loading any previously saved groups immediately.
func (r *GroupRegistry) SetPersistence(p GroupPersistence) error {
	if p == nil {
		return nil
	}
	loaded, err := p.LoadBorgGroups()
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.persist = p
	for _, g := range loaded {
		if _, exists := r.groups[g.GroupID]; !exists {
			r.groups[g.GroupID] = g
		}
	}
	return nil
}

// CreateGroup creates a local borg group at epoch 1 (refused on live networks where on-chain borg halls are required).
func (r *GroupRegistry) CreateGroup(groupID, name, ownerPub string) (*BorgGroup, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.requireOnChain && r.enforcers[groupID] == nil {
		return nil, ErrBorgOnChainRequired
	}
	if _, exists := r.groups[groupID]; exists {
		return nil, fmt.Errorf("borg: group %q already exists", groupID)
	}
	var sym [32]byte
	if _, err := rand.Read(sym[:]); err != nil {
		return nil, err
	}
	g := &BorgGroup{
		GroupID:      groupID,
		Name:         name,
		CurrentEpoch: 1,
		Members:      map[string]string{ownerPub: "owner"},
		Revoked:      make(map[string]int64),
		Epochs:       map[int64][32]byte{1: sym},
		EpochMembers: map[int64][]string{1: {ownerPub}},
	}
	if r.persist != nil {
		if err := r.persist.SaveBorgGroup(g); err != nil {
			return nil, fmt.Errorf("borg: persist group: %w", err)
		}
	}
	r.groups[groupID] = g
	return g, nil
}

func cloneBorgGroup(g *BorgGroup) *BorgGroup {
	cp := &BorgGroup{
		GroupID:      g.GroupID,
		Name:         g.Name,
		CurrentEpoch: g.CurrentEpoch,
		Members:      make(map[string]string, len(g.Members)),
		Revoked:      make(map[string]int64, len(g.Revoked)),
		Epochs:       make(map[int64][32]byte, len(g.Epochs)),
		EpochMembers: make(map[int64][]string, len(g.EpochMembers)),
	}
	maps.Copy(cp.Members, g.Members)
	maps.Copy(cp.Revoked, g.Revoked)
	maps.Copy(cp.Epochs, g.Epochs)
	for ep, ms := range g.EpochMembers {
		cp.EpochMembers[ep] = append([]string(nil), ms...)
	}
	return cp
}

// AddMember grants pubHex membership in the current epoch (deduplicated).
// Use AddMemberWithRotation when newly added members must NOT have access to prior fragments in the current epoch.
func (r *GroupRegistry) AddMember(groupID, pubHex, role string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.requireOnChain && r.enforcers[groupID] == nil {
		return ErrBorgOnChainRequired
	}
	g, ok := r.groups[groupID]
	if !ok {
		return fmt.Errorf("borg: unknown group %q", groupID)
	}
	if role == "" {
		role = "reader"
	}
	next := cloneBorgGroup(g)
	next.Members[pubHex] = role
	delete(next.Revoked, pubHex)
	exists := slices.Contains(next.EpochMembers[next.CurrentEpoch], pubHex)
	if !exists {
		next.EpochMembers[next.CurrentEpoch] = append(next.EpochMembers[next.CurrentEpoch], pubHex)
	}
	if r.persist != nil {
		if err := r.persist.SaveBorgGroup(next); err != nil {
			return fmt.Errorf("borg: persist add member: %w", err)
		}
	}
	r.groups[groupID] = next
	return nil
}

// RevokeMember removes pubHex from groupID and IMMEDIATELY rotates to a fresh epoch
// with a new 32-byte symmetric key (enforcing borg/bsecret forward secrecy).
func (r *GroupRegistry) RevokeMember(groupID, pubHex string) (int64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.requireOnChain && r.enforcers[groupID] == nil {
		return 0, ErrBorgOnChainRequired
	}
	g, ok := r.groups[groupID]
	if !ok {
		return 0, fmt.Errorf("borg: unknown group %q", groupID)
	}
	if _, member := g.Members[pubHex]; !member {
		return 0, fmt.Errorf("borg: %s is not a member of %q", pubHex, groupID)
	}
	var nextSym [32]byte
	if _, err := rand.Read(nextSym[:]); err != nil {
		return 0, err
	}
	next := cloneBorgGroup(g)
	delete(next.Members, pubHex)
	next.Revoked[pubHex] = time.Now().Unix()
	next.CurrentEpoch++
	next.Epochs[next.CurrentEpoch] = nextSym
	remaining := make([]string, 0, len(next.Members))
	for m := range next.Members {
		remaining = append(remaining, m)
	}
	next.EpochMembers[next.CurrentEpoch] = remaining
	if r.persist != nil {
		if err := r.persist.SaveBorgGroup(next); err != nil {
			core.Zero32Array(&nextSym)
			return 0, fmt.Errorf("borg: persist revoke: %w", err)
		}
	}
	r.groups[groupID] = next
	return next.CurrentEpoch, nil
}

// EpochKey returns the epoch symmetric key ONLY if pubHex is currently an active, non-revoked
// member of the group AND was authorized for the requested epoch.
func (r *GroupRegistry) EpochKey(groupID, pubHex string, epoch int64) ([32]byte, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	g, ok := r.groups[groupID]
	if !ok {
		return [32]byte{}, fmt.Errorf("borg: unknown group %q", groupID)
	}
	if _, active := g.Members[pubHex]; !active {
		return [32]byte{}, fmt.Errorf("borg: %s is not an active member of %q", pubHex, groupID)
	}
	if _, revoked := g.Revoked[pubHex]; revoked {
		return [32]byte{}, fmt.Errorf("borg: %s has been revoked from %q", pubHex, groupID)
	}
	if epoch == 0 {
		epoch = g.CurrentEpoch
	}
	// Check membership at the requested epoch.
	allowed := slices.Contains(g.EpochMembers[epoch], pubHex)
	if !allowed {
		return [32]byte{}, fmt.Errorf("borg: %s is not authorized for group %q epoch %d", pubHex, groupID, epoch)
	}
	sym, ok := g.Epochs[epoch]
	if !ok {
		return [32]byte{}, fmt.Errorf("borg: unknown epoch %d", epoch)
	}
	return sym, nil
}

// ExportEpochBsecret seals the requested group epoch's 32-byte BRC-369 symmetric key into a frozen
// LightBSV `ses\x01` `BsecretRecord` wrapped both to ownerWallet and under the group epoch so sibling
// Nektar nodes in the Borg group can import and verify it over `tm_bsecret_<crypt>` / `ls_bsecret`.
func (r *GroupRegistry) ExportEpochBsecret(
	ctx context.Context,
	ownerWallet sdkwallet.Interface,
	orgPub []byte,
	groupID string,
	epoch int64,
	recipientEpochKey [32]byte,
) (*BsecretRecord, error) {
	sym, err := r.EpochKey(groupID, hex.EncodeToString(orgPub), epoch)
	if err != nil {
		return nil, err
	}
	defer core.Zero32Array(&sym)
	if epoch <= 0 {
		if g, ok := r.GetGroup(groupID); ok {
			epoch = g.CurrentEpoch
		}
	}
	vaultID := sha256.Sum256([]byte(DomainBsecretVaultID + ":borg:" + groupID))
	var gid16 [16]byte
	gh := sha256.Sum256([]byte(groupID))
	copy(gid16[:], gh[:16])
	epochID := sha256.Sum256(fmt.Appendf(nil, "borg:epoch:%s:%d", groupID, epoch))

	if recipientEpochKey == ([32]byte{}) {
		return nil, errors.New("bstack: recipientEpochKey must be non-zero (refusing to self-wrap epoch key)")
	}
	wrapEpochKey := recipientEpochKey
	rec, _, err := SealBsecretRecord(ctx, ownerWallet, SealBsecretInput{
		Crypt:       NormalizeBsecretCrypt("nektar"),
		OrgPub:      orgPub,
		VaultID:     vaultID,
		GroupID:     gid16,
		Epoch:       uint64(epoch),
		EpochID:     epochID,
		EpochSymKey: wrapEpochKey,
		Version:     uint64(epoch),
		Label:       "shard",
		Name:        fmt.Sprintf("epoch/%d", epoch),
		Value:       sym[:],
	})
	return rec, err
}

// ImportEpochBsecret opens a `ses\x01` `BsecretRecord` carrying a BorgGroup epoch key (via member epoch
// symmetric key) and installs the verified epoch key for memberPubHex on a sibling node.
func (r *GroupRegistry) ImportEpochBsecret(
	groupID, groupName, memberPubHex, role string,
	rec *BsecretRecord,
	memberEpochKey [32]byte,
) error {
	if rec == nil {
		return errors.New("borg: nil bsecret epoch record")
	}
	pl, err := OpenBsecretAsMember(rec, rec.Inline, memberEpochKey)
	if err != nil {
		return err
	}
	defer core.ZeroBytes(pl.Value)
	if len(pl.Value) != 32 {
		return errors.New("borg: opened bsecret epoch payload is not 32 bytes")
	}
	var sym [32]byte
	copy(sym[:], pl.Value)
	ep := int64(rec.Epoch)
	if ep <= 0 {
		ep = 1
	}
	if role == "" {
		role = "reader"
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.requireOnChain && r.enforcers[groupID] == nil {
		core.Zero32Array(&sym)
		return ErrBorgOnChainRequired
	}
	var next *BorgGroup
	if existing, ok := r.groups[groupID]; ok {
		next = cloneBorgGroup(existing)
	} else {
		next = &BorgGroup{
			GroupID:      groupID,
			Name:         groupName,
			CurrentEpoch: ep,
			Members:      make(map[string]string),
			Revoked:      make(map[string]int64),
			Epochs:       make(map[int64][32]byte),
			EpochMembers: make(map[int64][]string),
		}
	}
	if ep > next.CurrentEpoch {
		next.CurrentEpoch = ep
	}
	next.Members[memberPubHex] = role
	delete(next.Revoked, memberPubHex)
	next.Epochs[ep] = sym
	if !slices.Contains(next.EpochMembers[ep], memberPubHex) {
		next.EpochMembers[ep] = append(next.EpochMembers[ep], memberPubHex)
	}
	if r.persist != nil {
		if err := r.persist.SaveBorgGroup(next); err != nil {
			return err
		}
	}
	r.groups[groupID] = next
	return nil
}

// InstallEpochGrant installs a BRC-369 epoch symmetric key and member role map received from an
// authenticated owner invite (`sub_invite`) onto a subscriber or reciprocal peer node.
func (r *GroupRegistry) InstallEpochGrant(
	groupID, groupName string,
	epoch int64,
	epochSym [32]byte,
	members map[string]string,
) error {
	if r == nil || groupID == "" || epoch <= 0 {
		return errors.New("borg: groupID and positive epoch required for epoch grant")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.requireOnChain && r.enforcers[groupID] == nil {
		return ErrBorgOnChainRequired
	}
	var next *BorgGroup
	if existing, ok := r.groups[groupID]; ok {
		next = cloneBorgGroup(existing)
	} else {
		next = &BorgGroup{
			GroupID:      groupID,
			Name:         groupName,
			CurrentEpoch: epoch,
			Members:      make(map[string]string, len(members)),
			Revoked:      make(map[string]int64),
			Epochs:       make(map[int64][32]byte),
			EpochMembers: make(map[int64][]string),
		}
	}
	if epoch > next.CurrentEpoch {
		next.CurrentEpoch = epoch
	}
	next.Epochs[epoch] = epochSym
	for pub, role := range members {
		if pub == "" {
			continue
		}
		if role == "" {
			role = "reader"
		}
		next.Members[pub] = role
		delete(next.Revoked, pub)
		if !slices.Contains(next.EpochMembers[epoch], pub) {
			next.EpochMembers[epoch] = append(next.EpochMembers[epoch], pub)
		}
	}
	if r.persist != nil {
		if err := r.persist.SaveBorgGroup(next); err != nil {
			return err
		}
	}
	r.groups[groupID] = next
	return nil
}

// GetGroup returns a redacted copy of the group summary (without exposing raw Epochs keys).
func (r *GroupRegistry) GetGroup(groupID string) (*BorgGroup, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	g, ok := r.groups[groupID]
	if !ok {
		return nil, false
	}
	cp := &BorgGroup{
		GroupID:      g.GroupID,
		Name:         g.Name,
		CurrentEpoch: g.CurrentEpoch,
		Members:      make(map[string]string, len(g.Members)),
		Revoked:      make(map[string]int64, len(g.Revoked)),
		EpochMembers: make(map[int64][]string, len(g.EpochMembers)),
	}
	maps.Copy(cp.Members, g.Members)
	maps.Copy(cp.Revoked, g.Revoked)
	for ep, ms := range g.EpochMembers {
		cp.EpochMembers[ep] = append([]string(nil), ms...)
	}
	return cp, true
}

// MinEpochForMember returns the smallest positive epoch in groupID for which pubHex is both
// present in EpochMembers[ep] and backed by a locally installed epoch key (g.Epochs[ep]).
// Returns 0 if groupID or pubHex has no readable epoch, preventing pre-join historical borg roll
// epochs from being misclassified as readable by a later-joining subscriber.
func (r *GroupRegistry) MinEpochForMember(groupID, pubHex string) int64 {
	if r == nil {
		return 0
	}
	normPub := strings.TrimSpace(pubHex)
	if normPub == "" {
		return 0
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	g, ok := r.groups[groupID]
	if !ok || g == nil {
		return 0
	}
	var minEp int64
	for ep, ms := range g.EpochMembers {
		if ep <= 0 {
			continue
		}
		if _, hasKey := g.Epochs[ep]; !hasKey {
			continue
		}
		if !containsPubCaseInsensitive(ms, normPub) {
			continue
		}
		if minEp == 0 || ep < minEp {
			minEp = ep
		}
	}
	return minEp
}

func containsPubCaseInsensitive(pubs []string, want string) bool {
	for _, p := range pubs {
		if strings.EqualFold(strings.TrimSpace(p), want) {
			return true
		}
	}
	return false
}
