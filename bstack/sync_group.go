package bstack

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-core/core"
)

const (
	// SyncPairingTokenPrefix identifies one-time personal multi-device sync pairing tokens.
	SyncPairingTokenPrefix = "nektarsync1."
	// DefaultSyncPairingTTL is the validity window for a generated device pairing token.
	DefaultSyncPairingTTL = 10 * time.Minute

	syncEnvelopeMagic     = "NKSY"
	syncEnvelopeHeaderLen = 4 + 8 + 12 // magic(4) + epoch(u64 BE) + gcmNonce(12)
	maxAppliedFrameCache  = 2048
)

// SyncTransportMode selects the underlying delta delivery plane for personal multi-device sync.
//   - "auto" : Direct LAN/WAN P2P GASP (0 sats, 0 Hub bytes) with automatic Hub mailbox fallback for sleeping peers (default)
//   - "p2p"  : Strictly zero-Hub direct LAN/WAN P2P GASP only (never pushes deltas to Hub mailbox)
//   - "ring" : Durable Hub sync ring + scoped O(1) SSE wakeups (also accepts direct P2P if discovered)
const (
	SyncTransportAuto = "auto"
	SyncTransportP2P  = "p2p"
	SyncTransportRing = "ring"
)

// SyncDevice represents one paired laptop/agent daemon inside a user's personal sync group.
type SyncDevice struct {
	DeviceID  string `json:"deviceId"`
	Label     string `json:"label,omitempty"`
	PubHex    string `json:"pubHex"`
	AddedAt   int64  `json:"addedAt"`
	RevokedAt int64  `json:"revokedAt,omitempty"`
}

// SyncGroupConfig persists a device's personal multi-device sync group state.
// Separate per-device BSV wallets prevent UTXO double-spend collisions, while the shared
// Borg-style epoch key encrypts every delta end-to-end before leaving the laptop.
type SyncGroupConfig struct {
	Version            int               `json:"v"`
	GroupID            string            `json:"groupId"`
	GroupTag           string            `json:"groupTag"`
	LocalDeviceID      string            `json:"localDeviceId"`
	LocalLabel         string            `json:"localLabel,omitempty"`
	Epoch              uint64            `json:"epoch"`
	EpochKeyB64        string            `json:"epochKeyB64"`
	PrevEpochKeys      map[uint64]string `json:"prevEpochKeys,omitempty"`
	Transport          string            `json:"transport"` // "ring" | "auto" | "blogs"
	HubURLs            []string          `json:"hubUrls"`
	BlogsStream        string            `json:"blogsStream,omitempty"`
	Devices            []SyncDevice      `json:"devices"`
	IncludeLockedVault bool              `json:"includeLockedVault,omitempty"`
	ExcludedShards     []string          `json:"excludedShards,omitempty"`
	LastPushedCommit   map[string]string `json:"lastPushedCommit,omitempty"`
	LastPulledSeq      map[string]uint64 `json:"lastPulledSeq,omitempty"`
	AppliedFrames      map[string]int64  `json:"appliedFrames,omitempty"`
	PolicyHash         string            `json:"policyHash,omitempty"`
	CreatedAt          int64             `json:"createdAt"`
	UpdatedAt          int64             `json:"updatedAt"`
}

// SyncPairingPayload is encoded into a one-time `nektarsync1.<b64url>` pairing code.
type SyncPairingPayload struct {
	Version            int      `json:"v"`
	GroupID            string   `json:"groupId"`
	Epoch              uint64   `json:"epoch"`
	EpochKeyB64        string   `json:"epochKeyB64"`
	IssuerPub          string   `json:"issuerPub"`
	IssuerDevice       string   `json:"issuerDevice"`
	IssuerLabel        string   `json:"issuerLabel,omitempty"`
	HubURLs            []string `json:"hubUrls"`
	Transport          string   `json:"transport,omitempty"`
	BlogsStream        string   `json:"blogsStream,omitempty"`
	IncludeLockedVault bool     `json:"includeLockedVault,omitempty"`
	IssuedAt           int64    `json:"issuedAt"`
	ExpiresAt          int64    `json:"expiresAt"`
}

// SyncDeltaEnvelope is the E2E-encrypted inner payload carried identically over Direct P2P QUIC
// and Hub Mailboxes. Hubs NEVER see any field of this struct.
type SyncDeltaEnvelope struct {
	Version       int                `json:"v"`
	Kind          string             `json:"kind"` // "shard_delta" | "policy_sync" | "device_hello" | "epoch_rotate"
	GroupID       string             `json:"groupId"`
	Epoch         uint64             `json:"epoch"`
	WriterPub     string             `json:"writerPub"`
	DeviceID      string             `json:"deviceId"`
	DeviceLabel   string             `json:"deviceLabel,omitempty"`
	Shard         string             `json:"shard,omitempty"`
	Branch        string             `json:"branch,omitempty"`
	BaseCommit    string             `json:"baseCommit,omitempty"`
	HeadCommit    string             `json:"headCommit,omitempty"`
	TransferID    string             `json:"transferId,omitempty"`    // 32-hex content-addressed ID = sha256(payload)[:16]
	PayloadSHA256 string             `json:"payloadSha256,omitempty"` // 64-hex SHA-256 of complete reassembled gzipped JSON payload
	PayloadBytes  int                `json:"payloadBytes,omitempty"`  // total byte length of reassembled payload (<=64 MiB)
	ChunkIndex    int                `json:"chunkIndex,omitempty"`    // 0 .. TotalChunks-1
	TotalChunks   int                `json:"totalChunks,omitempty"`   // >= 1 (1 for small edits, N for large shards)
	ChunkB64      string             `json:"chunkB64,omitempty"`      // raw chunk bytes (<=160 KiB)
	PolicyName    string             `json:"policyName,omitempty"`
	PolicyRules   []string           `json:"policyRules,omitempty"`
	Rotation      *SyncEpochRotation `json:"rotation,omitempty"`
	SentAt        int64              `json:"sentAt"`
}

// SyncEpochRotation announces a key rotation / device revocation to remaining authorized devices.
type SyncEpochRotation struct {
	NewEpoch        uint64   `json:"newEpoch"`
	NewEpochKeyB64  string   `json:"newEpochKeyB64"`
	NextGroupTag    string   `json:"nextGroupTag,omitempty"`
	RevokedPubs     []string `json:"revokedPubs,omitempty"`
	RevokedDeviceID string   `json:"revokedDeviceId,omitempty"`
}

// DeriveSyncGroupTag computes the blinded 64-hex Hub routing tag for groupID.
// Hubs index strictly on GroupTag and never learn GroupID, Rules names, or group keys.
func DeriveSyncGroupTag(groupID string) string {
	sum := sha256.Sum256([]byte("nektar-sync-tag-v1:" + strings.TrimSpace(groupID)))
	return hex.EncodeToString(sum[:])
}

// DeriveSyncGroupTagAtEpoch derives an epoch-scoped blinded Hub routing tag so post-revocation
// traffic unlinks from pre-revocation Hub GroupTag subscriptions (Paper §7.1 & §10).
func DeriveSyncGroupTagAtEpoch(groupID string, epoch uint64) string {
	if epoch <= 1 {
		return DeriveSyncGroupTag(groupID)
	}
	sum := sha256.Sum256([]byte(fmt.Sprintf("nektar-sync-tag-v2:%s:e%d", strings.TrimSpace(groupID), epoch)))
	return hex.EncodeToString(sum[:])
}

// ComputeSyncFrameHash returns the canonical deterministic 64-hex hash for an encrypted sync frame
// so direct P2P GASP and Hub sync ring deduplicate identically regardless of transport path.
func ComputeSyncFrameHash(groupTag, writerPub string, ciphertext []byte) string {
	h := sha256.New()
	h.Write([]byte("nektar-sync-frame-v1:"))
	h.Write([]byte(strings.ToLower(strings.TrimSpace(groupTag))))
	h.Write([]byte{':'})
	h.Write([]byte(strings.ToLower(strings.TrimSpace(writerPub))))
	h.Write([]byte{':'})
	h.Write(ciphertext)
	return hex.EncodeToString(h.Sum(nil))
}

// NormalizeSyncTransport normalizes transport mode, defaulting to "auto" (direct P2P first, Hub fallback).
func NormalizeSyncTransport(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case SyncTransportP2P:
		return SyncTransportP2P
	case SyncTransportRing:
		return SyncTransportRing
	case SyncTransportAuto, "":
		return SyncTransportAuto
	default:
		return SyncTransportAuto
	}
}

func randomHexBytes(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func randomEpochKeyB64() (string, error) {
	var key [32]byte
	defer core.Zero32Array(&key)
	if _, err := rand.Read(key[:]); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(key[:]), nil
}

// NewPersonalSyncGroup initializes a fresh personal multi-device sync group owned by localPubHex.
func NewPersonalSyncGroup(localPubHex, label string, hubURLs []string, transport string) (*SyncGroupConfig, error) {
	pub := strings.ToLower(strings.TrimSpace(localPubHex))
	if _, _, err := core.ParseStrictCompressedPubKey(pub); err != nil {
		return nil, fmt.Errorf("sync group: invalid local pubkey: %w", err)
	}
	groupID, err := randomHexBytes(16)
	if err != nil {
		return nil, fmt.Errorf("sync group: generate group id: %w", err)
	}
	devID, err := randomHexBytes(6)
	if err != nil {
		return nil, fmt.Errorf("sync group: generate device id: %w", err)
	}
	keyB64, err := randomEpochKeyB64()
	if err != nil {
		return nil, fmt.Errorf("sync group: generate epoch key: %w", err)
	}
	now := time.Now().Unix()
	cleanHubs := cleanSyncHubURLs(hubURLs)
	return &SyncGroupConfig{
		Version:          1,
		GroupID:          groupID,
		GroupTag:         DeriveSyncGroupTag(groupID),
		LocalDeviceID:    "dev-" + devID,
		LocalLabel:       strings.TrimSpace(label),
		Epoch:            1,
		EpochKeyB64:      keyB64,
		Transport:        NormalizeSyncTransport(transport),
		HubURLs:          cleanHubs,
		Devices:          []SyncDevice{{DeviceID: "dev-" + devID, Label: strings.TrimSpace(label), PubHex: pub, AddedAt: now}},
		LastPushedCommit: make(map[string]string),
		LastPulledSeq:    make(map[string]uint64),
		AppliedFrames:    make(map[string]int64),
		CreatedAt:        now,
		UpdatedAt:        now,
	}, nil
}

// JoinPersonalSyncGroup creates a local SyncGroupConfig on a second laptop from a decoded pairing token.
func JoinPersonalSyncGroup(p SyncPairingPayload, localPubHex, label string) (*SyncGroupConfig, error) {
	pub := strings.ToLower(strings.TrimSpace(localPubHex))
	if _, _, err := core.ParseStrictCompressedPubKey(pub); err != nil {
		return nil, fmt.Errorf("sync join: invalid local pubkey: %w", err)
	}
	devID, err := randomHexBytes(6)
	if err != nil {
		return nil, fmt.Errorf("sync join: generate device id: %w", err)
	}
	now := time.Now().Unix()
	devices := []SyncDevice{
		{
			DeviceID: p.IssuerDevice,
			Label:    p.IssuerLabel,
			PubHex:   strings.ToLower(strings.TrimSpace(p.IssuerPub)),
			AddedAt:  p.IssuedAt,
		},
	}
	localDevID := "dev-" + devID
	if !strings.EqualFold(pub, p.IssuerPub) || localDevID != p.IssuerDevice {
		devices = append(devices, SyncDevice{
			DeviceID: localDevID,
			Label:    strings.TrimSpace(label),
			PubHex:   pub,
			AddedAt:  now,
		})
	}
	return &SyncGroupConfig{
		Version:            1,
		GroupID:            p.GroupID,
		GroupTag:           DeriveSyncGroupTag(p.GroupID),
		LocalDeviceID:      "dev-" + devID,
		LocalLabel:         strings.TrimSpace(label),
		Epoch:              p.Epoch,
		EpochKeyB64:        p.EpochKeyB64,
		Transport:          NormalizeSyncTransport(p.Transport),
		HubURLs:            cleanSyncHubURLs(p.HubURLs),
		BlogsStream:        strings.TrimSpace(p.BlogsStream),
		Devices:            devices,
		IncludeLockedVault: p.IncludeLockedVault,
		LastPushedCommit:   make(map[string]string),
		LastPulledSeq:      make(map[string]uint64),
		AppliedFrames:      make(map[string]int64),
		CreatedAt:          now,
		UpdatedAt:          now,
	}, nil
}

func cleanSyncHubURLs(raw []string) []string {
	var out []string
	seen := make(map[string]bool, len(raw))
	for _, h := range raw {
		u := strings.TrimRight(strings.TrimSpace(h), "/")
		if u == "" || seen[u] {
			continue
		}
		seen[u] = true
		out = append(out, u)
	}
	return out
}

// EncodePairingToken mints a time-limited one-time `nektarsync1.<b64url>` pairing code.
func (g *SyncGroupConfig) EncodePairingToken(issuerPubHex string, ttl time.Duration, now time.Time) (string, SyncPairingPayload, error) {
	if g == nil || strings.TrimSpace(g.GroupID) == "" || strings.TrimSpace(g.EpochKeyB64) == "" {
		return "", SyncPairingPayload{}, errors.New("sync pair: group not initialized")
	}
	pub := strings.ToLower(strings.TrimSpace(issuerPubHex))
	if _, _, err := core.ParseStrictCompressedPubKey(pub); err != nil {
		return "", SyncPairingPayload{}, fmt.Errorf("sync pair: invalid issuer pubkey: %w", err)
	}
	if ttl <= 0 {
		ttl = DefaultSyncPairingTTL
	}
	p := SyncPairingPayload{
		Version:            1,
		GroupID:            g.GroupID,
		Epoch:              g.Epoch,
		EpochKeyB64:        g.EpochKeyB64,
		IssuerPub:          pub,
		IssuerDevice:       g.LocalDeviceID,
		IssuerLabel:        g.LocalLabel,
		HubURLs:            append([]string(nil), g.HubURLs...),
		Transport:          g.Transport,
		BlogsStream:        g.BlogsStream,
		IncludeLockedVault: g.IncludeLockedVault,
		IssuedAt:           now.Unix(),
		ExpiresAt:          now.Add(ttl).Unix(),
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return "", SyncPairingPayload{}, err
	}
	return SyncPairingTokenPrefix + base64.RawURLEncoding.EncodeToString(raw), p, nil
}

// DecodePairingToken parses and strictly validates a `nektarsync1.<b64url>` pairing code.
func DecodePairingToken(token string, now time.Time) (SyncPairingPayload, error) {
	tok := strings.TrimSpace(token)
	rest, ok := strings.CutPrefix(tok, SyncPairingTokenPrefix)
	if !ok || rest == "" {
		return SyncPairingPayload{}, errors.New("sync pair: invalid pairing code (expected nektarsync1.<token>)")
	}
	raw, err := base64.RawURLEncoding.DecodeString(rest)
	if err != nil {
		return SyncPairingPayload{}, fmt.Errorf("sync pair: decode token: %w", err)
	}
	var p SyncPairingPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return SyncPairingPayload{}, fmt.Errorf("sync pair: parse payload: %w", err)
	}
	if p.Version != 1 || strings.TrimSpace(p.GroupID) == "" || p.Epoch == 0 {
		return SyncPairingPayload{}, errors.New("sync pair: malformed pairing payload")
	}
	keyBytes, err := base64.StdEncoding.DecodeString(p.EpochKeyB64)
	if err != nil || len(keyBytes) != 32 {
		return SyncPairingPayload{}, errors.New("sync pair: invalid 32-byte epoch key")
	}
	if _, _, err := core.ParseStrictCompressedPubKey(p.IssuerPub); err != nil {
		return SyncPairingPayload{}, fmt.Errorf("sync pair: invalid issuer pubkey: %w", err)
	}
	if p.ExpiresAt > 0 && now.Unix() > p.ExpiresAt {
		return SyncPairingPayload{}, errors.New("sync pair: pairing code expired — generate a new one with 'nektar sync pair'")
	}
	p.IssuerPub = strings.ToLower(strings.TrimSpace(p.IssuerPub))
	p.HubURLs = cleanSyncHubURLs(p.HubURLs)
	p.Transport = NormalizeSyncTransport(p.Transport)
	return p, nil
}

// IsShardExcluded reports whether shard is opted out of automatic multi-device sync.
func (g *SyncGroupConfig) IsShardExcluded(shard string) bool {
	if g == nil {
		return false
	}
	s := strings.TrimSpace(shard)
	return slices.Contains(g.ExcludedShards, s)
}

// IsDeviceRevoked reports whether pubHex has been explicitly revoked from this sync group.
func (g *SyncGroupConfig) IsDeviceRevoked(pubHex string) bool {
	if g == nil {
		return false
	}
	pub := strings.ToLower(strings.TrimSpace(pubHex))
	for _, d := range g.Devices {
		if strings.EqualFold(d.PubHex, pub) && d.RevokedAt > 0 {
			return true
		}
	}
	return false
}

// IsPeerRevoked checks revocation by DeviceID first (supporting multiple laptops sharing one identity seed),
// falling back to pubHex revocation when DeviceID is empty or matches a revoked key.
func (g *SyncGroupConfig) IsPeerRevoked(deviceID, pubHex string) bool {
	if g == nil {
		return false
	}
	dev := strings.TrimSpace(deviceID)
	pub := strings.ToLower(strings.TrimSpace(pubHex))
	for _, d := range g.Devices {
		if dev != "" && d.DeviceID != "" && strings.EqualFold(d.DeviceID, dev) {
			return d.RevokedAt > 0
		}
	}
	if dev == "" {
		return g.IsDeviceRevoked(pub)
	}
	for _, d := range g.Devices {
		if d.DeviceID == "" && strings.EqualFold(d.PubHex, pub) && d.RevokedAt > 0 {
			return true
		}
	}
	return false
}

// UpsertDevice records or updates a paired peer device in the roster (unless revoked).
func (g *SyncGroupConfig) UpsertDevice(deviceID, label, pubHex string, now int64) bool {
	if g == nil {
		return false
	}
	pub := strings.ToLower(strings.TrimSpace(pubHex))
	dev := strings.TrimSpace(deviceID)
	if pub == "" {
		return false
	}
	for i := range g.Devices {
		matchByDev := dev != "" && g.Devices[i].DeviceID != "" && strings.EqualFold(g.Devices[i].DeviceID, dev)
		matchByPub := (dev == "" || g.Devices[i].DeviceID == "") && strings.EqualFold(g.Devices[i].PubHex, pub)
		if matchByDev || matchByPub {
			if g.Devices[i].RevokedAt > 0 {
				return false
			}
			if dev != "" && g.Devices[i].DeviceID == "" {
				g.Devices[i].DeviceID = dev
			}
			if label != "" && g.Devices[i].Label == "" {
				g.Devices[i].Label = label
			}
			return true
		}
	}
	g.Devices = append(g.Devices, SyncDevice{
		DeviceID: dev,
		Label:    label,
		PubHex:   pub,
		AddedAt:  now,
	})
	g.UpdatedAt = now
	return true
}

// RevokeDevice marks a device (by deviceID or pubHex) as revoked and rotates to a fresh epoch key.
// Revoked devices cannot decrypt any future sync frames and their future writes are rejected by peers.
func (g *SyncGroupConfig) RevokeDevice(target string, now time.Time) (*SyncEpochRotation, error) {
	if g == nil {
		return nil, errors.New("sync revoke: group not initialized")
	}
	t := strings.ToLower(strings.TrimSpace(target))
	if t == "" {
		return nil, errors.New("sync revoke: device id or pubkey is required")
	}
	foundIdx := -1
	for i := range g.Devices {
		if strings.EqualFold(g.Devices[i].DeviceID, t) || strings.EqualFold(g.Devices[i].PubHex, t) {
			foundIdx = i
			break
		}
	}
	if foundIdx < 0 && len(t) >= 16 {
		matches := 0
		for i := range g.Devices {
			if strings.HasPrefix(strings.ToLower(g.Devices[i].PubHex), t) {
				foundIdx = i
				matches++
			}
		}
		if matches > 1 {
			return nil, fmt.Errorf("sync revoke: pubkey prefix %q matches %d devices; specify full deviceId or pubkey", target, matches)
		}
	}
	if foundIdx < 0 {
		return nil, fmt.Errorf("sync revoke: device %q not found in paired roster", target)
	}
	if g.Devices[foundIdx].DeviceID == g.LocalDeviceID {
		return nil, errors.New("sync revoke: cannot revoke the local device from itself")
	}
	newKeyB64, err := randomEpochKeyB64()
	if err != nil {
		return nil, err
	}
	g.Devices[foundIdx].RevokedAt = now.Unix()
	g.Epoch++
	g.EpochKeyB64 = newKeyB64
	// Drop previous epoch keys so revoked device cannot replay old epochs.
	g.PrevEpochKeys = nil
	g.UpdatedAt = now.Unix()

	var revokedPubs []string
	for _, d := range g.Devices {
		if d.RevokedAt > 0 {
			revokedPubs = append(revokedPubs, d.PubHex)
		}
	}
	return &SyncEpochRotation{
		NewEpoch:        g.Epoch,
		NewEpochKeyB64:  newKeyB64,
		NextGroupTag:    DeriveSyncGroupTagAtEpoch(g.GroupID, g.Epoch),
		RevokedPubs:     revokedPubs,
		RevokedDeviceID: g.Devices[foundIdx].DeviceID,
	}, nil
}

// MarkFrameApplied records frameHash in the bounded dedup cache.
func (g *SyncGroupConfig) MarkFrameApplied(frameHash string, nowUnix int64) {
	if g == nil || frameHash == "" {
		return
	}
	if g.AppliedFrames == nil {
		g.AppliedFrames = make(map[string]int64, 64)
	}
	if len(g.AppliedFrames) >= maxAppliedFrameCache {
		// Evict oldest half deterministically by timestamp cutoff.
		oldest := nowUnix
		for _, ts := range g.AppliedFrames {
			if ts < oldest {
				oldest = ts
			}
		}
		mid := oldest + (nowUnix-oldest)/2
		for k, ts := range g.AppliedFrames {
			if ts <= mid {
				delete(g.AppliedFrames, k)
			}
		}
	}
	g.AppliedFrames[frameHash] = nowUnix
}

func syncEnvelopeAAD(groupTag string, epoch uint64, writerPub string) []byte {
	return core.Concat(
		[]byte("nektar:sync:env"),
		core.Field([]byte(strings.ToLower(strings.TrimSpace(groupTag)))),
		core.U64LE(epoch),
		core.Field([]byte(strings.ToLower(strings.TrimSpace(writerPub)))),
	)
}

func decodeEpochKey(b64 string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil || len(raw) != 32 {
		return nil, errors.New("sync crypto: invalid 32-byte epoch key")
	}
	return raw, nil
}

func syncOpaqueAAD(domain, groupTag string, epoch uint64, writerPub string) []byte {
	return core.Concat(
		[]byte("nektar:sync:opaque"),
		core.Field([]byte(strings.TrimSpace(domain))),
		core.Field([]byte(strings.ToLower(strings.TrimSpace(groupTag)))),
		core.U64LE(epoch),
		core.Field([]byte(strings.ToLower(strings.TrimSpace(writerPub)))),
	)
}

// SealSyncOpaque encrypts an arbitrary domain-separated payload (e.g. LAN beacon or ICE signaling card)
// end-to-end with AES-256-GCM bound to (domain, groupTag, epoch, writerPub).
func (g *SyncGroupConfig) SealSyncOpaque(domain, writerPub string, plain []byte) ([]byte, error) {
	if g == nil {
		return nil, errors.New("sync crypto: nil group config")
	}
	key, err := decodeEpochKey(g.EpochKeyB64)
	if err != nil {
		return nil, err
	}
	defer core.ZeroBytes(key)
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	aad := syncOpaqueAAD(domain, g.GroupTag, g.Epoch, writerPub)
	ct := gcm.Seal(nil, nonce, plain, aad)
	out := make([]byte, 0, syncEnvelopeHeaderLen+len(ct))
	out = append(out, syncEnvelopeMagic...)
	var epBuf [8]byte
	binary.BigEndian.PutUint64(epBuf[:], g.Epoch)
	out = append(out, epBuf[:]...)
	out = append(out, nonce...)
	out = append(out, ct...)
	return out, nil
}

// OpenSyncOpaque authenticates and decrypts an opaque NKSY payload sealed with SealSyncOpaque.
// Rejects payloads from revoked devices or with mismatched domain/group/writer AAD.
func (g *SyncGroupConfig) OpenSyncOpaque(domain, writerPub string, wire []byte) ([]byte, error) {
	if g == nil {
		return nil, errors.New("sync crypto: nil group config")
	}
	wPub := strings.ToLower(strings.TrimSpace(writerPub))
	if wPub != "" && g.IsDeviceRevoked(wPub) {
		return nil, fmt.Errorf("sync crypto: rejected payload from revoked device %s", wPub)
	}
	if len(wire) <= syncEnvelopeHeaderLen || string(wire[:4]) != syncEnvelopeMagic {
		return nil, errors.New("sync crypto: invalid NKSY payload header")
	}
	epoch := binary.BigEndian.Uint64(wire[4:12])
	keyB64 := ""
	if epoch == g.Epoch {
		keyB64 = g.EpochKeyB64
	} else if g.PrevEpochKeys != nil {
		keyB64 = g.PrevEpochKeys[epoch]
	}
	if keyB64 == "" {
		return nil, fmt.Errorf("sync crypto: no key for epoch %d (local epoch=%d)", epoch, g.Epoch)
	}
	key, err := decodeEpochKey(keyB64)
	if err != nil {
		return nil, err
	}
	defer core.ZeroBytes(key)
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	aad := syncOpaqueAAD(domain, g.GroupTag, epoch, wPub)
	plain, err := gcm.Open(nil, wire[12:24], wire[24:], aad)
	if err != nil {
		return nil, fmt.Errorf("sync crypto: decrypt failed: %w", err)
	}
	return plain, nil
}

// SealSyncEnvelope encrypts env end-to-end with AES-256-GCM bound to (groupTag, epoch, writerPub).
func (g *SyncGroupConfig) SealSyncEnvelope(env SyncDeltaEnvelope) ([]byte, error) {
	if g == nil {
		return nil, errors.New("sync crypto: nil group config")
	}
	key, err := decodeEpochKey(g.EpochKeyB64)
	if err != nil {
		return nil, err
	}
	defer core.ZeroBytes(key)
	env.Version = 1
	env.GroupID = g.GroupID
	env.Epoch = g.Epoch
	env.WriterPub = strings.ToLower(strings.TrimSpace(env.WriterPub))
	plain, err := json.Marshal(env)
	if err != nil {
		return nil, err
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	aad := syncEnvelopeAAD(g.GroupTag, env.Epoch, env.WriterPub)
	ct := gcm.Seal(nil, nonce, plain, aad)

	out := make([]byte, 0, syncEnvelopeHeaderLen+len(ct))
	out = append(out, syncEnvelopeMagic...)
	var epBuf [8]byte
	binary.BigEndian.PutUint64(epBuf[:], env.Epoch)
	out = append(out, epBuf[:]...)
	out = append(out, nonce...)
	out = append(out, ct...)
	return out, nil
}

// OpenSyncEnvelope authenticates and decrypts a `NKSY` E2E-encrypted sync envelope.
// Rejects frames from revoked devices or with mismatched group/writer AAD.
func (g *SyncGroupConfig) OpenSyncEnvelope(wire []byte, writerPub string) (SyncDeltaEnvelope, error) {
	if g == nil {
		return SyncDeltaEnvelope{}, errors.New("sync crypto: nil group config")
	}
	wPub := strings.ToLower(strings.TrimSpace(writerPub))
	if len(wire) <= syncEnvelopeHeaderLen || string(wire[:4]) != syncEnvelopeMagic {
		return SyncDeltaEnvelope{}, errors.New("sync crypto: invalid NKSY envelope header")
	}
	epoch := binary.BigEndian.Uint64(wire[4:12])
	keyB64 := ""
	if epoch == g.Epoch {
		keyB64 = g.EpochKeyB64
	} else if g.PrevEpochKeys != nil {
		keyB64 = g.PrevEpochKeys[epoch]
	}
	if keyB64 == "" {
		return SyncDeltaEnvelope{}, fmt.Errorf("sync crypto: no key for epoch %d (local epoch=%d)", epoch, g.Epoch)
	}
	key, err := decodeEpochKey(keyB64)
	if err != nil {
		return SyncDeltaEnvelope{}, err
	}
	defer core.ZeroBytes(key)
	blk, err := aes.NewCipher(key)
	if err != nil {
		return SyncDeltaEnvelope{}, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return SyncDeltaEnvelope{}, err
	}
	nonce := wire[12:24]
	ct := wire[24:]
	aad := syncEnvelopeAAD(g.GroupTag, epoch, wPub)
	plain, err := gcm.Open(nil, nonce, ct, aad)
	if err != nil {
		return SyncDeltaEnvelope{}, fmt.Errorf("sync crypto: decrypt failed (wrong key or tampered frame): %w", err)
	}
	var env SyncDeltaEnvelope
	if err := json.Unmarshal(plain, &env); err != nil {
		return SyncDeltaEnvelope{}, fmt.Errorf("sync crypto: decode inner envelope: %w", err)
	}
	if env.GroupID != g.GroupID {
		return SyncDeltaEnvelope{}, errors.New("sync crypto: inner groupId mismatch")
	}
	if env.WriterPub != "" && !strings.EqualFold(env.WriterPub, wPub) {
		return SyncDeltaEnvelope{}, errors.New("sync crypto: inner writerPub mismatch")
	}
	if g.IsPeerRevoked(env.DeviceID, wPub) {
		return SyncDeltaEnvelope{}, fmt.Errorf("sync crypto: rejected frame from revoked device %s (%s)", env.DeviceID, wPub)
	}
	return env, nil
}
