package bstack

import (
	"bytes"
	"context"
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
	"io"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/chaintracker"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/carrier"
	"github.com/lightwebinc/bcommon/chaintoken"
	"github.com/lightwebinc/bcommon/guard"
	"github.com/lightwebinc/bcommon/keyed"
	"github.com/lightwebinc/bcommon/pushdrop"
	"github.com/lightwebinc/bcommon/record"

	"github.com/kryptokrates/nektar-core/core"
)

// Unified LightBSV `blogs` subscription sync constants.
// Every stream has ONE sole writer: either `self` (same-wallet multi-device stream) or
// `subscription` (1-way `Author -> Subscribers` `blogs`+`borg` stream; N-org reciprocity is symmetric 1-way streams).
const (
	SyncModeSelf         = "self"
	SyncModeSubscription = "subscription"

	LightBSVFeedSchemePrefix = "nektar://blogs/"

	SyncEncBsecretSelf = "bsecret-self-v1"
	SyncEncBorgEpoch   = "borg-epoch-v1"

	// MaxInlineBlogsSyncVaultBytes caps raw capsule bytes carried inline inside a single
	// 256 KiB LightBSV `blb\x01` batch after single-pass encryption + single-pass base64 encoding.
	// 180 KiB raw + ~1 KiB metadata -> ~241 KiB base64 < 256 KiB blogsMaxContent.
	MaxInlineBlogsSyncVaultBytes = 180 << 10

	syncChirpBlobMagic          = "NKSB"
	syncChirpBlobSegmentedMagic = "NKS2"
	maxSyncChirpSegments        = (MaxChirpTotalBytes / keyed.MaxSegment) + 4
)

// FormatLightBSVFeedURI formats a NAT-proof 1-way LightBSV `blogs`+`borg` subscription feed URI:
// `nektar://blogs/<stream>/<authorPub>?group=<borgGroup>`.
func FormatLightBSVFeedURI(stream, authorPub, borgGroup string) string {
	st := NormalizeBlogsStream(stream)
	pub := strings.ToLower(strings.TrimSpace(authorPub))
	grp := strings.TrimSpace(borgGroup)
	if st == "" || pub == "" {
		return ""
	}
	if grp == "" {
		return LightBSVFeedSchemePrefix + st + "/" + pub
	}
	return LightBSVFeedSchemePrefix + st + "/" + pub + "?group=" + grp
}

// ParseLightBSVFeedURI parses `nektar://blogs/<stream>/<authorPub>[?group=<borgGroup>]`.
func ParseLightBSVFeedURI(raw string) (stream, authorPub, borgGroup string, ok bool) {
	s := strings.TrimSpace(raw)
	rest, found := strings.CutPrefix(s, LightBSVFeedSchemePrefix)
	if !found {
		return "", "", "", false
	}
	pathPart, queryPart, _ := strings.Cut(rest, "?")
	st, pub, hasSlash := strings.Cut(pathPart, "/")
	if !hasSlash || CheckBlogsStream(st) != nil {
		return "", "", "", false
	}
	pub = strings.ToLower(strings.TrimSpace(pub))
	if _, _, err := core.ParseStrictCompressedPubKey(pub); err != nil {
		return "", "", "", false
	}
	for kv := range strings.SplitSeq(queryPart, "&") {
		if k, v, eq := strings.Cut(kv, "="); eq && k == "group" {
			borgGroup = strings.TrimSpace(v)
		}
	}
	return st, pub, borgGroup, true
}

// IsLightBSVFeedURI reports whether raw is a valid `nektar://blogs/<stream>/<authorPub>` feed URI.
func IsLightBSVFeedURI(raw string) bool {
	_, _, _, ok := ParseLightBSVFeedURI(raw)
	return ok
}

// Sentinel errors for fail-closed `blogs` completeness and authorization verification.
var (
	ErrBlogsSyncGap          = errors.New("blogs sync: missing batch sequence (possible hub withholding)")
	ErrBlogsSyncChainBreak   = errors.New("blogs sync: prev batch commitment chain break")
	ErrBlogsSyncCompleteness = errors.New("blogs sync: RFC 6962 interval root mismatch")
	ErrBlogsSyncUnauthorized = errors.New("blogs sync: unauthorized producer or group mismatch")
)

// SyncStreamEntry is the canonical encrypted delta descriptor carried inside a LightBSV `blb\x01` line.
// It is NEVER emitted in plaintext on a Hub; it is always sealed inside SyncStreamWireLine.
type SyncStreamEntry struct {
	Version        int      `json:"v"`
	Mode           string   `json:"mode"` // "self" | "one_way" | "reciprocal"
	DeviceID       string   `json:"deviceId"`
	WriterPub      string   `json:"writerPub"`
	Repo           string   `json:"repo"`
	GenesisShardID string   `json:"genesisShardId,omitempty"`
	Branch         string   `json:"branch"`
	BaseCommit     string   `json:"baseCommit,omitempty"`
	HeadCommit     string   `json:"headCommit"`
	BorgGroup      string   `json:"borgGroup,omitempty"`
	BorgEpoch      uint64   `json:"borgEpoch,omitempty"`
	CapsuleSHA256  string   `json:"capsuleSha256"`
	InlineAEADB64  string   `json:"inlineAeadB64,omitempty"`
	ChirpURL       string   `json:"chirpUrl,omitempty"`
	RelayHosts     []string `json:"relayHosts,omitempty"`
	CreatedAt      int64    `json:"createdAt"`
}

// SyncStreamWireLine is the zero-plaintext JSONL wire envelope stored in `BlogsBatch.Content`.
// Hubs only observe an opaque ciphertext, encryption scheme tag, and (for borg) a 16-byte group hash tag.
type SyncStreamWireLine struct {
	Version       int    `json:"v"`
	Enc           string `json:"enc"`
	Nonce         string `json:"n,omitempty"`
	GroupTag      string `json:"gt,omitempty"`
	Epoch         int64  `json:"ep,omitempty"`
	ContentID     string `json:"cid,omitempty"`
	KeyCommitment string `json:"kc,omitempty"`
	Salt          string `json:"s,omitempty"`
	EpochWrap     string `json:"ew,omitempty"`
	CiphertextB64 string `json:"ct"`
}

// SyncGroupTag computes the 16-byte hex hash tag of a borg groupID so Hubs see zero plaintext group names.
func SyncGroupTag(groupID string) string {
	h := sha256.Sum256([]byte("nektar:sync:group:v1:" + strings.TrimSpace(groupID)))
	return hex.EncodeToString(h[:16])
}

func packSyncFrame(metaJSON, rawPayload []byte) ([]byte, error) {
	if len(metaJSON) == 0 || len(metaJSON) > math.MaxUint32 {
		return nil, errors.New("blogs sync: metadata size out of uint32 range")
	}
	frame := make([]byte, 4+len(metaJSON)+len(rawPayload))
	binary.BigEndian.PutUint32(frame[:4], uint32(len(metaJSON))) //nolint:gosec // bounded <= math.MaxUint32 above
	copy(frame[4:], metaJSON)
	copy(frame[4+len(metaJSON):], rawPayload)
	return frame, nil
}

func unpackSyncFrame(frame []byte) (metaJSON, rawPayload []byte, err error) {
	if len(frame) < 4 {
		return nil, nil, errors.New("blogs sync: truncated frame header")
	}
	metaLen := int(binary.BigEndian.Uint32(frame[:4]))
	if metaLen <= 0 || 4+metaLen > len(frame) {
		return nil, nil, errors.New("blogs sync: invalid frame metadata length")
	}
	metaJSON = append([]byte(nil), frame[4:4+metaLen]...)
	if 4+metaLen < len(frame) {
		rawPayload = append([]byte(nil), frame[4+metaLen:]...)
	}
	return metaJSON, rawPayload, nil
}

// SealSyncStreamSelfLine seals entry + optional inline capsule bytes under the owner's BRC-42
// `bsecret self` wallet key so ZERO metadata (not even repo name or commit hash) is plaintext on the Hub.
func SealSyncStreamSelfLine(
	ctx context.Context,
	w sdkwallet.Interface,
	entry SyncStreamEntry,
	inlineCapsule []byte,
) (*SyncStreamWireLine, error) {
	if w == nil {
		return nil, errors.New("blogs sync: wallet required for self seal")
	}
	if len(inlineCapsule) > MaxInlineBlogsSyncVaultBytes {
		return nil, fmt.Errorf("blogs sync: inline capsule %d bytes exceeds %d limit", len(inlineCapsule), MaxInlineBlogsSyncVaultBytes)
	}
	entry.Version = 1
	entry.Mode = SyncModeSelf
	entry.InlineAEADB64 = ""
	if entry.CreatedAt == 0 {
		entry.CreatedAt = time.Now().Unix()
	}
	metaJSON, err := core.CanonicalJSON(entry)
	if err != nil {
		return nil, fmt.Errorf("blogs sync: marshal self entry: %w", err)
	}
	frame, err := packSyncFrame(metaJSON, inlineCapsule)
	if err != nil {
		return nil, err
	}
	defer core.ZeroBytes(frame)

	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	nonceHex := hex.EncodeToString(nonce[:])
	encRes, err := w.Encrypt(ctx, sdkwallet.EncryptArgs{
		EncryptionArgs: sdkwallet.EncryptionArgs{
			ProtocolID:   BsecretSelfProtocol,
			KeyID:        "nektar-sync:" + nonceHex,
			Counterparty: sdkwallet.Counterparty{Type: sdkwallet.CounterpartyTypeSelf},
		},
		Plaintext: frame,
	}, Originator)
	if err != nil {
		return nil, fmt.Errorf("blogs sync: BRC-42 self encrypt: %w", err)
	}
	return &SyncStreamWireLine{
		Version:       1,
		Enc:           SyncEncBsecretSelf,
		Nonce:         nonceHex,
		CiphertextB64: base64.StdEncoding.EncodeToString(encRes.Ciphertext),
	}, nil
}

// OpenSyncStreamSelfLine decrypts a `bsecret-self-v1` wire line with the owner's BRC-100 wallet.
func OpenSyncStreamSelfLine(
	ctx context.Context,
	w sdkwallet.Interface,
	line *SyncStreamWireLine,
) (*SyncStreamEntry, []byte, error) {
	if w == nil || line == nil {
		return nil, nil, errors.New("blogs sync: wallet and wire line required")
	}
	if line.Enc != SyncEncBsecretSelf || strings.TrimSpace(line.Nonce) == "" || line.CiphertextB64 == "" {
		return nil, nil, errors.New("blogs sync: not a bsecret-self-v1 wire line")
	}
	ct, err := base64.StdEncoding.DecodeString(line.CiphertextB64)
	if err != nil {
		return nil, nil, fmt.Errorf("blogs sync: decode self ciphertext: %w", err)
	}
	decRes, err := w.Decrypt(ctx, sdkwallet.DecryptArgs{
		EncryptionArgs: sdkwallet.EncryptionArgs{
			ProtocolID:   BsecretSelfProtocol,
			KeyID:        "nektar-sync:" + strings.TrimSpace(line.Nonce),
			Counterparty: sdkwallet.Counterparty{Type: sdkwallet.CounterpartyTypeSelf},
		},
		Ciphertext: ct,
	}, Originator)
	if err != nil {
		return nil, nil, fmt.Errorf("blogs sync: BRC-42 self decrypt: %w", err)
	}
	defer core.ZeroBytes(decRes.Plaintext)

	return parseUnpackedSyncFrame(decRes.Plaintext, SyncModeSelf)
}

// SealSyncStreamBorgLine seals entry + optional inline shareable capsule bytes under a BRC-369
// borg group epoch symmetric key using single-pass base64 framing (`<= 256 KiB` per `blb\x01` batch).
func SealSyncStreamBorgLine(
	groupID string,
	epoch int64,
	epochSym [32]byte,
	entry SyncStreamEntry,
	inlineCapsule []byte,
) (*SyncStreamWireLine, error) {
	groupID = strings.TrimSpace(groupID)
	if groupID == "" || epoch <= 0 {
		return nil, errors.New("blogs sync: groupID and positive epoch required")
	}
	if len(inlineCapsule) > MaxInlineBlogsSyncVaultBytes {
		return nil, fmt.Errorf("blogs sync: inline capsule %d bytes exceeds %d limit", len(inlineCapsule), MaxInlineBlogsSyncVaultBytes)
	}
	entry.Version = 1
	entry.Mode = SyncModeSubscription
	entry.BorgGroup = groupID
	entry.BorgEpoch = uint64(epoch)
	entry.InlineAEADB64 = ""
	if entry.CreatedAt == 0 {
		entry.CreatedAt = time.Now().Unix()
	}
	metaJSON, err := core.CanonicalJSON(entry)
	if err != nil {
		return nil, fmt.Errorf("blogs sync: marshal borg entry: %w", err)
	}
	frame, err := packSyncFrame(metaJSON, inlineCapsule)
	if err != nil {
		return nil, err
	}
	defer core.ZeroBytes(frame)

	var contentID [32]byte
	if _, err := rand.Read(contentID[:]); err != nil {
		return nil, err
	}
	k, err := keyed.SampleKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("blogs sync: sample BRC-369 key: %w", err)
	}
	defer core.Zero32Array(&k)

	salt, err := keyed.SampleSalt(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("blogs sync: sample salt: %w", err)
	}
	ct, err := keyed.SealSegment(k, salt, frame)
	if err != nil {
		return nil, fmt.Errorf("blogs sync: seal BRC-369 segment: %w", err)
	}
	commit := keyed.Commitment(k)
	wrap, err := keyed.WrapToEpoch(ShardKeyDomain, epochSym, contentID, k, rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("blogs sync: wrap BRC-369 key to epoch: %w", err)
	}
	return &SyncStreamWireLine{
		Version:       1,
		Enc:           SyncEncBorgEpoch,
		GroupTag:      SyncGroupTag(groupID),
		Epoch:         epoch,
		ContentID:     hex.EncodeToString(contentID[:]),
		KeyCommitment: hex.EncodeToString(commit[:]),
		Salt:          hex.EncodeToString(salt[:]),
		EpochWrap:     hex.EncodeToString(wrap),
		CiphertextB64: base64.StdEncoding.EncodeToString(ct),
	}, nil
}

// OpenSyncStreamBorgLine verifies the BRC-369 key commitment, unwraps the content key with epochSym,
// and decrypts a `borg-epoch-v1` wire line (failing closed on revoked/wrong epoch keys or group mismatch).
func OpenSyncStreamBorgLine(
	line *SyncStreamWireLine,
	groupID string,
	epochSym [32]byte,
) (*SyncStreamEntry, []byte, error) {
	if line == nil || line.Enc != SyncEncBorgEpoch {
		return nil, nil, errors.New("blogs sync: not a borg-epoch-v1 wire line")
	}
	groupID = strings.TrimSpace(groupID)
	if groupID == "" || !strings.EqualFold(line.GroupTag, SyncGroupTag(groupID)) {
		return nil, nil, fmt.Errorf("%w: group tag mismatch", ErrBlogsSyncUnauthorized)
	}
	if line.Epoch <= 0 {
		return nil, nil, fmt.Errorf("%w: non-positive epoch %d", ErrBlogsSyncUnauthorized, line.Epoch)
	}
	parts, err := decodeBorgWireParts(line)
	if err != nil {
		return nil, nil, err
	}
	k, err := keyed.UnwrapFromEpoch(ShardKeyDomain, epochSym, parts.cid, parts.wrap, parts.commit)
	if err != nil {
		return nil, nil, fmt.Errorf("blogs sync: BRC-369 unwrap/commitment check failed: %w", err)
	}
	defer core.Zero32Array(&k)

	pt, err := keyed.OpenSegment(k, parts.salt, parts.ct)
	if err != nil {
		return nil, nil, fmt.Errorf("blogs sync: open BRC-369 segment: %w", err)
	}
	defer core.ZeroBytes(pt)

	entry, payload, err := parseUnpackedSyncFrame(pt, "")
	if err != nil {
		return nil, nil, err
	}
	if entry.BorgGroup != groupID || entry.BorgEpoch != uint64(line.Epoch) {
		return nil, nil, fmt.Errorf("%w: inner borg group/epoch mismatch", ErrBlogsSyncUnauthorized)
	}
	return entry, payload, nil
}

type borgWireParts struct {
	cid    [32]byte
	commit [32]byte
	salt   [keyed.SaltLen]byte
	wrap   []byte
	ct     []byte
}

func decodeBorgWireParts(line *SyncStreamWireLine) (borgWireParts, error) {
	var out borgWireParts
	cidBytes, err := hex.DecodeString(line.ContentID)
	if err != nil || len(cidBytes) != 32 {
		return out, errors.New("blogs sync: invalid contentId")
	}
	commitBytes, err := hex.DecodeString(line.KeyCommitment)
	if err != nil || len(commitBytes) != 32 {
		return out, errors.New("blogs sync: invalid keyCommitment")
	}
	saltBytes, err := hex.DecodeString(line.Salt)
	if err != nil || len(saltBytes) != keyed.SaltLen {
		return out, errors.New("blogs sync: invalid salt")
	}
	out.wrap, err = hex.DecodeString(line.EpochWrap)
	if err != nil || len(out.wrap) != keyed.WrappedKeyLen {
		return out, errors.New("blogs sync: invalid epochWrap")
	}
	out.ct, err = base64.StdEncoding.DecodeString(line.CiphertextB64)
	if err != nil || len(out.ct) == 0 {
		return out, errors.New("blogs sync: invalid ciphertext")
	}
	copy(out.cid[:], cidBytes)
	copy(out.commit[:], commitBytes)
	copy(out.salt[:], saltBytes)
	return out, nil
}

func parseUnpackedSyncFrame(pt []byte, expectMode string) (*SyncStreamEntry, []byte, error) {
	metaJSON, payload, err := unpackSyncFrame(pt)
	if err != nil {
		return nil, nil, err
	}
	var entry SyncStreamEntry
	if err := json.Unmarshal(metaJSON, &entry); err != nil {
		return nil, nil, fmt.Errorf("blogs sync: unmarshal entry: %w", err)
	}
	if expectMode != "" && entry.Mode != expectMode {
		return nil, nil, fmt.Errorf("%w: expected mode %q got %q", ErrBlogsSyncUnauthorized, expectMode, entry.Mode)
	}
	if len(payload) == 0 && entry.InlineAEADB64 != "" {
		raw, dErr := base64.StdEncoding.DecodeString(entry.InlineAEADB64)
		if dErr != nil {
			return nil, nil, fmt.Errorf("blogs sync: decode inlineAeadB64: %w", dErr)
		}
		payload = raw
	}
	return &entry, payload, nil
}

// SealChirpBlobForEpoch encrypts a large (>180 KiB) shareable capsule under a BRC-369 borg epoch key
// into a compact binary envelope so Hub `bstore` CHIRP storage holds ZERO plaintext bytes.
//
// Wire formats:
//   - <= 1 MiB (`keyed.MaxSegment`): "NKSB" (4B) || epoch (8B BE) || contentID (32B) || commitment (32B) || salt (4B) || wrap (80B) || single-segment ciphertext.
//   - >  1 MiB: "NKS2" (4B) || epoch (8B BE) || contentID (32B) || commitment (32B) || salt (4B) || wrap (80B) || segSize (4B BE) || segCount (4B BE) || [ctLen (4B BE) || AES-256-GCM(SymmetricKey(k), SegmentIV(salt, i), seg_i)]...
func SealChirpBlobForEpoch(epoch int64, epochSym [32]byte, plaintext []byte) ([]byte, error) {
	if epoch <= 0 || len(plaintext) == 0 {
		return nil, errors.New("blogs sync: positive epoch and non-empty plaintext required for CHIRP seal")
	}
	var contentID [32]byte
	if _, err := rand.Read(contentID[:]); err != nil {
		return nil, err
	}
	k, err := keyed.SampleKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	defer core.Zero32Array(&k)

	salt, err := keyed.SampleSalt(rand.Reader)
	if err != nil {
		return nil, err
	}
	commit := keyed.Commitment(k)
	wrap, err := keyed.WrapToEpoch(ShardKeyDomain, epochSym, contentID, k, rand.Reader)
	if err != nil {
		return nil, err
	}
	hdrLen := 4 + 8 + 32 + 32 + keyed.SaltLen + len(wrap)
	if len(plaintext) <= keyed.MaxSegment {
		ct, sErr := keyed.SealSegment(k, salt, plaintext)
		if sErr != nil {
			return nil, sErr
		}
		out := make([]byte, hdrLen+len(ct))
		copy(out[0:4], syncChirpBlobMagic)
		binary.BigEndian.PutUint64(out[4:12], uint64(epoch))
		copy(out[12:44], contentID[:])
		copy(out[44:76], commit[:])
		copy(out[76:76+keyed.SaltLen], salt[:])
		copy(out[76+keyed.SaltLen:hdrLen], wrap)
		copy(out[hdrLen:], ct)
		return out, nil
	}

	// Multi-segment BRC-369 section 2.3 encryption for volumetric capsules > 1 MiB (e.g. 1M+ token contexts).
	symKey := keyed.SymmetricKey(k)
	defer core.Zero32Array(&symKey)
	blk, err := aes.NewCipher(symKey[:])
	if err != nil {
		return nil, fmt.Errorf("blogs sync: aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, fmt.Errorf("blogs sync: gcm: %w", err)
	}
	const segSize = keyed.MaxSegment
	segCount := (len(plaintext) + segSize - 1) / segSize
	if segCount > maxSyncChirpSegments {
		return nil, fmt.Errorf("blogs sync: CHIRP payload requires %d segments (max %d)", segCount, maxSyncChirpSegments)
	}
	totalLen := hdrLen + 8 + len(plaintext) + segCount*(4+gcm.Overhead())
	out := make([]byte, 0, totalLen)
	hdr := make([]byte, hdrLen+8)
	copy(hdr[0:4], syncChirpBlobSegmentedMagic)
	binary.BigEndian.PutUint64(hdr[4:12], uint64(epoch))
	copy(hdr[12:44], contentID[:])
	copy(hdr[44:76], commit[:])
	copy(hdr[76:76+keyed.SaltLen], salt[:])
	copy(hdr[76+keyed.SaltLen:hdrLen], wrap)
	binary.BigEndian.PutUint32(hdr[hdrLen:hdrLen+4], uint32(segSize))
	binary.BigEndian.PutUint32(hdr[hdrLen+4:hdrLen+8], uint32(segCount))
	out = append(out, hdr...)

	var lenBuf [4]byte
	for i := range segCount {
		start := i * segSize
		end := min(start+segSize, len(plaintext))
		iv := keyed.SegmentIV(salt, uint64(i))
		ct := gcm.Seal(nil, iv[:], plaintext[start:end], nil)
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(ct)))
		out = append(out, lenBuf[:]...)
		out = append(out, ct...)
	}
	return out, nil
}

// OpenChirpBlobWithEpoch decrypts a `NKSB` (single-segment) or `NKS2` (multi-segment BRC-369) binary blob
// fetched from `bstore` CHIRP using epochSym.
func OpenChirpBlobWithEpoch(raw []byte, expectedEpoch int64, epochSym [32]byte) ([]byte, error) {
	hdrLen := 4 + 8 + 32 + 32 + keyed.SaltLen + keyed.WrappedKeyLen
	if len(raw) < hdrLen+16 {
		return nil, errors.New("blogs sync: invalid NKSB encrypted CHIRP blob")
	}
	magic := string(raw[:4])
	if magic != syncChirpBlobMagic && magic != syncChirpBlobSegmentedMagic {
		return nil, errors.New("blogs sync: invalid NKSB encrypted CHIRP blob")
	}
	blobEpoch := binary.BigEndian.Uint64(raw[4:12])
	if expectedEpoch > 0 && blobEpoch != uint64(expectedEpoch) {
		return nil, fmt.Errorf("%w: CHIRP blob epoch %d != expected %d", ErrBlogsSyncUnauthorized, blobEpoch, expectedEpoch)
	}
	var cid, commit [32]byte
	var salt [keyed.SaltLen]byte
	copy(cid[:], raw[12:44])
	copy(commit[:], raw[44:76])
	copy(salt[:], raw[76:76+keyed.SaltLen])
	wrapStart := 76 + keyed.SaltLen
	wrap := raw[wrapStart:hdrLen]

	k, err := keyed.UnwrapFromEpoch(ShardKeyDomain, epochSym, cid, wrap, commit)
	if err != nil {
		return nil, fmt.Errorf("blogs sync: CHIRP BRC-369 unwrap failed: %w", err)
	}
	defer core.Zero32Array(&k)

	if magic == syncChirpBlobMagic {
		return keyed.OpenSegment(k, salt, raw[hdrLen:])
	}

	if len(raw) < hdrLen+8 {
		return nil, errors.New("blogs sync: truncated NKS2 segmented CHIRP header")
	}
	segSize := int(binary.BigEndian.Uint32(raw[hdrLen : hdrLen+4]))
	segCount := int(binary.BigEndian.Uint32(raw[hdrLen+4 : hdrLen+8]))
	if segSize <= 0 || segSize > keyed.MaxSegment || segCount <= 0 || segCount > maxSyncChirpSegments {
		return nil, fmt.Errorf("blogs sync: invalid NKS2 segment parameters (size=%d count=%d)", segSize, segCount)
	}
	symKey := keyed.SymmetricKey(k)
	defer core.Zero32Array(&symKey)
	blk, err := aes.NewCipher(symKey[:])
	if err != nil {
		return nil, fmt.Errorf("blogs sync: aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, fmt.Errorf("blogs sync: gcm: %w", err)
	}

	pos := hdrLen + 8
	plain := make([]byte, 0, min(len(raw)-pos, segCount*segSize))
	for i := range segCount {
		if pos+4 > len(raw) {
			return nil, fmt.Errorf("blogs sync: truncated NKS2 segment %d length", i)
		}
		ctLen := int(binary.BigEndian.Uint32(raw[pos : pos+4]))
		pos += 4
		if ctLen <= gcm.Overhead() || ctLen > segSize+gcm.Overhead() || pos+ctLen > len(raw) {
			return nil, fmt.Errorf("blogs sync: invalid NKS2 segment %d length %d", i, ctLen)
		}
		iv := keyed.SegmentIV(salt, uint64(i))
		pt, oErr := gcm.Open(nil, iv[:], raw[pos:pos+ctLen], nil)
		if oErr != nil {
			return nil, fmt.Errorf("blogs sync: decrypt NKS2 segment %d failed: %w", i, oErr)
		}
		plain = append(plain, pt...)
		pos += ctLen
	}
	if pos != len(raw) {
		return nil, errors.New("blogs sync: trailing bytes after NKS2 segments")
	}
	return plain, nil
}

// VerifiedBlogsBatch holds a cryptographically validated `blb\x01` carrier batch read from `ls_log`.
type VerifiedBlogsBatch struct {
	Seq        uint64
	Prev       [32]byte
	Commitment [32]byte
	TxID       string
	Batch      *BlogsBatch
	Lines      []*SyncStreamWireLine
	SourceHost string
}

// VerifiedBlogsAnchor holds a cryptographically validated `bla\x01` interval anchor read from `ls_log`.
type VerifiedBlogsAnchor struct {
	Interval   uint64
	Prev       [32]byte
	First      uint64
	Count      uint64
	Root       [32]byte
	TxID       string
	Mined      bool
	Anchor     *BlogsAnchor
	SourceHost string
}

// BlogsSyncFetchReport summarizes a multi-host `ls_log` sync pull, including any Hub withholding repairs.
type BlogsSyncFetchReport struct {
	Batches          []*VerifiedBlogsBatch
	RepairedSeqs     []uint64
	WithholdingHosts []string
}

func blogsBatchClassify(payload []byte) (bool, error) {
	if !record.Claims(payload, BlogsMagicBatch) {
		return false, nil
	}
	_, err := DecodeBlogsBatch(payload)
	return true, err
}

// DecodeBlogsBatchCarrierTx decodes and signature-verifies a `blb\x01` LightBSV `blogs` carrier tx.
func DecodeBlogsBatchCarrierTx(
	tx *transaction.Transaction,
	expectedStream, expectedProducerHex string,
) (*VerifiedBlogsBatch, error) {
	if tx == nil {
		return nil, errors.New("blogs batch verify: nil tx")
	}
	out, err := carrier.Decode(tx, blogsBatchClassify)
	if err != nil {
		return nil, fmt.Errorf("blogs batch verify: decode carrier: %w", err)
	}
	batch, err := DecodeBlogsBatch(out.Payload)
	if err != nil {
		return nil, fmt.Errorf("blogs batch verify: decode batch: %w", err)
	}
	if expectedStream != "" && batch.Stream != expectedStream {
		return nil, fmt.Errorf("%w: batch stream %q != %q", ErrBlogsSyncUnauthorized, batch.Stream, expectedStream)
	}
	gotProdHex := strings.ToLower(hex.EncodeToString(batch.Producer))
	if expectedProducerHex != "" && gotProdHex != strings.ToLower(strings.TrimSpace(expectedProducerHex)) {
		return nil, fmt.Errorf("%w: batch producer %s != %s", ErrBlogsSyncUnauthorized, gotProdHex, expectedProducerHex)
	}
	if err := out.Validate(BlogsCarrierParams, batch.Producer); err != nil {
		return nil, fmt.Errorf("%w: carrier signature validation failed: %w", ErrBlogsSyncUnauthorized, err)
	}
	lines := parseSyncWireLines(batch.Content)
	return &VerifiedBlogsBatch{
		Seq:        batch.Seq,
		Prev:       batch.Prev,
		Commitment: carrier.Commitment(tx),
		TxID:       tx.TxID().String(),
		Batch:      batch,
		Lines:      lines,
	}, nil
}

func parseSyncWireLines(content []byte) []*SyncStreamWireLine {
	var out []*SyncStreamWireLine
	for rawLine := range bytes.SplitSeq(content, []byte{'\n'}) {
		trimmed := bytes.TrimSpace(rawLine)
		if len(trimmed) == 0 {
			continue
		}
		var wl SyncStreamWireLine
		if err := json.Unmarshal(trimmed, &wl); err == nil && wl.Version == 1 && (wl.Enc == SyncEncBsecretSelf || wl.Enc == SyncEncBorgEpoch) && wl.CiphertextB64 != "" {
			out = append(out, &wl)
		}
	}
	return out
}

// DecodeBlogsAnchorTokenTx decodes and cryptographically verifies a `bla\x01` interval anchor PushDrop token tx.
func DecodeBlogsAnchorTokenTx(
	ctx context.Context,
	tx *transaction.Transaction,
	tracker chaintracker.ChainTracker,
	expectedStream, expectedProducerHex string,
) (*VerifiedBlogsAnchor, error) {
	if tx == nil {
		return nil, errors.New("blogs anchor verify: nil tx")
	}
	var expectedProdHex string
	if expectedProducerHex != "" {
		expectedProdHex = strings.ToLower(strings.TrimSpace(expectedProducerHex))
	}
	for _, out := range tx.Outputs {
		if out == nil || out.LockingScript == nil {
			continue
		}
		d, err := pushdrop.DecodeTagged(out.LockingScript, BlogsTagAnchor, 2)
		if err != nil {
			continue
		}
		if !d.VerifySignature() {
			return nil, fmt.Errorf("%w: anchor PushDrop signature invalid", ErrBlogsSyncUnauthorized)
		}
		anc, err := DecodeBlogsAnchor(d.Fields[1])
		if err != nil {
			return nil, fmt.Errorf("blogs anchor verify: decode anchor CBOR: %w", err)
		}
		if expectedStream != "" && anc.Stream != expectedStream {
			return nil, fmt.Errorf("%w: anchor stream %q != %q", ErrBlogsSyncUnauthorized, anc.Stream, expectedStream)
		}
		gotProdHex := strings.ToLower(hex.EncodeToString(anc.Producer))
		if expectedProdHex != "" && gotProdHex != expectedProdHex {
			return nil, fmt.Errorf("%w: anchor producer %s != %s", ErrBlogsSyncUnauthorized, gotProdHex, expectedProdHex)
		}
		prodPub, err := guard.ParsePubKey(anc.Producer)
		if err != nil {
			return nil, err
		}
		expLockKey, err := BlogsAnchorDerivation.ExpectedLockingKey(prodPub)
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(expLockKey.Compressed(), d.LockingKey.Compressed()) {
			return nil, fmt.Errorf("%w: anchor locking key mismatch", ErrBlogsSyncUnauthorized)
		}
		minedOK := tx.MerklePath != nil
		if tracker != nil {
			isMined, mErr := chaintoken.MinedCheck(ctx, tx, tracker)
			if mErr != nil || !isMined {
				return nil, fmt.Errorf("blogs anchor verify: SPV MinedCheck failed (mined=%v): %w", isMined, mErr)
			}
			minedOK = isMined
		}
		return &VerifiedBlogsAnchor{
			Interval: anc.Interval,
			Prev:     anc.Prev,
			First:    anc.First,
			Count:    anc.Count,
			Root:     anc.Root,
			TxID:     tx.TxID().String(),
			Mined:    minedOK,
			Anchor:   anc,
		}, nil
	}
	return nil, errors.New("blogs anchor verify: no valid bla\\x01 PushDrop output in transaction")
}

type lsLogOutputListResp struct {
	Type    string `json:"type"`
	Outputs []struct {
		Beef        []byte `json:"beef"`
		OutputIndex uint32 `json:"outputIndex"`
	} `json:"outputs"`
}

func queryLsLogRawOutputs(ctx context.Context, hc *http.Client, hostURL string, query map[string]any) ([][]byte, error) {
	if hc == nil {
		hc = &http.Client{Timeout: 8 * time.Second}
	}
	body, err := json.Marshal(map[string]any{
		"service": BlogsLookupService,
		"query":   query,
	})
	if err != nil {
		return nil, err
	}
	endpoint := strings.TrimRight(strings.TrimSpace(hostURL), "/") + "/lookup"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ls_log %s HTTP %d", hostURL, resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, err
	}
	var parsed lsLogOutputListResp
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, fmt.Errorf("ls_log %s decode response: %w", hostURL, err)
	}
	beefs := make([][]byte, 0, len(parsed.Outputs))
	for _, o := range parsed.Outputs {
		if len(o.Beef) > 0 {
			beefs = append(beefs, o.Beef)
		}
	}
	return beefs, nil
}

// QueryBlogsBatchFromHost fetches and cryptographically verifies a single `blb\x01` batch `(stream, producer, seq)`
// from one LightBSV Hub's free 0-sat `POST /lookup` (`ls_log`) endpoint.
func QueryBlogsBatchFromHost(
	ctx context.Context,
	hc *http.Client,
	hostURL, stream, producerHex string,
	seq uint64,
) (*VerifiedBlogsBatch, bool, error) {
	beefs, err := queryLsLogRawOutputs(ctx, hc, hostURL, map[string]any{
		"stream":   stream,
		"producer": strings.ToLower(strings.TrimSpace(producerHex)),
		"seq":      seq,
	})
	if err != nil {
		return nil, false, err
	}
	for _, beef := range beefs {
		_, tx, _, pErr := guard.ParseBEEF(beef, guard.DefaultBound)
		if pErr != nil || tx == nil {
			continue
		}
		vb, vErr := DecodeBlogsBatchCarrierTx(tx, stream, producerHex)
		if vErr != nil || vb.Seq != seq {
			continue
		}
		vb.SourceHost = hostURL
		return vb, true, nil
	}
	return nil, false, nil
}

// BlogsSyncReadOpts parameterizes multi-host `ls_log` sync queries and RFC-6962 completeness checks.
type BlogsSyncReadOpts struct {
	HTTPClient   *http.Client
	Tracker      chaintracker.ChainTracker
	Hosts        []string
	Stream       string
	ProducerHex  string
	AfterSeq     uint64
	ExpectedPrev [32]byte
	MaxBatches   int
}

// QueryBlogsAnchorFromHost fetches and cryptographically verifies a `bla\x01` interval anchor `(stream, producer, interval)`
// from one LightBSV Hub's free 0-sat `POST /lookup` (`ls_log`) endpoint.
func QueryBlogsAnchorFromHost(
	ctx context.Context,
	opts BlogsSyncReadOpts,
	hostURL string,
	interval uint64,
) (*VerifiedBlogsAnchor, bool, error) {
	beefs, err := queryLsLogRawOutputs(ctx, opts.HTTPClient, hostURL, map[string]any{
		"stream":   opts.Stream,
		"producer": strings.ToLower(strings.TrimSpace(opts.ProducerHex)),
		"interval": interval,
	})
	if err != nil {
		return nil, false, err
	}
	for _, beef := range beefs {
		_, tx, _, pErr := guard.ParseBEEF(beef, guard.DefaultBound)
		if pErr != nil || tx == nil {
			continue
		}
		va, vErr := DecodeBlogsAnchorTokenTx(ctx, tx, opts.Tracker, opts.Stream, opts.ProducerHex)
		if vErr != nil || va.Interval != interval {
			continue
		}
		va.SourceHost = hostURL
		return va, true, nil
	}
	return nil, false, nil
}

// FetchBlogsSyncBatchesMultiHost pulls contiguous batches (`seq = afterSeq+1..`) across all active Hubs at 0 sats,
// enforces strict `Prev` hash-chain continuity, detects per-Hub withholding (automatically repairing from sibling Hubs),
// and fails closed with ErrBlogsSyncGap if a higher sequence exists across a missing hole!
func FetchBlogsSyncBatchesMultiHost(
	ctx context.Context,
	opts BlogsSyncReadOpts,
) (*BlogsSyncFetchReport, error) {
	if len(opts.Hosts) == 0 {
		return &BlogsSyncFetchReport{}, nil
	}
	maxBatches := opts.MaxBatches
	if maxBatches <= 0 {
		maxBatches = 128
	}
	rep := &BlogsSyncFetchReport{}
	withholdingSet := map[string]bool{}
	prevCommit := opts.ExpectedPrev

	for step := range maxBatches {
		seq := opts.AfterSeq + uint64(step) + 1
		batch, missedHosts := queryBatchAcrossHosts(ctx, opts.HTTPClient, opts.Hosts, opts.Stream, opts.ProducerHex, seq)
		if batch == nil {
			// Probe one step ahead (seq+1) to detect a withholding hole on all hosts!
			if ahead, _ := queryBatchAcrossHosts(ctx, opts.HTTPClient, opts.Hosts, opts.Stream, opts.ProducerHex, seq+1); ahead != nil {
				return rep, fmt.Errorf("%w: seq %d missing while seq %d exists", ErrBlogsSyncGap, seq, seq+1)
			}
			break
		}
		if len(missedHosts) > 0 {
			rep.RepairedSeqs = append(rep.RepairedSeqs, seq)
			for _, mh := range missedHosts {
				if !withholdingSet[mh] {
					withholdingSet[mh] = true
					rep.WithholdingHosts = append(rep.WithholdingHosts, mh)
				}
			}
		}
		if err := checkBatchChainLink(batch, seq, opts.AfterSeq, prevCommit); err != nil {
			return rep, err
		}
		prevCommit = batch.Commitment
		rep.Batches = append(rep.Batches, batch)
	}
	return rep, nil
}

func queryBatchAcrossHosts(
	ctx context.Context,
	hc *http.Client,
	hosts []string,
	stream, producerHex string,
	seq uint64,
) (found *VerifiedBlogsBatch, missedHosts []string) {
	for _, h := range hosts {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		vb, ok, err := QueryBlogsBatchFromHost(ctx, hc, h, stream, producerHex, seq)
		if err == nil && ok && vb != nil {
			return vb, missedHosts
		}
		missedHosts = append(missedHosts, h)
	}
	return nil, missedHosts
}

func checkBatchChainLink(batch *VerifiedBlogsBatch, seq, afterSeq uint64, prevCommit [32]byte) error {
	if seq == 1 {
		if batch.Prev != ([32]byte{}) {
			return fmt.Errorf("%w: seq 1 must have zero prev", ErrBlogsSyncChainBreak)
		}
		return nil
	}
	if prevCommit != ([32]byte{}) && batch.Prev != prevCommit {
		return fmt.Errorf("%w: seq %d prev=%x expected=%x", ErrBlogsSyncChainBreak, seq, batch.Prev[:8], prevCommit[:8])
	}
	if afterSeq == 0 && batch.Prev == ([32]byte{}) {
		return fmt.Errorf("%w: seq %d has empty prev", ErrBlogsSyncChainBreak, seq)
	}
	return nil
}

// VerifyBlogsIntervalCompleteness fetches the mined `bla\x01` anchor for `interval`, verifies every
// batch `[anchor.First .. anchor.First+anchor.Count-1]` is present (repairing missing batches from
// sibling hosts when possible), and cryptographically checks `BlogsIntervalRoot(commits) == anchor.Root`.
func VerifyBlogsIntervalCompleteness(
	ctx context.Context,
	opts BlogsSyncReadOpts,
	interval uint64,
	known []*VerifiedBlogsBatch,
) (*VerifiedBlogsAnchor, []*VerifiedBlogsBatch, error) {
	var anchor *VerifiedBlogsAnchor
	for _, h := range opts.Hosts {
		a, ok, err := QueryBlogsAnchorFromHost(ctx, opts, h, interval)
		if err == nil && ok && a != nil {
			anchor = a
			break
		}
	}
	if anchor == nil {
		return nil, nil, fmt.Errorf("%w: interval %d anchor unavailable", ErrBlogsSyncCompleteness, interval)
	}
	bySeq := make(map[uint64]*VerifiedBlogsBatch, len(known))
	for _, b := range known {
		if b != nil {
			bySeq[b.Seq] = b
		}
	}
	ordered := make([]*VerifiedBlogsBatch, 0, anchor.Count)
	commits := make([][32]byte, 0, anchor.Count)
	for i := range anchor.Count {
		seq := anchor.First + i
		b := bySeq[seq]
		if b == nil {
			b, _ = queryBatchAcrossHosts(ctx, opts.HTTPClient, opts.Hosts, opts.Stream, opts.ProducerHex, seq)
		}
		if b == nil {
			return anchor, ordered, fmt.Errorf("%w: interval %d missing seq %d", ErrBlogsSyncGap, interval, seq)
		}
		ordered = append(ordered, b)
		commits = append(commits, b.Commitment)
	}
	gotRoot := BlogsIntervalRoot(commits)
	if gotRoot != anchor.Root {
		return anchor, ordered, fmt.Errorf("%w: interval %d computed root %x != anchor root %x", ErrBlogsSyncCompleteness, interval, gotRoot[:8], anchor.Root[:8])
	}
	for i, b := range ordered {
		seq := anchor.First + uint64(i)
		path, err := ProveBlogsBatch(anchor.Anchor, commits, seq)
		if err != nil || !VerifyBlogsBatch(anchor.Anchor, b.Commitment, seq, path) {
			return anchor, ordered, fmt.Errorf("%w: RFC 6962 inclusion proof failed for seq %d", ErrBlogsSyncCompleteness, seq)
		}
	}
	return anchor, ordered, nil
}
