package bstack

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/lightwebinc/bcommon/groupseal"
	"github.com/lightwebinc/bcommon/keyed"
	"github.com/lightwebinc/bcommon/principal"
	"github.com/lightwebinc/borg/borgrec"

	"github.com/kryptokrates/nektar-core/core"
)

const (
	// PrincipalGridTurnBlocks is LightBSV's canonical 36-block (~6-hour) sealed unit index commit cadence.
	PrincipalGridTurnBlocks uint32 = 36
	// MaxAttributionRoyaltyBps caps origin creator royalty splits at 50% (5,000 bps).
	MaxAttributionRoyaltyBps uint64 = 5_000
	groupsealAADPrefix              = "nektar:groupseal:bstore:v1:"
)

// SealKeyedSegmentBRC369 encrypts a `bstore` content segment under a fresh BRC-369 scalar `k`
// (`bcommon/keyed`), returning `(contentKey32, commitment64Hex, sealedBytes)`.
func SealKeyedSegmentBRC369(plaintext []byte) (contentKey [32]byte, commitmentHex string, sealed []byte, err error) {
	k, err := keyed.SampleKey(rand.Reader)
	if err != nil {
		return contentKey, "", nil, err
	}
	var iv [keyed.IVLen]byte
	if _, err := io.ReadFull(rand.Reader, iv[:]); err != nil {
		return contentKey, "", nil, err
	}
	sym := keyed.SymmetricKey(k)
	ct, err := keyed.SymmetricSeal(sym[:], iv, plaintext)
	if err != nil {
		return contentKey, "", nil, err
	}
	cm := keyed.Commitment(k)
	return k, hex.EncodeToString(cm[:]), ct, nil
}

// OpenAndVerifyKeyedSegmentBRC369 verifies an unwrapped 32-byte scalar against its published 64-hex
// BRC-369 commitment via `bcommon/keyed.CheckOpened` BEFORE decrypting `sealed`, catching fraudulent
// seller key wraps deterministically offline (`keyed.ErrCommitment`).
func OpenAndVerifyKeyedSegmentBRC369(rawKey []byte, commitmentHex string, sealed []byte) ([]byte, error) {
	cmBytes, err := hex.DecodeString(strings.ToLower(strings.TrimSpace(commitmentHex)))
	if err != nil || len(cmBytes) != 32 {
		return nil, errors.New("bstack keyed: invalid 64-hex BRC-369 key commitment")
	}
	var cm [32]byte
	copy(cm[:], cmBytes)
	k, err := keyed.CheckOpened(rawKey, cm)
	if err != nil {
		return nil, err
	}
	sym := keyed.SymmetricKey(k)
	return keyed.SymmetricOpen(sym[:], sealed)
}

// AttributionSplitShare represents one BRC-29 output share in a multi-hop `arXiv:2506.13246v1` §16 resale.
type AttributionSplitShare struct {
	RecipientPubHex string `json:"recipientPubHex"`
	Role            string `json:"role"` // "curator" | "origin"
	Satoshis        uint64 `json:"satoshis"`
}

// ComputeAttributionSplitShares computes deterministic multi-output BRC-29 payment shares between
// the selling curator (`curatorPubHex`) and distinct upstream `originSignerPubs` (excluding curator).
func ComputeAttributionSplitShares(
	totalSats uint64,
	curatorPubHex string,
	originSignerPubs []string,
	originRoyaltyBps uint64,
) ([]AttributionSplitShare, error) {
	if totalSats == 0 {
		return nil, errors.New("bstack: totalSats must be > 0")
	}
	curator := strings.ToLower(strings.TrimSpace(curatorPubHex))
	if _, _, err := core.ParseStrictCompressedPubKey(curator); err != nil {
		return nil, fmt.Errorf("bstack: invalid curator pubkey: %w", err)
	}
	if originRoyaltyBps > MaxAttributionRoyaltyBps {
		originRoyaltyBps = MaxAttributionRoyaltyBps
	}
	var distinctOrigins []string
	seen := map[string]bool{curator: true}
	for _, rawOp := range originSignerPubs {
		op := strings.ToLower(strings.TrimSpace(rawOp))
		if op == "" || seen[op] {
			continue
		}
		if _, _, err := core.ParseStrictCompressedPubKey(op); err == nil {
			seen[op] = true
			distinctOrigins = append(distinctOrigins, op)
		}
	}
	if len(distinctOrigins) == 0 || originRoyaltyBps == 0 {
		return []AttributionSplitShare{{RecipientPubHex: curator, Role: "curator", Satoshis: totalSats}}, nil
	}
	royaltyPool := (totalSats * originRoyaltyBps) / 10_000
	perOrigin := royaltyPool / uint64(len(distinctOrigins))
	if perOrigin == 0 {
		return []AttributionSplitShare{{RecipientPubHex: curator, Role: "curator", Satoshis: totalSats}}, nil
	}
	curatorSats := totalSats - perOrigin*uint64(len(distinctOrigins))
	out := make([]AttributionSplitShare, 0, 1+len(distinctOrigins))
	if curatorSats > 0 {
		out = append(out, AttributionSplitShare{RecipientPubHex: curator, Role: "curator", Satoshis: curatorSats})
	}
	for _, op := range distinctOrigins {
		out = append(out, AttributionSplitShare{RecipientPubHex: op, Role: "origin", Satoshis: perOrigin})
	}
	return out, nil
}

// SealBorgEpochContentKey wraps a 32-byte BRC-369 content key `contentKey` to a `borg` v2 group's
// epoch receiving public key `receivingPub` as an 80-byte `bcommon/groupseal` (`groupseal.KeyWrapLen`)
// envelope, returning `(wrap80, commitment64Hex)`.
// Advancing `ctx.Epoch` to `Epoch + 1` rotates `receivingPub` in O(1) and excludes revoked subscribers.
func SealBorgEpochContentKey(
	receivingPub *ec.PublicKey,
	ctx groupseal.Context,
	segmentID string,
	contentKey [32]byte,
) (wrap80 []byte, commitmentHex string, err error) {
	if err := keyed.CheckScalar(contentKey); err != nil {
		return nil, "", err
	}
	if err := borgrec.CheckHall(ctx.Hall); err != nil {
		ctx.Hall = NormalizeBorgHall(ctx.Hall)
	}
	aad := []byte(groupsealAADPrefix + strings.TrimSpace(segmentID))
	wrap, err := groupseal.Seal(rand.Reader, receivingPub, ctx, aad, contentKey[:])
	if err != nil {
		return nil, "", err
	}
	cm := keyed.Commitment(contentKey)
	return wrap, hex.EncodeToString(cm[:]), nil
}

// OpenAndVerifyBorgEpochContentKey opens an 80-byte `bcommon/groupseal` epoch wrap with the group
// epoch receiving private key `receivingPriv` AND verifies the opened scalar against `commitmentHex`
// via `bcommon/keyed.CheckOpened` offline before returning it.
func OpenAndVerifyBorgEpochContentKey(
	receivingPriv *ec.PrivateKey,
	ctx groupseal.Context,
	segmentID string,
	wrap80 []byte,
	commitmentHex string,
) ([32]byte, error) {
	var zero [32]byte
	if err := borgrec.CheckHall(ctx.Hall); err != nil {
		ctx.Hall = NormalizeBorgHall(ctx.Hall)
	}
	cmRaw, err := hex.DecodeString(strings.ToLower(strings.TrimSpace(commitmentHex)))
	if err != nil || len(cmRaw) != 32 {
		return zero, errors.New("bstack groupseal: invalid 64-hex BRC-369 key commitment")
	}
	var cm [32]byte
	copy(cm[:], cmRaw)
	aad := []byte(groupsealAADPrefix + strings.TrimSpace(segmentID))
	plain, err := groupseal.Open(receivingPriv, ctx, aad, wrap80)
	if err != nil {
		return zero, err
	}
	defer core.ZeroBytes(plain)
	return keyed.CheckOpened(plain, cm)
}

// PrincipalGridTurnIndex returns the canonical 36-block LightBSV `bcommon/principal` grid-turn window index.
func PrincipalGridTurnIndex(blockHeight uint32) uint32 {
	return blockHeight / PrincipalGridTurnBlocks
}

// DerivePrincipalHall derives the deterministic `"org_<10letters>"` Borg v2 hall from any BRC-100 wallet
// via upstream `bcommon/principal.Hall`.
func DerivePrincipalHall(ctx context.Context, w principal.HMACer, name string) (string, error) {
	clean := sanitizePrincipalSegment(name)
	return principal.Hall(ctx, w, Originator, clean)
}

// EnsureBorgPrincipal initializes or loads an org-of-one `bcommon/principal.Principal` under `homeDir`.
func EnsureBorgPrincipal(ctx context.Context, w principal.HMACer, homeDir, name string) (*principal.Principal, error) {
	return principal.Ensure(ctx, principal.Options{
		Wallet:     w,
		Originator: Originator,
		Name:       sanitizePrincipalSegment(name),
		Home:       homeDir,
	})
}

// FormatBorgPrincipalPairingCode encodes `<hall> <txid>:<vout>` using upstream `bcommon/principal.Code`.
func FormatBorgPrincipalPairingCode(hall string, origin principal.Origin) string {
	return principal.Code(NormalizeBorgHall(hall), origin)
}

// ParseBorgPrincipalPairingCode parses a `<hall> <txid>:<vout>` device pairing code via `bcommon/principal.ParseCode`.
func ParseBorgPrincipalPairingCode(code string) (string, principal.Origin, error) {
	hall, orig, err := principal.ParseCode(strings.TrimSpace(code))
	if err != nil {
		return "", principal.Origin{}, err
	}
	if err := borgrec.CheckHall(hall); err != nil {
		return "", principal.Origin{}, fmt.Errorf("principal: invalid hall %q: %w", hall, err)
	}
	return hall, orig, nil
}

// PairBorgPrincipalHome stores a `<hall> <origin>` pairing code in `homeDir` via `bcommon/principal.Pair`.
func PairBorgPrincipalHome(homeDir, name, code string) error {
	return principal.Pair(homeDir, sanitizePrincipalSegment(name), strings.TrimSpace(code))
}

func sanitizePrincipalSegment(name string) string {
	s := strings.ToLower(strings.TrimSpace(name))
	if s == "" {
		return principal.DefaultName
	}
	var b strings.Builder
	for i := 0; i < len(s) && b.Len() < 32; i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			b.WriteByte(c)
		}
	}
	out := strings.Trim(b.String(), "-_")
	if out == "" || principal.CheckName(out) != nil {
		return principal.DefaultName
	}
	return out
}
