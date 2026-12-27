package bstack

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/transaction/chaintracker"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/hostset"
	"github.com/lightwebinc/bcommon/principal"
	"github.com/lightwebinc/borg/borgrec"
	"github.com/lightwebinc/borg/enforce"
	"github.com/lightwebinc/borg/hostclient"
	"github.com/lightwebinc/borg/reader"

	"github.com/kryptokrates/nektar-core/core"
)

// ErrBorgOnChainRequired is returned on live networks (testnet/main) when a caller attempts
// local-only unverified BorgGroup membership mutations or accesses a group without a bound
// on-chain Lightweb borg/enforce.Enforcer (Frozen Borg v2).
var ErrBorgOnChainRequired = errors.New("borg: live networks require on-chain borg hall binding via BindBorgHall (local-only BorgGroup mutations disabled)")

// BorgHallBinding configures an on-chain Lightweb Borg v2 `[hall, origin]` organization for a shared Memory group.
type BorgHallBinding struct {
	Hall       string
	OriginHex  string // 72-hex 36-byte Borg v2 origin outpoint (optional fallback derives deterministic origin from OrgPubHex)
	OrgPubHex  string
	Hosts      []string
	Headers    chaintracker.ChainTracker
	Spends     reader.Spends
	Wallet     sdkwallet.Interface
	Originator string
	HTTPClient *http.Client
	Freshness  time.Duration
	Strict     bool
}

type borgHeadersAdapter struct {
	chaintracker.ChainTracker
}

type hashAtTracker interface {
	HashAt(ctx context.Context, height uint32) (chainhash.Hash, error)
}

func (a borgHeadersAdapter) HashAt(ctx context.Context, height uint32) (chainhash.Hash, error) {
	if h, ok := a.ChainTracker.(hashAtTracker); ok {
		return h.HashAt(ctx, height)
	}
	return chainhash.Hash{}, errors.New("borg: ChainTracker does not implement reader.Headers.HashAt")
}

func asBorgHeaders(ct chaintracker.ChainTracker) reader.Headers {
	if h, ok := ct.(reader.Headers); ok {
		return h
	}
	return borgHeadersAdapter{ChainTracker: ct}
}

func parseExplicitBorgOriginV2(cleanOrigin string) ([borgrec.OriginLen]byte, error) {
	var origin [borgrec.OriginLen]byte
	if strings.Contains(cleanOrigin, " ") {
		if _, pOrig, pErr := principal.ParseCode(cleanOrigin); pErr == nil {
			return pOrig, nil
		}
	}
	if pOrig, pErr := principal.ParseOrigin(cleanOrigin); pErr == nil {
		return pOrig, nil
	}
	raw, err := hex.DecodeString(strings.ToLower(cleanOrigin))
	if err != nil || len(raw) != borgrec.OriginLen {
		return origin, fmt.Errorf("borg: originHex must be %d hex chars (%d bytes) or <txid>:<vout>", borgrec.OriginLen*2, borgrec.OriginLen)
	}
	copy(origin[:], raw)
	return origin, nil
}

// ResolveBorgOriginV2 parses a 72-hex 36-byte Borg v2 origin outpoint or derives a deterministic
// 36-byte origin identifier from a canonical 33-byte compressed identity public key.
func ResolveBorgOriginV2(originHex, orgPubHex string) ([borgrec.OriginLen]byte, error) {
	var origin [borgrec.OriginLen]byte
	if cleanOrigin := strings.TrimSpace(originHex); cleanOrigin != "" {
		return parseExplicitBorgOriginV2(cleanOrigin)
	}
	_, orgBytes, err := core.ParseStrictCompressedPubKey(orgPubHex)
	if err != nil {
		return origin, fmt.Errorf("borg: invalid org pubkey: %w", err)
	}
	if err := borgrec.CheckIdentity(orgBytes); err != nil {
		return origin, fmt.Errorf("borg: org identity check: %w", err)
	}
	sum := sha256.Sum256(append([]byte("nektar:borg:v2-origin:"), orgBytes...))
	copy(origin[:32], sum[:])
	return origin, nil
}

// SetRequireOnChainBorg toggles fail-closed on-chain borg/enforce enforcement (enabled on testnet/main).
func (r *GroupRegistry) SetRequireOnChainBorg(require bool) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.requireOnChain = require
	r.mu.Unlock()
}

// RequireOnChainBorg reports whether local-only BorgGroup fallbacks are refused.
func (r *GroupRegistry) RequireOnChainBorg() bool {
	if r == nil {
		return false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.requireOnChain
}

// BindBorgHall validates `[hall, origin]` via stock `borg v0.17.0` (`borg/borgrec`), constructs a
// rollback-guarded `borg/reader.Reader` (`reader.NewMemMemory`) and `borg/enforce.Enforcer`, and binds it to groupID.
func (r *GroupRegistry) BindBorgHall(groupID string, b BorgHallBinding) (*enforce.Enforcer, error) {
	if r == nil {
		return nil, errors.New("borg: nil GroupRegistry")
	}
	if err := borgrec.CheckHall(b.Hall); err != nil {
		return nil, fmt.Errorf("borg: invalid hall %q: %w", b.Hall, err)
	}
	origin, err := ResolveBorgOriginV2(b.OriginHex, b.OrgPubHex)
	if err != nil {
		return nil, err
	}
	if b.Headers == nil {
		return nil, errors.New("borg: ChainTracker headers required for on-chain verification")
	}
	orig := b.Originator
	if orig == "" {
		orig = Originator
	}
	var hosts []reader.Host
	if len(b.Hosts) > 0 {
		hs := &hostset.Client{HTTP: b.HTTPClient, Timeout: 10 * time.Second}
		hList, hErr := hostclient.Hosts(b.Hall, b.Hosts, hostclient.Options{HTTP: hs, Min: 1})
		if hErr != nil {
			return nil, fmt.Errorf("borg: configure hosts: %w", hErr)
		}
		hosts = hList
	}
	rc := &reader.Reader{
		Hosts:   hosts,
		Spends:  b.Spends,
		Headers: asBorgHeaders(b.Headers),
		Memory:  reader.NewMemMemory(),
	}
	enf := &enforce.Enforcer{
		Reader:     rc,
		Hall:       b.Hall,
		Origin:     origin,
		Strict:     b.Strict,
		Wallet:     b.Wallet,
		Originator: orig,
	}
	r.AttachBorgEnforcer(groupID, enf)
	return enf, nil
}

// CheckBorgPermission checks that an attached Borg v2 enforcer for groupID permits subject/permission.
func (r *GroupRegistry) CheckBorgPermission(ctx context.Context, groupID, pubHex, permission string) (*enforce.Verdict, error) {
	r.mu.RLock()
	enf := r.enforcers[groupID]
	reqOnChain := r.requireOnChain
	r.mu.RUnlock()
	if enf == nil {
		if reqOnChain {
			return nil, ErrBorgOnChainRequired
		}
		return nil, nil
	}
	_, pubBytes, err := core.ParseStrictCompressedPubKey(pubHex)
	if err != nil {
		return nil, fmt.Errorf("borg enforce: invalid subject pubkey: %w", err)
	}
	if permission == "" {
		permission = "read"
	}
	return r.EpochGuard().CheckPermissionGuarded(ctx, groupID, pubHex, permission, func(liveCtx context.Context) (*enforce.Verdict, error) {
		verdict, err := enf.Allow(liveCtx, pubBytes, permission)
		if err != nil {
			return verdict, fmt.Errorf("borg enforce %q: %w", groupID, err)
		}
		return verdict, nil
	})
}
