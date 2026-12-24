package bstack

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/bsv-blockchain/go-sdk/transaction/chaintracker"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/borg/borgrec"
	"github.com/lightwebinc/borg/enforce"
	"github.com/lightwebinc/borg/reader"

	"github.com/kryptokrates/nektar-core/core"
)

// ErrBorgOnChainRequired is returned on live networks (testnet/main) when a caller attempts
// local-only unverified BorgGroup membership mutations or accesses a group without a bound
// on-chain Lightweb borg/enforce.Enforcer (RFC-005 Phase 2).
var ErrBorgOnChainRequired = errors.New("borg: live networks require on-chain borg hall binding via BindBorgHall (local-only BorgGroup mutations disabled)")

// BorgHallBinding configures a real on-chain Lightweb borg organization hall for a shared Memory group.
type BorgHallBinding struct {
	Hall       string
	OrgPubHex  string
	Hosts      []string
	Headers    chaintracker.ChainTracker
	Spends     reader.Spends
	Wallet     sdkwallet.Interface
	Originator string
	HTTPClient *http.Client
	Freshness  time.Duration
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

// BindBorgHall validates hall & org identity via stock `borg/borgrec`, constructs a rollback-guarded
// `borg/reader.Client` (with `reader.MemFloor`) and `borg/enforce.Enforcer`, and binds it to groupID.
func (r *GroupRegistry) BindBorgHall(groupID string, b BorgHallBinding) (*enforce.Enforcer, error) {
	if r == nil {
		return nil, errors.New("borg: nil GroupRegistry")
	}
	if err := borgrec.CheckHall(b.Hall); err != nil {
		return nil, fmt.Errorf("borg: invalid hall %q: %w", b.Hall, err)
	}
	_, orgBytes, err := core.ParseStrictCompressedPubKey(b.OrgPubHex)
	if err != nil {
		return nil, fmt.Errorf("borg: invalid org pubkey: %w", err)
	}
	if err := borgrec.CheckIdentity(orgBytes); err != nil {
		return nil, fmt.Errorf("borg: org identity check: %w", err)
	}
	if b.Headers == nil {
		return nil, errors.New("borg: ChainTracker headers required for on-chain verification")
	}
	orig := b.Originator
	if orig == "" {
		orig = Originator
	}
	freshness := b.Freshness
	if freshness <= 0 {
		freshness = enforce.DefaultFreshness
	}
	rc := &reader.Client{
		Hosts:    append([]string(nil), b.Hosts...),
		Headers:  b.Headers,
		HTTP:     b.HTTPClient,
		Timeout:  10 * time.Second,
		MaxPages: 8,
		Floor:    &reader.MemFloor{},
	}
	enf := &enforce.Enforcer{
		Reader:     rc,
		Spends:     b.Spends,
		Wallet:     b.Wallet,
		Originator: orig,
		Hall:       b.Hall,
		Org:        orgBytes,
		Freshness:  freshness,
	}
	r.AttachBorgEnforcer(groupID, enf)
	return enf, nil
}

// EnsureEnforcerReady checks that an attached enforcer for groupID can evaluate subject/permission.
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
			return &verdict, fmt.Errorf("borg enforce %q: %w", groupID, err)
		}
		return &verdict, nil
	})
}
