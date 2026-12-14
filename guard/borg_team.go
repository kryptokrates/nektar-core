//go:build !nektar_lite

package guard

import (
	"context"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/bsv-blockchain/go-sdk/transaction/chaintracker"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/authz"
	"github.com/lightwebinc/borg/borgrec"
	"github.com/lightwebinc/borg/enforce"
	"github.com/lightwebinc/borg/reader"

	"github.com/kryptokrates/nektar-core/core"
)

// BorgTeamAuthorizer wraps LightBSV `borg` (`borg/borgrec` + `borg/reader.Client` with anti-rollback
// `MemFloor` + `borg/enforce.Enforcer`) so multiple agents across laptops, CI, and cloud workers
// share one organization identity, role-bound permissions, and signed `azr\x01` decision receipts
// without copying any root private key.
type BorgTeamAuthorizer struct {
	hall     string
	orgPub   []byte
	floor    *reader.MemFloor
	enforcer *enforce.Enforcer
}

// BorgTeamConfig configures a multi-agent Borg organization authorizer.
type BorgTeamConfig struct {
	Hall       string
	OrgPubHex  string
	Hosts      []string
	Network    string
	Headers    chaintracker.ChainTracker
	Spends     reader.Spends
	Wallet     sdkwallet.Interface
	Originator string
	Freshness  time.Duration
}

// BorgDecision summarizes an organization RBAC verdict plus its standalone verifiable `azr\x01` receipt.
type BorgDecision struct {
	Allow       bool          `json:"allow"`
	Reason      string        `json:"reason,omitempty"`
	Cached      bool          `json:"cached,omitempty"`
	OrgSeq      uint64        `json:"orgSeq,omitempty"`
	ReceiptCBOR []byte        `json:"receiptCbor,omitempty"`
	Signed      *authz.Signed `json:"-"`
}

// NewBorgTeamAuthorizer constructs a fail-closed LightBSV `borg/enforce.Enforcer` for an organization.
func NewBorgTeamAuthorizer(cfg BorgTeamConfig) (*BorgTeamAuthorizer, error) {
	hall := strings.ToLower(strings.TrimSpace(cfg.Hall))
	if err := borgrec.CheckHall(hall); err != nil {
		return nil, fmt.Errorf("policy borg: invalid hall %q: %w", hall, err)
	}
	_, orgBytes, err := core.ParseStrictCompressedPubKey(cfg.OrgPubHex)
	if err != nil {
		return nil, fmt.Errorf("policy borg: invalid org pubkey: %w", err)
	}
	floor := &reader.MemFloor{}
	hc := core.SafeHTTPClientForNetwork(cfg.Network, 10*time.Second)
	rd := &reader.Client{
		Hosts:   append([]string(nil), cfg.Hosts...),
		HTTP:    hc,
		Timeout: 8 * time.Second,
		Headers: cfg.Headers,
		Floor:   floor,
	}
	orig := strings.TrimSpace(cfg.Originator)
	if orig == "" {
		orig = "nektar"
	}
	enf := &enforce.Enforcer{
		Reader:     rd,
		Spends:     cfg.Spends,
		Wallet:     cfg.Wallet,
		Originator: orig,
		Hall:       hall,
		Org:        orgBytes,
		Freshness:  cfg.Freshness,
	}
	return &BorgTeamAuthorizer{
		hall:     hall,
		orgPub:   orgBytes,
		floor:    floor,
		enforcer: enf,
	}, nil
}

// Authorize checks whether `subjectPubHex` currently holds `permission` (e.g. `"nektar.memory.write"`,
// `"nektar.box.call"`) in the Borg organization, returning a signed `bcommon/authz` (`azr\x01`) receipt.
func (b *BorgTeamAuthorizer) Authorize(ctx context.Context, subjectPubHex, permission string) (BorgDecision, error) {
	if b == nil || b.enforcer == nil {
		return BorgDecision{Allow: false, Reason: "borg authorizer uninitialized"}, enforce.ErrNotReady
	}
	_, subjBytes, err := core.ParseStrictCompressedPubKey(subjectPubHex)
	if err != nil {
		return BorgDecision{Allow: false, Reason: "invalid subject pubkey"}, err
	}
	v, err := b.enforcer.Allow(ctx, subjBytes, strings.TrimSpace(permission))
	out := BorgDecision{
		Allow:  v.Allow,
		Reason: v.Reason,
		Cached: v.Cached,
		OrgSeq: v.Decision.Seq,
		Signed: v.Receipt,
	}
	if v.Receipt != nil && len(v.Receipt.Record) > 0 {
		out.ReceiptCBOR = append([]byte(nil), v.Receipt.Record...)
	}
	return out, err
}

// FormatMemberRef returns the canonical hex org/subject pair for audit logs.
func (b *BorgTeamAuthorizer) FormatMemberRef(subjectPubHex string) string {
	if b == nil {
		return ""
	}
	return fmt.Sprintf("borg:%s:%s->%s", b.hall, hex.EncodeToString(b.orgPub), strings.ToLower(strings.TrimSpace(subjectPubHex)))
}
