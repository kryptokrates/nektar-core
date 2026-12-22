package hub

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bsv-blockchain/go-sdk/transaction"
	sighash "github.com/bsv-blockchain/go-sdk/transaction/sighash"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bbox/boxrec"
	"github.com/lightwebinc/bcommon/carrier"
	"github.com/lightwebinc/bcommon/guard"
	oespv "github.com/lightwebinc/overlay-bridge/pkg/spv"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/contracts"
	"github.com/kryptokrates/nektar-core/core"
)

const (
	// RelayBountyHeader carries a base64url-encoded JSON RelayBountyWire sidecar alongside POST /submit.
	RelayBountyHeader = "X-Nektar-Relay-Bounty"

	relayBountyKeyID        = "1"
	maxWildcardRelayHopKeys = 8
	maxStoredRelayBounties  = 8192
)

// RelayBountyProtocol is the BRC-42 protocol used to derive a Hub's deterministic relay-bounty claim key
// (and optional sender refund key) through any BRC-100 wallet.Interface without raw key extraction.
var RelayBountyProtocol = sdkwallet.Protocol{
	SecurityLevel: sdkwallet.SecurityLevelEveryAppAndCounterparty,
	Protocol:      "nektar relay bounty",
}

// RelayBountyWire is serialized as base64url JSON inside X-Nektar-Relay-Bounty.
type RelayBountyWire struct {
	BountyBEEFB64   string   `json:"bountyBeefB64"`
	WildcardKeysHex []string `json:"wildcardKeysHex,omitempty"`
}

// EncodeRelayBountyHeader serializes a RelayBountyWire into an HTTP header value.
func EncodeRelayBountyHeader(w RelayBountyWire) (string, error) {
	raw, err := json.Marshal(w)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// DecodeRelayBountyHeader parses an X-Nektar-Relay-Bounty header value.
func DecodeRelayBountyHeader(hdr string) (RelayBountyWire, error) {
	var out RelayBountyWire
	s := strings.TrimSpace(hdr)
	if s == "" {
		return out, errors.New("empty X-Nektar-Relay-Bounty header")
	}
	if len(s) > 512<<10 {
		return out, errors.New("X-Nektar-Relay-Bounty header exceeds 512 KiB")
	}
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		raw, err = base64.StdEncoding.DecodeString(s)
		if err != nil {
			return out, fmt.Errorf("decode X-Nektar-Relay-Bounty: %w", err)
		}
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return out, fmt.Errorf("unmarshal X-Nektar-Relay-Bounty: %w", err)
	}
	if len(out.WildcardKeysHex) > maxWildcardRelayHopKeys {
		out.WildcardKeysHex = out.WildcardKeysHex[:maxWildcardRelayHopKeys]
	}
	return out, nil
}

// HubRelayDescriptor advertises a Hub's zero-credit L1 relay bounty policy on
// GET /.well-known/nektar/relay, /manifest.json (metanet.nektar.relay), and HTTP 402 challenges.
type HubRelayDescriptor struct {
	HubPubKey       string   `json:"hubPubKey"`
	HubPKHHex       string   `json:"hubPkhHex"`
	MinRelayFeeSats uint64   `json:"minRelayFeeSats"`
	Fastlane        bool     `json:"fastlane,omitempty"`
	Peers           []string `json:"peers,omitempty"`
}

// RelayBountyStats snapshots cumulative L1 relay bounty counters on this Hub.
type RelayBountyStats struct {
	Accepted    uint64 `json:"accepted"`
	Claimed     uint64 `json:"claimed"`
	SatsClaimed uint64 `json:"satsClaimed"`
	Refused402  uint64 `json:"refused402"`
	ClaimErrors uint64 `json:"claimErrors"`
}

// DeriveWalletRelayKey derives the deterministic BRC-42 public key, 20-byte PKH, and CovenantSighashSigner
// for NektarRelayBounty Claim/Refund operations over any BRC-100 wallet.Interface.
func DeriveWalletRelayKey(ctx context.Context, w sdkwallet.Interface) (pubHex string, pkh []byte, signer contracts.CovenantSighashSigner, err error) {
	if w == nil {
		return "", nil, nil, errors.New("hub: nil wallet for relay key derivation")
	}
	selfCP := sdkwallet.Counterparty{Type: sdkwallet.CounterpartyTypeSelf}
	pubRes, err := w.GetPublicKey(ctx, sdkwallet.GetPublicKeyArgs{
		ProtocolID:   RelayBountyProtocol,
		KeyID:        relayBountyKeyID,
		Counterparty: selfCP,
		ForSelf:      new(true),
	}, bstack.Originator)
	if err != nil || pubRes == nil || pubRes.PublicKey == nil {
		return "", nil, nil, fmt.Errorf("hub: derive BRC-42 relay claim pubkey: %w", err)
	}
	pubBytes := pubRes.PublicKey.Compressed()
	pubHex = hex.EncodeToString(pubBytes)
	pkh = core.Hash160(pubBytes)
	signer = func(sCtx context.Context, wantPKH []byte, sighash32 []byte) ([]byte, []byte, error) {
		if len(wantPKH) == 20 && !bytes.Equal(wantPKH, pkh) {
			return nil, nil, errors.New("hub: signer PKH mismatch")
		}
		sigRes, sErr := w.CreateSignature(sCtx, sdkwallet.CreateSignatureArgs{
			ProtocolID:         RelayBountyProtocol,
			KeyID:              relayBountyKeyID,
			Counterparty:       selfCP,
			HashToDirectlySign: sighash32,
		}, bstack.Originator)
		if sErr != nil || sigRes == nil || sigRes.Signature == nil {
			return nil, nil, fmt.Errorf("hub: sign relay bounty sighash: %w", sErr)
		}
		lowS, cErr := contracts.CanonicalizeLowSDERWithFlag(sigRes.Signature.Serialize(), sighash.AllForkID)
		if cErr != nil {
			return nil, nil, cErr
		}
		return lowS, pubBytes, nil
	}
	return pubHex, pkh, signer, nil
}

type pendingRelayBountyRecord struct {
	OutpointKey       string `json:"outpointKey"` // "<bountyTxid>:<vout>"
	BountyTxID        string `json:"bountyTxid"`
	BountyVout        uint32 `json:"bountyVout"`
	BountyBEEFB64     string `json:"bountyBeefB64"`
	Satoshis          uint64 `json:"satoshis"`
	HopPKHHex         string `json:"hopPkhHex"`
	DepositorPKHHex   string `json:"depositorPkhHex"`
	EnvelopeCommitHex string `json:"envelopeCommitHex"`
	DeliveryCommitHex string `json:"deliveryCommitHex"`
	RefundAfter       uint64 `json:"refundAfter"`
	WildcardKeyHex    string `json:"wildcardKeyHex,omitempty"`
	Claimed           bool   `json:"claimed"`
	ClaimTxID         string `json:"claimTxid,omitempty"`
	ClaimTxHex        string `json:"claimTxHex,omitempty"`
	AcceptedAt        int64  `json:"acceptedAt"`
	ClaimedAt         int64  `json:"claimedAt,omitempty"`
}

type hubRelayManager struct {
	mu             sync.Mutex
	storePath      string
	hubPubHex      string
	hubPKH         []byte
	payoutPKH      []byte
	minFeeSats     uint64
	freePeers      map[string]bool
	signer         contracts.CovenantSighashSigner
	broadcaster    func(ctx context.Context, claimTx *transaction.Transaction, claimedSats uint64) error
	recordsByOP    map[string]*pendingRelayBountyRecord
	outpointsByEnv map[[32]byte][]string
	accepted       atomic.Uint64
	claimed        atomic.Uint64
	satsClaimed    atomic.Uint64
	refused402     atomic.Uint64
	claimErrors    atomic.Uint64
}

func parseMinRelayFeeSats(explicit uint64, rawEnv string) uint64 {
	if explicit > 0 {
		return explicit
	}
	s := strings.TrimSpace(rawEnv)
	if s == "" {
		return 0
	}
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0
	}
	return v
}

func newHubRelayManager(ctx context.Context, cfg Config, getenv func(string) string, hostWallet sdkwallet.Interface, stateDir string) (*hubRelayManager, error) {
	pubHex, pkh, signer, err := DeriveWalletRelayKey(ctx, hostWallet)
	if err != nil {
		return nil, err
	}
	payout := append([]byte(nil), pkh...)
	if len(cfg.RelayPayoutPKH) == 20 {
		payout = append([]byte(nil), cfg.RelayPayoutPKH...)
	}
	freeMap := parseOperatorPubKeys(cfg.FreePeerPubKeys, getenv("OVERLAY_FREE_PEER_PUBKEYS"))
	m := &hubRelayManager{
		storePath:      filepath.Join(stateDir, "relay-bounties.json"),
		hubPubHex:      pubHex,
		hubPKH:         pkh,
		payoutPKH:      payout,
		minFeeSats:     parseMinRelayFeeSats(cfg.MinRelayFeeSats, getenv("OVERLAY_MIN_RELAY_FEE_SATS")),
		freePeers:      freeMap,
		signer:         signer,
		broadcaster:    cfg.RelayBroadcaster,
		recordsByOP:    make(map[string]*pendingRelayBountyRecord),
		outpointsByEnv: make(map[[32]byte][]string),
	}
	m.loadFromDisk()
	return m, nil
}

func (m *hubRelayManager) loadFromDisk() {
	if m == nil || m.storePath == "" {
		return
	}
	raw, err := os.ReadFile(m.storePath)
	if err != nil || len(raw) == 0 {
		return
	}
	var list []*pendingRelayBountyRecord
	if json.Unmarshal(raw, &list) != nil {
		return
	}
	for _, rec := range list {
		if rec == nil || rec.OutpointKey == "" {
			continue
		}
		m.recordsByOP[rec.OutpointKey] = rec
		if cBytes, dErr := hex.DecodeString(rec.EnvelopeCommitHex); dErr == nil && len(cBytes) == 32 {
			var c32 [32]byte
			copy(c32[:], cBytes)
			if !slices.Contains(m.outpointsByEnv[c32], rec.OutpointKey) {
				m.outpointsByEnv[c32] = append(m.outpointsByEnv[c32], rec.OutpointKey)
			}
		}
	}
}

func (m *hubRelayManager) saveLocked() {
	if m == nil || m.storePath == "" {
		return
	}
	if len(m.recordsByOP) > maxStoredRelayBounties {
		cutoff := time.Now().Add(-7 * 24 * time.Hour).Unix()
		removeFromEnv := func(rec *pendingRelayBountyRecord) {
			if rec == nil || rec.EnvelopeCommitHex == "" {
				return
			}
			if cBytes, dErr := hex.DecodeString(rec.EnvelopeCommitHex); dErr == nil && len(cBytes) == 32 {
				var c32 [32]byte
				copy(c32[:], cBytes)
				ops := m.outpointsByEnv[c32]
				filtered := ops[:0]
				for _, op := range ops {
					if op != rec.OutpointKey {
						filtered = append(filtered, op)
					}
				}
				if len(filtered) == 0 {
					delete(m.outpointsByEnv, c32)
				} else {
					m.outpointsByEnv[c32] = filtered
				}
			}
		}
		for k, rec := range m.recordsByOP {
			if rec.Claimed || (rec.AcceptedAt > 0 && rec.AcceptedAt < cutoff) {
				removeFromEnv(rec)
				delete(m.recordsByOP, k)
			}
			if len(m.recordsByOP) <= maxStoredRelayBounties*3/4 {
				break
			}
		}
	}
	list := make([]*pendingRelayBountyRecord, 0, len(m.recordsByOP))
	for _, rec := range m.recordsByOP {
		list = append(list, rec)
	}
	raw, err := json.Marshal(list)
	if err != nil {
		return
	}
	_ = os.MkdirAll(filepath.Dir(m.storePath), 0o700)
	tmp := m.storePath + ".tmp"
	if os.WriteFile(tmp, raw, 0o600) == nil {
		_ = os.Rename(tmp, m.storePath)
	}
}

// RelayDescriptor returns this Hub's public zero-credit relay bounty policy & peer graph.
func (n *Node) RelayDescriptor() HubRelayDescriptor {
	if n == nil || n.relayMgr == nil {
		return HubRelayDescriptor{Fastlane: n != nil && n.bboxFastlane != nil}
	}
	return HubRelayDescriptor{
		HubPubKey:       n.relayMgr.hubPubHex,
		HubPKHHex:       hex.EncodeToString(n.relayMgr.hubPKH),
		MinRelayFeeSats: n.relayMgr.minFeeSats,
		Fastlane:        n.bboxFastlane != nil,
		Peers:           append([]string(nil), n.gaspPeers...),
	}
}

// RelayBountyStats returns cumulative accepted/claimed/402 relay bounty telemetry on this Hub.
func (n *Node) RelayBountyStats() RelayBountyStats {
	if n == nil || n.relayMgr == nil {
		return RelayBountyStats{}
	}
	return RelayBountyStats{
		Accepted:    n.relayMgr.accepted.Load(),
		Claimed:     n.relayMgr.claimed.Load(),
		SatsClaimed: n.relayMgr.satsClaimed.Load(),
		Refused402:  n.relayMgr.refused402.Load(),
		ClaimErrors: n.relayMgr.claimErrors.Load(),
	}
}

func (n *Node) handleRelayInfo(w http.ResponseWriter, r *http.Request) {
	writeJSONWithETag(w, r, n.RelayDescriptor())
}

func (n *Node) writeRelay402Challenge(w http.ResponseWriter) {
	desc := n.RelayDescriptor()
	writeJSON(w, http.StatusPaymentRequired, map[string]any{
		"error":           "relay_fee_required",
		"reason":          fmt.Sprintf("this overlay hub requires a NektarRelayBounty output >= %d sats in %s", desc.MinRelayFeeSats, RelayBountyHeader),
		"hubPubKey":       desc.HubPubKey,
		"hubPkhHex":       desc.HubPKHHex,
		"minRelayFeeSats": desc.MinRelayFeeSats,
		"peers":           desc.Peers,
	})
}

func hasBboxTopic(topics []string) bool {
	for _, t := range topics {
		if strings.HasPrefix(t, "tm_bbox_") {
			return true
		}
	}
	return false
}

func (n *Node) isRelayFeeExempt(ctx context.Context, skipScripts bool) bool {
	if skipScripts || n == nil || n.relayMgr == nil {
		return true
	}
	meta, _ := ctx.Value(pushHopCtxKey{}).(pushHopMeta)
	if meta.isOperatorAuth {
		return true
	}
	caller := strings.ToLower(strings.TrimSpace(meta.callerPubHex))
	if caller == "" {
		return false
	}
	return n.operatorPubKeys[caller] || n.relayMgr.freePeers[caller]
}

// inspectAndGateBboxRelayBounty checks an incoming tm_bbox_* carrier:
//   - bbr\x01 receipts are always free and return the parsed *boxrec.Receipt so post-admission sweeps pending bounties.
//   - bbe\x01 envelopes validate any attached X-Nektar-Relay-Bounty sidecar (recording this Hub's hop output)
//     and fail closed with ErrRelayFeeRequired (HTTP 402) when MinRelayFeeSats > 0 and no valid bounty is attached.
func (n *Node) inspectAndGateBboxRelayBounty(
	ctx context.Context,
	tx *transaction.Transaction,
	topics []string,
	skipScripts bool,
) (rcpt *boxrec.Receipt, forwardRelayHdr string, err error) {
	if n == nil || n.relayMgr == nil || tx == nil || !hasBboxTopic(topics) {
		return nil, "", nil
	}
	meta, _ := ctx.Value(pushHopCtxKey{}).(pushHopMeta)
	incomingHdr := strings.TrimSpace(meta.relayBountyHdr)

	_, env, parsedRcpt, _ := bstack.DecodeVerifiedBboxCarrier(tx)
	if parsedRcpt != nil {
		// bbr\x01 delivery receipts retire ls_bbox storage and unlock Hub relay bounties -> ALWAYS FREE!
		return parsedRcpt, "", nil
	}
	if env == nil {
		// Funding tree or non-envelope carrier: let topic manager validate/refuse normally.
		return nil, incomingHdr, nil
	}

	envCommit := carrier.Commitment(tx)
	exempt := n.isRelayFeeExempt(ctx, skipScripts)
	minFee := n.relayMgr.minFeeSats

	if incomingHdr == "" {
		if minFee > 0 && !exempt {
			n.relayMgr.refused402.Add(1)
			return nil, "", ErrRelayFeeRequired
		}
		return nil, "", nil
	}

	matchedSlot, nextHdr, vErr := n.verifyAndRecordHopBounty(ctx, envCommit, incomingHdr, minFee)
	if vErr != nil {
		if minFee > 0 && !exempt {
			n.relayMgr.refused402.Add(1)
			return nil, "", fmt.Errorf("%w: %w", ErrRelayFeeRequired, vErr)
		}
		return nil, incomingHdr, nil
	}
	if !matchedSlot && minFee > 0 && !exempt {
		n.relayMgr.refused402.Add(1)
		return nil, "", ErrRelayFeeRequired
	}
	return nil, nextHdr, nil
}

func (n *Node) checkRefundAfterMargin(ctx context.Context, refundAfter uint64) error {
	if refundAfter < 500_000_000 {
		if n.tracker != nil {
			if h, err := n.tracker.CurrentHeight(ctx); err == nil && h > 0 && refundAfter <= uint64(h)+1 {
				return fmt.Errorf("relay bounty refundAfter height %d already expired/imminent (tip=%d)", refundAfter, h)
			}
		}
		return nil
	}
	if int64(refundAfter) <= time.Now().Unix()+60 {
		return fmt.Errorf("relay bounty refundAfter timestamp %d already expired/imminent", refundAfter)
	}
	return nil
}

func parseWildcardHopKeys(hexKeys []string) map[string]string {
	return contracts.ParseWildcardHopKeys(hexKeys)
}

func stripConsumedWildcardHeader(wire RelayBountyWire, incomingHdr, consumedWildcardHex string) string {
	if consumedWildcardHex == "" {
		return incomingHdr
	}
	kept := make([]string, 0, len(wire.WildcardKeysHex))
	stripped := false
	for _, k := range wire.WildcardKeysHex {
		if !stripped && strings.EqualFold(strings.TrimSpace(k), consumedWildcardHex) {
			stripped = true
			continue
		}
		kept = append(kept, k)
	}
	wire.WildcardKeysHex = kept
	if enc, err := EncodeRelayBountyHeader(wire); err == nil {
		return enc
	}
	return incomingHdr
}

func (n *Node) parseVerifiedBountyTx(ctx context.Context, incomingHdr string) (RelayBountyWire, []byte, *transaction.Transaction, error) {
	wire, err := DecodeRelayBountyHeader(incomingHdr)
	if err != nil {
		return RelayBountyWire{}, nil, nil, err
	}
	bountyBEEF, err := base64.StdEncoding.DecodeString(strings.TrimSpace(wire.BountyBEEFB64))
	if err != nil || len(bountyBEEF) == 0 {
		return RelayBountyWire{}, nil, nil, errors.New("missing or invalid bountyBeefB64")
	}
	_, bountyTx, bountyHash, err := guard.ParseBEEF(bountyBEEF, guard.DefaultBound)
	if err != nil || bountyTx == nil || bountyHash == nil {
		return RelayBountyWire{}, nil, nil, fmt.Errorf("malformed bounty AtomicBEEF: %w", err)
	}
	if n.spvVerifier != nil && n.tracker != nil {
		if vd := n.spvVerifier.Verify(ctx, bountyBEEF); vd.Result != oespv.ResultOK {
			return RelayBountyWire{}, nil, nil, fmt.Errorf("relay bounty SPV failed (%s): %w", vd.Reason, vd.Err)
		}
	}
	return wire, bountyBEEF, bountyTx, nil
}

func (n *Node) verifyAndRecordHopBounty(
	ctx context.Context,
	envCommit [32]byte,
	incomingHdr string,
	minFee uint64,
) (matched bool, forwardHdr string, err error) {
	wire, bountyBEEF, bountyTx, err := n.parseVerifiedBountyTx(ctx, incomingHdr)
	if err != nil {
		return false, incomingHdr, err
	}
	bountyTxID := strings.ToLower(bountyTx.TxID().String())

	hubPKHHex := hex.EncodeToString(n.relayMgr.hubPKH)
	envCommitHex := hex.EncodeToString(envCommit[:])
	wildcards := parseWildcardHopKeys(wire.WildcardKeysHex)
	reqFloor := max(minFee, uint64(2)) // >= 2 sats so 1-sat miner fee leaves >= 1 sat output on single sweep

	n.relayMgr.mu.Lock()
	defer n.relayMgr.mu.Unlock()

	var chosenRec *pendingRelayBountyRecord
	for vout, out := range bountyTx.Outputs {
		if out == nil || out.LockingScript == nil || out.Satoshis < reqFloor {
			continue
		}
		params, pErr := contracts.ParseRelayBountyLockingScript(*out.LockingScript)
		if pErr != nil || params.EnvelopeCommit != envCommit || n.checkRefundAfterMargin(ctx, params.RefundAfter) != nil {
			continue
		}
		opKey := fmt.Sprintf("%s:%d", bountyTxID, vout)
		if existing, exists := n.relayMgr.recordsByOP[opKey]; exists {
			if existing.EnvelopeCommitHex == envCommitHex {
				return true, incomingHdr, nil
			}
			continue
		}
		hopHex := hex.EncodeToString(params.HopPKH)
		wcKey := ""
		if hopHex != hubPKHHex {
			kHex, ok := wildcards[hopHex]
			if !ok {
				continue
			}
			wcKey = kHex
		}
		chosenRec = &pendingRelayBountyRecord{
			OutpointKey:       opKey,
			BountyTxID:        bountyTxID,
			BountyVout:        uint32(vout),
			BountyBEEFB64:     base64.StdEncoding.EncodeToString(bountyBEEF),
			Satoshis:          out.Satoshis,
			HopPKHHex:         hopHex,
			DepositorPKHHex:   hex.EncodeToString(params.DepositorPKH),
			EnvelopeCommitHex: envCommitHex,
			DeliveryCommitHex: hex.EncodeToString(params.DeliveryCommit[:]),
			RefundAfter:       params.RefundAfter,
			WildcardKeyHex:    wcKey,
			AcceptedAt:        time.Now().Unix(),
		}
		break
	}
	if chosenRec == nil {
		return false, incomingHdr, nil
	}

	n.relayMgr.recordsByOP[chosenRec.OutpointKey] = chosenRec
	if !slices.Contains(n.relayMgr.outpointsByEnv[envCommit], chosenRec.OutpointKey) {
		n.relayMgr.outpointsByEnv[envCommit] = append(n.relayMgr.outpointsByEnv[envCommit], chosenRec.OutpointKey)
	}
	n.relayMgr.saveLocked()
	n.relayMgr.accepted.Add(1)
	return true, stripConsumedWildcardHeader(wire, incomingHdr, chosenRec.WildcardKeyHex), nil
}

func signerForRelayRecord(defaultSigner contracts.CovenantSighashSigner, wildcardKeyHex string) (contracts.CovenantSighashSigner, error) {
	if strings.TrimSpace(wildcardKeyHex) == "" {
		return defaultSigner, nil
	}
	return contracts.NewOperatorKeySigner("", wildcardKeyHex)
}

func (n *Node) buildRelayClaimInputForRecord(
	rec *pendingRelayBountyRecord,
	envCommit, secret [32]byte,
) (contracts.RelayBountyClaimInput, bool) {
	if rec == nil || rec.Claimed {
		return contracts.RelayBountyClaimInput{}, false
	}
	delivBytes, err := hex.DecodeString(rec.DeliveryCommitHex)
	if err != nil || len(delivBytes) != 32 {
		return contracts.RelayBountyClaimInput{}, false
	}
	var wantDeliv [32]byte
	copy(wantDeliv[:], delivBytes)
	if contracts.RelayDeliveryCommitment(envCommit, secret) != wantDeliv {
		return contracts.RelayBountyClaimInput{}, false
	}
	rawBEEF, err := base64.StdEncoding.DecodeString(rec.BountyBEEFB64)
	if err != nil {
		return contracts.RelayBountyClaimInput{}, false
	}
	_, bTx, _, err := guard.ParseBEEF(rawBEEF, guard.DefaultBound)
	if err != nil || bTx == nil || int(rec.BountyVout) >= len(bTx.Outputs) {
		return contracts.RelayBountyClaimInput{}, false
	}
	sigFn, err := signerForRelayRecord(n.relayMgr.signer, rec.WildcardKeyHex)
	if err != nil || sigFn == nil {
		return contracts.RelayBountyClaimInput{}, false
	}
	hopPKH, _ := hex.DecodeString(rec.HopPKHHex)
	depPKH, _ := hex.DecodeString(rec.DepositorPKHHex)
	return contracts.RelayBountyClaimInput{
		BountyTx:       bTx,
		BountyVout:     rec.BountyVout,
		DeliverySecret: secret,
		Signer:         sigFn,
		Params: contracts.RelayBountyParams{
			HopPKH:         hopPKH,
			DepositorPKH:   depPKH,
			EnvelopeCommit: envCommit,
			DeliveryCommit: wantDeliv,
			RefundAfter:    rec.RefundAfter,
		},
	}, true
}

// sweepRelayBountiesForReceipt sweeps all pending NektarRelayBounty outputs on this Hub unlocked
// by the revealed (envelopeCommit -> deliverySecret) pairs inside an admitted bbr\x01 receipt!
func (n *Node) sweepRelayBountiesForReceipt(ctx context.Context, rcpt *boxrec.Receipt) {
	if n == nil || n.relayMgr == nil || rcpt == nil {
		return
	}
	secrets := bstack.ParseRelaySecretsFromReceipt(rcpt)
	n.sweepRelayBountiesForSecrets(ctx, secrets)
}

func (n *Node) sweepRelayBountiesForSecrets(ctx context.Context, secrets map[[32]byte][32]byte) {
	if n == nil || n.relayMgr == nil || len(secrets) == 0 {
		return
	}

	var matchedRecs []*pendingRelayBountyRecord
	var claimInputs []contracts.RelayBountyClaimInput

	n.relayMgr.mu.Lock()
	for envCommit, secret := range secrets {
		for _, opKey := range n.relayMgr.outpointsByEnv[envCommit] {
			rec := n.relayMgr.recordsByOP[opKey]
			if in, ok := n.buildRelayClaimInputForRecord(rec, envCommit, secret); ok {
				matchedRecs = append(matchedRecs, rec)
				claimInputs = append(claimInputs, in)
			}
		}
	}
	n.relayMgr.mu.Unlock()

	if len(claimInputs) == 0 {
		return
	}

	claimFeeSats := n.relayClaimMinerFeeSats(len(claimInputs))
	claimTx, err := contracts.BuildRelayBountyClaimTx(ctx, claimInputs, n.relayMgr.payoutPKH, claimFeeSats)
	if err != nil {
		n.relayMgr.claimErrors.Add(1)
		log.Printf("hub: build relay bounty claim tx failed: %v", err)
		return
	}
	claimedSats := claimTx.Outputs[0].Satoshis
	if bErr := n.broadcastRelayClaimTx(ctx, claimTx, claimedSats); bErr != nil {
		n.relayMgr.claimErrors.Add(1)
		log.Printf("hub: broadcast relay bounty claim tx %s failed: %v", claimTx.TxID().String(), bErr)
		return
	}

	claimTxID := claimTx.TxID().String()
	claimTxHex := claimTx.Hex()
	now := time.Now().Unix()
	n.relayMgr.mu.Lock()
	for _, rec := range matchedRecs {
		rec.Claimed = true
		rec.ClaimTxID = claimTxID
		rec.ClaimTxHex = claimTxHex
		rec.ClaimedAt = now
		rec.WildcardKeyHex = ""
	}
	n.relayMgr.saveLocked()
	n.relayMgr.mu.Unlock()

	n.relayMgr.claimed.Add(uint64(len(matchedRecs)))
	n.relayMgr.satsClaimed.Add(claimedSats)
}

func (n *Node) relayClaimMinerFeeSats(inputCount int) uint64 {
	if n == nil || inputCount <= 0 {
		return 0
	}
	if n.net != "main" && n.net != "testnet" {
		return 0 // keep 1 sat/kB default on in-memory/regtest
	}
	rate := max(n.minFeeSatPerKB, uint64(100))
	estBytes := uint64(inputCount)*360 + 64
	return max(uint64(1), (estBytes*rate+999)/1000)
}

func (n *Node) broadcastRelayClaimTx(ctx context.Context, claimTx *transaction.Transaction, claimedSats uint64) error {
	if n == nil || n.relayMgr == nil || claimTx == nil {
		return nil
	}
	if n.relayMgr.broadcaster != nil {
		return n.relayMgr.broadcaster(ctx, claimTx, claimedSats)
	}
	// Standalone live-network Hub without an embedded chain.Port: broadcast raw tx directly via ARC /v1/tx.
	var arcURL string
	switch n.net {
	case "main":
		arcURL = "https://arc.taal.com/v1/tx"
	case "testnet":
		arcURL = "https://arc-test.taal.com/v1/tx"
	default:
		return nil
	}
	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, arcURL, bytes.NewReader(claimTx.Bytes()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	resp, err := n.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("ARC HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}
