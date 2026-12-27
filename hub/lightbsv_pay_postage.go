package hub

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/template/p2pkh"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/acceptance"
	"github.com/lightwebinc/bcommon/boxrec"
	"github.com/lightwebinc/bcommon/guard"
	"github.com/lightwebinc/bcommon/payee"
	"github.com/lightwebinc/bcommon/postage"
	"github.com/lightwebinc/bcommon/verify"
	oespv "github.com/lightwebinc/overlay-bridge/pkg/spv"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/protocol"
	nwallet "github.com/kryptokrates/nektar-core/wallet"
)

const (
	// PostageHeader carries a base64-encoded AtomicBEEF BRC-223 Internet Postage stamp proof.
	PostageHeader = "X-BSV-Postage"
	// PaymentHeader carries a standard BRC-105 JSON payment envelope (`X-BSV-Payment`).
	PaymentHeader = "X-BSV-Payment"

	maxIssuedRelayPrefixes = 4096
	relayPrefixTTL         = 10 * time.Minute
)

// HubRelayDescriptor advertises a Hub's relay admission policy on `GET /.well-known/nektar/relay`.
type HubRelayDescriptor = protocol.HubRelayDescriptor

// RelayBountyStats snapshots cumulative paid relay & postage admission counters on this Hub.
type RelayBountyStats struct {
	Accepted    uint64 `json:"accepted"`
	Claimed     uint64 `json:"claimed"`
	SatsClaimed uint64 `json:"satsClaimed"`
	Refused402  uint64 `json:"refused402"`
	ClaimErrors uint64 `json:"claimErrors"`
}

type brc105WirePayment struct {
	DerivationPrefix  string `json:"derivationPrefix"`
	DerivationSuffix  string `json:"derivationSuffix"`
	SenderIdentityKey string `json:"senderIdentityKey,omitempty"`
	Transaction       string `json:"transaction"`
}

type issuedRelayPrefix struct {
	requiredSats uint64
	expires      time.Time
}

type memoryPostageSeen struct {
	mu   sync.Mutex
	used map[postage.Outpoint][32]byte
}

func newMemoryPostageSeen() *memoryPostageSeen {
	return &memoryPostageSeen{used: make(map[postage.Outpoint][32]byte)}
}

func (s *memoryPostageSeen) Lookup(o postage.Outpoint) ([32]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.used[o]
	return c, ok
}

func (s *memoryPostageSeen) Add(o postage.Outpoint, c [32]byte, _ uint32) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.used[o] = c
	return nil
}

func (s *memoryPostageSeen) Sync() error   { return nil }
func (s *memoryPostageSeen) Floor() uint32 { return 0 }

var bboxPostageProfile = postage.Profile{
	Carrier: boxrec.Params(),
	Classify: func(b []byte) (bool, error) {
		if !boxrec.IsEnvelope(b) {
			return false, nil
		}
		_, err := boxrec.DecodeEnvelope(b)
		return true, err
	},
	IdentityOf: func(payload []byte) ([]byte, error) {
		env, err := boxrec.DecodeEnvelope(payload)
		if err != nil {
			return nil, err
		}
		return env.From, nil
	},
}

type hubRelayManager struct {
	mu          sync.Mutex
	ledgerPath  string
	hubPubHex   string
	hubPKH      []byte
	minFeeSats  uint64
	freePeers   map[string]bool
	broadcaster func(ctx context.Context, claimTx *transaction.Transaction, claimedSats uint64) error
	policy      acceptance.Policy
	exposure    *acceptance.Exposure
	claims      *payee.Claims
	prefixes    map[string]issuedRelayPrefix
	postageSeen *memoryPostageSeen

	accepted    atomic.Uint64
	claimed     atomic.Uint64
	satsClaimed atomic.Uint64
	refused402  atomic.Uint64
	claimErrors atomic.Uint64
}

func parseMinRelayFeeSats(explicit uint64, rawEnv string) uint64 {
	if explicit > 0 {
		return explicit
	}
	v, err := strconv.ParseUint(strings.TrimSpace(rawEnv), 10, 64)
	if err != nil {
		return 0
	}
	return v
}

func newHubRelayManager(ctx context.Context, cfg Config, getenv func(string) string, hostWallet sdkwallet.Interface, stateDir string) (*hubRelayManager, error) {
	if hostWallet == nil {
		return nil, errors.New("hub: nil wallet for relay manager")
	}
	idRes, err := hostWallet.GetPublicKey(ctx, sdkwallet.GetPublicKeyArgs{IdentityKey: true}, "nektar-hub")
	if err != nil || idRes == nil || idRes.PublicKey == nil {
		return nil, fmt.Errorf("hub: derive identity pubkey: %w", err)
	}
	pubBytes := idRes.PublicKey.Compressed()
	m := &hubRelayManager{
		ledgerPath:  filepath.Join(stateDir, payee.LedgerFile),
		hubPubHex:   hex.EncodeToString(pubBytes),
		hubPKH:      core.Hash160(pubBytes),
		minFeeSats:  parseMinRelayFeeSats(cfg.MinRelayFeeSats, getenv("OVERLAY_MIN_RELAY_FEE_SATS")),
		freePeers:   parseOperatorPubKeys(cfg.FreePeerPubKeys, getenv("OVERLAY_FREE_PEER_PUBKEYS")),
		broadcaster: cfg.RelayBroadcaster,
		policy: acceptance.Policy{
			ThresholdSats: 10_000,
			PayerLimit:    10_000,
			TotalLimit:    100_000,
			Window:        time.Hour,
			MaxPriceAge:   time.Hour,
		},
		exposure:    acceptance.NewExposure(),
		claims:      &payee.Claims{},
		prefixes:    make(map[string]issuedRelayPrefix),
		postageSeen: newMemoryPostageSeen(),
	}
	return m, nil
}

func (m *hubRelayManager) issuePrefix(requiredSats uint64) string {
	var nonce [16]byte
	_, _ = rand.Read(nonce[:])
	prefix := base64.StdEncoding.EncodeToString(nonce[:])
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, v := range m.prefixes {
		if now.After(v.expires) {
			delete(m.prefixes, k)
		}
	}
	if len(m.prefixes) >= maxIssuedRelayPrefixes {
		for k := range m.prefixes {
			delete(m.prefixes, k)
			break
		}
	}
	m.prefixes[prefix] = issuedRelayPrefix{
		requiredSats: requiredSats,
		expires:      now.Add(relayPrefixTTL),
	}
	return prefix
}

func (m *hubRelayManager) consumePrefix(prefix string) (uint64, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.prefixes[prefix]
	if !ok {
		return 0, false
	}
	delete(m.prefixes, prefix)
	if time.Now().After(v.expires) {
		return 0, false
	}
	return v.requiredSats, true
}

// RelayDescriptor returns this Hub's `GET /.well-known/nektar/relay` policy document.
func (n *Node) RelayDescriptor() HubRelayDescriptor {
	if n == nil || n.relayMgr == nil {
		return HubRelayDescriptor{}
	}
	return HubRelayDescriptor{
		HubPubKey:       n.relayMgr.hubPubHex,
		HubPKHHex:       hex.EncodeToString(n.relayMgr.hubPKH),
		MinRelayFeeSats: n.relayMgr.minFeeSats,
		Fastlane:        n.bboxFastlane != nil,
		Peers:           append([]string(nil), n.gaspPeers...),
	}
}

// RelayBountyStats returns cumulative paid relay & postage admission telemetry on this Hub.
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

// writeRelay402Challenge emits a standard LightBSV BRC-105 HTTP 402 challenge (`x-bsv-payment-*`)
// so stock `authhttp.AuthFetch`, `bcommon/termsroute`, and BRC-105 clients settle automatically.
func (n *Node) writeRelay402Challenge(w http.ResponseWriter) {
	desc := n.RelayDescriptor()
	prefix := ""
	if n != nil && n.relayMgr != nil && desc.MinRelayFeeSats > 0 {
		prefix = n.relayMgr.issuePrefix(desc.MinRelayFeeSats)
		w.Header().Set("x-bsv-payment-version", "1.0")
		w.Header().Set("x-bsv-payment-satoshis-required", strconv.FormatUint(desc.MinRelayFeeSats, 10))
		w.Header().Set("x-bsv-payment-derivation-prefix", prefix)
		if desc.HubPubKey != "" {
			w.Header().Set("x-bsv-payment-identity-key", desc.HubPubKey)
		}
	}
	writeJSON(w, http.StatusPaymentRequired, map[string]any{
		"error":            "relay_fee_required",
		"protocol":         "BRC-105",
		"reason":           fmt.Sprintf("this overlay hub requires >= %d sats via X-BSV-Payment (BRC-105) or X-BSV-Postage (BRC-223)", desc.MinRelayFeeSats),
		"hubPubKey":        desc.HubPubKey,
		"hubPkhHex":        desc.HubPKHHex,
		"minRelayFeeSats":  desc.MinRelayFeeSats,
		"derivationPrefix": prefix,
		"peers":            desc.Peers,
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

// inspectAndGateBboxRelay checks an incoming `tm_bbox_*` carrier using standard LightBSV BRC-105 / BRC-223 Postage:
//   - `bbr\x01` receipts are always free.
//   - `bbe\x01` envelopes on paid Hubs (`MinRelayFeeSats > 0`) require either a valid BRC-105 `X-BSV-Payment`
//     or a valid BRC-223 `X-BSV-Postage` stamp proof.
func (n *Node) inspectAndGateBboxRelay(
	ctx context.Context,
	tx *transaction.Transaction,
	topics []string,
	skipScripts bool,
) error {
	if n == nil || n.relayMgr == nil || tx == nil || !hasBboxTopic(topics) {
		return nil
	}
	_, env, parsedRcpt, _ := bstack.DecodeVerifiedBboxCarrier(tx)
	if parsedRcpt != nil || env == nil {
		return nil
	}
	minFee := n.relayMgr.minFeeSats
	if minFee == 0 || n.isRelayFeeExempt(ctx, skipScripts) {
		return nil
	}
	meta, _ := ctx.Value(pushHopCtxKey{}).(pushHopMeta)
	if err := n.verifyRelayPaymentOrPostage(ctx, meta.callerPubHex, hex.EncodeToString(env.From), minFee, meta.paymentHdr, meta.postageHdr); err != nil {
		n.relayMgr.refused402.Add(1)
		return fmt.Errorf("%w: %w", ErrRelayFeeRequired, err)
	}
	return nil
}

func (n *Node) verifyRelayPaymentOrPostage(
	ctx context.Context,
	brc104CallerPubHex, fallbackSenderPubHex string,
	minFee uint64,
	paymentHdr, postageHdr string,
) error {
	if strings.TrimSpace(postageHdr) != "" {
		if err := n.verifyBRC223PostageHeader(ctx, postageHdr, minFee); err == nil {
			n.relayMgr.accepted.Add(1)
			n.relayMgr.claimed.Add(1)
			n.relayMgr.satsClaimed.Add(minFee)
			return nil
		} else if strings.TrimSpace(paymentHdr) == "" {
			return err
		}
	}
	if strings.TrimSpace(paymentHdr) == "" {
		return errors.New("missing X-BSV-Payment or X-BSV-Postage header")
	}
	payerPub := strings.TrimSpace(brc104CallerPubHex)
	if payerPub == "" {
		payerPub = strings.TrimSpace(fallbackSenderPubHex)
	}
	paidSats, tx, err := n.verifyAndSettleHubBRC105Payment(ctx, payerPub, minFee, paymentHdr, "bbox-relay", n.relayMgr.consumePrefix)
	if err != nil {
		return err
	}
	n.relayMgr.accepted.Add(1)
	n.relayMgr.claimed.Add(1)
	n.relayMgr.satsClaimed.Add(paidSats)
	if n.relayMgr.broadcaster != nil && tx != nil {
		_ = n.relayMgr.broadcaster(ctx, tx, paidSats)
	}
	return nil
}

func (n *Node) verifyBRC223PostageHeader(ctx context.Context, postageHdr string, minValue uint64) error {
	if n == nil || n.tracker == nil || n.hostWallet == nil {
		return errors.New("postage verification unavailable on this hub")
	}
	proofBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(postageHdr))
	if err != nil || len(proofBytes) == 0 {
		return errors.New("invalid base64 X-BSV-Postage proof")
	}
	v := &postage.Verifier{
		Headers: n.tracker,
		Policy: postage.Policy{
			MinValue: minValue,
			To:       postage.WalletBinder(n.hostWallet, "nektar-hub"),
			Seen:     n.relayMgr.postageSeen,
		},
	}
	stamp, code, why := v.Check(ctx, proofBytes, bboxPostageProfile)
	if code != verify.Verified || stamp == nil {
		return fmt.Errorf("postage refused (%s): %s", code, why)
	}
	return nil
}

func resolveBstorePricePerMiBSats(cfg Config, getenv func(string) string) uint64 {
	if cfg.BstorePricePerMiBSats > 0 {
		return cfg.BstorePricePerMiBSats
	}
	if getenv != nil {
		if raw := strings.TrimSpace(getenv("OVERLAY_BSTORE_PRICE_PER_MIB_SATS")); raw != "" {
			if v, err := strconv.ParseUint(raw, 10, 64); err == nil {
				return v
			}
		}
	}
	minRelay := cfg.MinRelayFeeSats
	if minRelay == 0 && getenv != nil {
		if raw := strings.TrimSpace(getenv("OVERLAY_MIN_RELAY_FEE_SATS")); raw != "" {
			if v, err := strconv.ParseUint(raw, 10, 64); err == nil {
				minRelay = v
			}
		}
	}
	if minRelay > 0 {
		return bstack.DefaultBstorePricePerMiBSats
	}
	return 0
}

// configureChirpPayments wires volumetric BRC-105 payment gating onto ChirpHost backed by
// `bcommon/acceptance.Policy` + `bcommon/payee` (`payments.jsonl`).
func (n *Node) configureChirpPayments(cfg Config, getenv func(string) string) {
	if n == nil || n.chirpHost == nil || n.hostWallet == nil {
		return
	}
	if _, isProtoOnly := n.hostWallet.(*sdkwallet.CompletedProtoWallet); isProtoOnly {
		return
	}
	pricePerMiB := resolveBstorePricePerMiBSats(cfg, getenv)
	if pricePerMiB == 0 {
		return
	}
	q := n.chirpHost.QuotaConfig()
	q.EnforcePaidAboveFree = true
	if q.FreeTierMaxBytes == 0 {
		q.FreeTierMaxBytes = bstack.DefaultBstoreFreeTierBytes
	}
	q.PricePerMiBSats = pricePerMiB
	n.chirpHost.SetQuotaConfig(q)
	n.chirpHost.SetPaymentVerifier(n.verifyBstoreBRC105Payment)
}

func (n *Node) verifyBstoreBRC105Payment(
	ctx context.Context,
	callerPubHex string,
	requiredSats uint64,
	paymentHeader string,
	consumePrefix func(prefix string) (uint64, bool),
) error {
	_, _, err := n.verifyAndSettleHubBRC105Payment(ctx, callerPubHex, requiredSats, paymentHeader, "bstore-upload", consumePrefix)
	return err
}

// BstoreRevenueStats snapshots cumulative volumetric bstore BRC-105 payment counters on this Hub.
func (n *Node) BstoreRevenueStats() bstack.ChirpRevenueStats {
	if n == nil || n.chirpHost == nil {
		return bstack.ChirpRevenueStats{}
	}
	return n.chirpHost.RevenueStats()
}

type parsedBRC105Payment struct {
	pay          brc105WirePayment
	preRaw       []byte
	sufRaw       []byte
	rawBeef      []byte
	tx           *transaction.Transaction
	senderPub    *ec.PublicKey
	effSenderHex string
	requiredSats uint64
}

func (n *Node) parseAndCheckBRC105Header(
	ctx context.Context,
	callerPubHex string,
	requiredSats uint64,
	paymentHeader string,
	consumePrefix func(prefix string) (uint64, bool),
) (*parsedBRC105Payment, error) {
	if len(paymentHeader) > 256<<10 {
		return nil, errors.New("X-BSV-Payment header exceeds 256 KiB cap")
	}
	var pay brc105WirePayment
	if err := json.Unmarshal([]byte(paymentHeader), &pay); err != nil {
		return nil, fmt.Errorf("malformed X-BSV-Payment JSON: %w", err)
	}
	if pay.DerivationPrefix == "" || pay.DerivationSuffix == "" || pay.Transaction == "" {
		return nil, errors.New("X-BSV-Payment requires derivationPrefix, derivationSuffix, and transaction")
	}
	if consumePrefix != nil {
		issuedSats, ok := consumePrefix(pay.DerivationPrefix)
		if !ok {
			return nil, errors.New("unknown, expired, or replayed derivationPrefix")
		}
		if issuedSats > requiredSats {
			requiredSats = issuedSats
		}
	}
	preRaw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(pay.DerivationPrefix))
	if err != nil || len(preRaw) == 0 {
		return nil, errors.New("invalid base64 derivationPrefix")
	}
	sufRaw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(pay.DerivationSuffix))
	if err != nil || len(sufRaw) == 0 {
		return nil, errors.New("invalid base64 derivationSuffix")
	}
	rawBeef, err := base64.StdEncoding.DecodeString(strings.TrimSpace(pay.Transaction))
	if err != nil || len(rawBeef) == 0 {
		return nil, errors.New("invalid base64 AtomicBEEF transaction")
	}
	parsedBeef, tx, _, err := guard.ParseBEEF(rawBeef, guard.DefaultBound)
	if err != nil || tx == nil || parsedBeef == nil {
		return nil, fmt.Errorf("parse AtomicBEEF: %w", err)
	}
	if n.spvVerifier != nil && n.tracker != nil && n.net != "memory" {
		if vd := n.spvVerifier.Verify(ctx, rawBeef); vd.Result != oespv.ResultOK {
			return nil, fmt.Errorf("SPV verification failed (%s): %w", vd.Reason, vd.Err)
		}
	}
	effSenderHex := strings.TrimSpace(callerPubHex)
	if effSenderHex == "" {
		effSenderHex = strings.TrimSpace(pay.SenderIdentityKey)
	}
	senderPub, err := guard.ParsePubKeyHex(effSenderHex)
	if err != nil {
		return nil, fmt.Errorf("invalid BRC-104/105 sender identity key: %w", err)
	}
	return &parsedBRC105Payment{
		pay: pay, preRaw: preRaw, sufRaw: sufRaw, rawBeef: rawBeef,
		tx: tx, senderPub: senderPub, effSenderHex: effSenderHex, requiredSats: requiredSats,
	}, nil
}

func (n *Node) checkRelayClaimsAndExposure(ctx context.Context, tx *transaction.Transaction, effSenderHex string, requiredSats uint64) (string, []string, error) {
	txID := tx.TxID().String()
	inputs := make([]string, 0, len(tx.Inputs))
	for _, in := range tx.Inputs {
		if in != nil && in.SourceTXID != nil {
			inputs = append(inputs, in.SourceTXID.String()+"."+strconv.FormatUint(uint64(in.SourceTxOutIndex), 10))
		}
	}
	if n.relayMgr == nil {
		return txID, inputs, nil
	}
	switch n.relayMgr.claims.Refusal(txID, inputs) {
	case payee.Conflict:
		return "", nil, errors.New("payee.Claims: payment spends an input already claimed by another payment")
	case payee.Replayed:
		return "", nil, errors.New("payee.Claims: duplicate payment transaction replay")
	}
	if tx.MerklePath == nil {
		vd := n.relayMgr.policy.Decide(ctx, n.relayMgr.exposure, acceptance.Request{
			Payer: strings.ToLower(effSenderHex),
			Txid:  txID,
			Sats:  requiredSats,
		})
		if vd.Decision == acceptance.Hold {
			return "", nil, fmt.Errorf("ERR_PAYMENT_HELD: %d sats exceeds fast 0-conf exposure (%s)", requiredSats, vd.Reason)
		}
	}
	return txID, inputs, nil
}

func (n *Node) verifyAndSettleHubBRC105Payment(
	ctx context.Context,
	callerPubHex string,
	requiredSats uint64,
	paymentHeader string,
	class string,
	consumePrefix func(prefix string) (uint64, bool),
) (uint64, *transaction.Transaction, error) {
	p, err := n.parseAndCheckBRC105Header(ctx, callerPubHex, requiredSats, paymentHeader, consumePrefix)
	if err != nil {
		return 0, nil, err
	}
	txID, inputs, err := n.checkRelayClaimsAndExposure(ctx, p.tx, p.effSenderHex, p.requiredSats)
	if err != nil {
		return 0, nil, err
	}

	forSelf := true
	pubRes, err := n.hostWallet.GetPublicKey(ctx, sdkwallet.GetPublicKeyArgs{
		ProtocolID: sdkwallet.Protocol{
			SecurityLevel: sdkwallet.SecurityLevelEveryAppAndCounterparty,
			Protocol:      "3241645161d8",
		},
		KeyID:        p.pay.DerivationPrefix + " " + p.pay.DerivationSuffix,
		Counterparty: sdkwallet.Counterparty{Type: sdkwallet.CounterpartyTypeOther, Counterparty: p.senderPub},
		ForSelf:      &forSelf,
	}, "nektar-hub")
	if err != nil || pubRes == nil || pubRes.PublicKey == nil {
		return 0, nil, fmt.Errorf("derive BRC-29 receiver key: %w", err)
	}
	addr, err := script.NewAddressFromPublicKey(pubRes.PublicKey, n.net == "main")
	if err != nil {
		return 0, nil, fmt.Errorf("derive BRC-29 receiver address: %w", err)
	}
	wantScript, err := p2pkh.Lock(addr)
	if err != nil {
		return 0, nil, fmt.Errorf("derive BRC-29 locking script: %w", err)
	}
	matchedIdx, paidSats := findMatchingBRC29Output(p.tx, wantScript, p.requiredSats)
	if matchedIdx < 0 {
		return 0, nil, fmt.Errorf("no BRC-29 output matching derived receiver script with >= %d sats", p.requiredSats)
	}

	n.recordRelayClaimLedger(txID, inputs, p, uint32(matchedIdx), paidSats, class) //nolint:gosec // bounded by tx.Outputs
	if err := n.internalizeHubBRC29Payment(ctx, p, uint32(matchedIdx), paidSats, class); err != nil { //nolint:gosec // bounded by tx.Outputs
		return 0, nil, err
	}
	return paidSats, p.tx, nil
}

func findMatchingBRC29Output(tx *transaction.Transaction, wantScript *script.Script, requiredSats uint64) (int, uint64) {
	for i, out := range tx.Outputs {
		if out != nil && out.LockingScript != nil && bytes.Equal(*out.LockingScript, *wantScript) && out.Satoshis >= requiredSats {
			return i, out.Satoshis
		}
	}
	return -1, 0
}

func (n *Node) recordRelayClaimLedger(txID string, inputs []string, p *parsedBRC105Payment, outIdx uint32, paidSats uint64, class string) {
	if n.relayMgr == nil {
		return
	}
	n.relayMgr.claims.Claim(txID, inputs)
	if n.relayMgr.ledgerPath == "" {
		return
	}
	rec := payee.Payment{
		Txid:              txID,
		Beef:              base64.StdEncoding.EncodeToString(p.rawBeef),
		OutputIndex:       outIdx,
		Satoshis:          paidSats,
		DerivationPrefix:  p.pay.DerivationPrefix,
		DerivationSuffix:  p.pay.DerivationSuffix,
		SenderIdentityKey: strings.ToLower(p.effSenderHex),
		Class:             class,
		Inputs:            inputs,
		At:                time.Now().Unix(),
	}
	if line, err := rec.Line(); err == nil {
		_ = appendHubPayeeLedger(n.relayMgr.ledgerPath, line)
	}
}

func (n *Node) internalizeHubBRC29Payment(ctx context.Context, p *parsedBRC105Payment, outIdx uint32, paidSats uint64, class string) error {
	if _, isProtoOnly := n.hostWallet.(*sdkwallet.CompletedProtoWallet); isProtoOnly {
		return nil
	}
	intCtx := nwallet.WithIncomingInternalize(nwallet.WithPreverifiedTx(ctx, p.tx))
	res, err := n.hostWallet.InternalizeAction(intCtx, sdkwallet.InternalizeActionArgs{
		Tx:          p.rawBeef,
		Description: fmt.Sprintf("Hub %s BRC-105 payment (%d sats)", class, paidSats),
		Labels:      []string{"brc105", class},
		Outputs: []sdkwallet.InternalizeOutput{{
			OutputIndex: outIdx,
			Protocol:    sdkwallet.InternalizeProtocolWalletPayment,
			PaymentRemittance: &sdkwallet.Payment{
				DerivationPrefix:  p.preRaw,
				DerivationSuffix:  p.sufRaw,
				SenderIdentityKey: p.senderPub,
			},
		}},
	}, "nektar-hub")
	if err != nil {
		return fmt.Errorf("internalize BRC-29 %s payment: %w", class, err)
	}
	if res == nil || !res.Accepted {
		return fmt.Errorf("hub wallet rejected BRC-29 %s payment", class)
	}
	return nil
}

func appendHubPayeeLedger(path string, line []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600) //nolint:gosec // hub state ledger
	if err != nil {
		return err
	}
	if _, err := f.Write(line); err != nil {
		_ = f.Close()
		return err
	}
	sErr := f.Sync()
	cErr := f.Close()
	return errors.Join(sErr, cErr)
}

func issueBoundedBRC105Prefix(mu *sync.Mutex, m map[string]syncIssuedPrefix, maxEntries int, entry syncIssuedPrefix, now time.Time) string {
	var raw [12]byte
	_, _ = rand.Read(raw[:])
	prefix := base64.StdEncoding.EncodeToString(raw[:])
	mu.Lock()
	if len(m) >= maxEntries {
		for k, v := range m {
			if now.After(v.expires) {
				delete(m, k)
			}
		}
		if len(m) >= maxEntries {
			for k := range m {
				delete(m, k)
				break
			}
		}
	}
	m[prefix] = entry
	mu.Unlock()
	return prefix
}

func consumeBoundedBRC105PrefixFor(mu *sync.Mutex, m map[string]syncIssuedPrefix, ownerLower string) func(string) (uint64, bool) {
	want := strings.ToLower(strings.TrimSpace(ownerLower))
	return func(prefix string) (uint64, bool) {
		mu.Lock()
		defer mu.Unlock()
		rec, ok := m[prefix]
		if !ok {
			return 0, false
		}
		delete(m, prefix)
		if time.Now().After(rec.expires) || (want != "" && rec.owner != "" && rec.owner != want) {
			return 0, false
		}
		return rec.requiredSats, true
	}
}
