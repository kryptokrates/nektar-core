package wallet

import (
	"context"
	"errors"
	"net"
	"strings"
	"time"

	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/chaintracker"
	"github.com/lightwebinc/bcommon/bwallet"
	"github.com/lightwebinc/bcommon/chainview"
	"github.com/lightwebinc/bcommon/feepolicy"
	"github.com/lightwebinc/bcommon/funding"
	"github.com/lightwebinc/bcommon/mint"
	"github.com/lightwebinc/bcommon/nodeapi"
)

// Transaction lifecycle statuses aligned with BRC-100.
const (
	StatusUnsigned          = "unsigned"
	StatusUnprocessed       = "unprocessed"
	StatusNoSend            = "nosend"
	StatusSending           = "sending"
	StatusSubmissionUnknown = "submission_unknown"
	StatusUnproven          = "unproven"
	StatusCompleted         = "completed"
	StatusFailed            = "failed"
	StatusAborted           = "aborted"

	sqlNonSpendableParentStatuses = `'failed','aborted','unsigned','unprocessed','nosend','sending','submission_unknown'`
	sqlPendingTxStatuses          = `'unsigned','unprocessed','nosend','sending','submission_unknown'`
)

// Standard spending baskets plus Nektar's static BRC-43 funding basket.
// Any custom application basket is never auto-spent for fees (per BRC-46 / BRC-100).
const (
	BasketDefault       = "default"
	BasketReserve       = "reserve"
	BasketFuel          = "fuel"
	BasketFunding       = "nektar fund"
	BasketFundingLegacy = "nektar funding"
)

// Key kinds exposed in UTXO listings.
const (
	KeyKindFund   = "fund"   // derived under Nektar bwallet.Profile (nektar fund / nektar-fund, self)
	KeyKindBRC29  = "brc29"  // derived under BRC-29 (wallet payment / purse.Remittance)
	KeyKindCustom = "custom" // basket insertion or external covenant script not auto-signed by wallet
)

const (
	// DefaultMaxUnprovenDepth caps reported/monitored 0-conf chain depth (aligned with Seller MaxUnconfirmedAncestors = 5).
	DefaultMaxUnprovenDepth = 5
	// DefaultSweepChunkInputs caps explicit inputs per sweep chunk transaction.
	DefaultSweepChunkInputs = 300
	// DefaultReservationTTL is how long an unsigned two-phase action lives before AbortAbandoned reclaims it.
	DefaultReservationTTL = 5 * time.Minute
	// DefaultTxCacheSize bounds the in-memory parsed transaction LRU cache (sharded across 64 buckets).
	// Sized conservatively so hydrated transaction object graphs never bloat 1 GiB VPS hosts.
	DefaultTxCacheSize = 4096
	// WalletVersion is returned by BRC-100 GetVersion.
	WalletVersion = "nektar-bwallet-0.2.0"
)

// Standard errors returned by the wallet engine.
var (
	ErrInsufficient     = errors.New("wallet: insufficient spendable funds")
	ErrNoChain          = errors.New("wallet: no chain tracker configured")
	ErrNoSettler        = errors.New("wallet: no transaction broadcaster configured")
	ErrInvalidArgs      = errors.New("wallet: invalid arguments")
	ErrNetworkMismatch  = errors.New("wallet: network mismatch between local and remote wallet")
	ErrSpendRejected    = errors.New("wallet: spend rejected by policy")
	ErrBroadcastUnknown = errors.New("wallet: broadcast outcome unknown (timeout or transport failure)")
	ErrThrottled        = errors.New("wallet: sync throttled")
	ErrDepthExceeded    = errors.New("wallet: unconfirmed ancestor chain depth limit exceeded")
)

type ctxKeyOverrideGuard struct{}
type ctxKeyExternalSpend struct{}
type ctxKeyIncomingInternalize struct{}
type ctxKeyPreverifiedTx struct{}
type ctxKeyAsyncBroadcast struct{}
type ctxKeyAlreadyRelayed struct{}

// WithAlreadyRelayed marks a context as carrying an incoming transaction already synchronously
// relayed to the BSV network (e.g., via Payee-Broadcasts-Once RelayExternalTx), so InternalizeAction
// skips firing a duplicate asynchronous Arcade POST.
func WithAlreadyRelayed(ctx context.Context) context.Context {
	return context.WithValue(ctx, ctxKeyAlreadyRelayed{}, true)
}

func isAlreadyRelayed(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(ctxKeyAlreadyRelayed{}).(bool)
	return v
}

type externalSpendHint struct {
	set      bool
	sweepAll bool
	sats     uint64
}

// WithOverrideGuard marks a context as an explicit operator treasury sweep allowed to bypass SpendGuard.
func WithOverrideGuard(ctx context.Context) context.Context {
	return context.WithValue(ctx, ctxKeyOverrideGuard{}, true)
}

// IsOverrideGuard reports whether ctx carries an explicit SpendGuard override flag.
func IsOverrideGuard(ctx context.Context) bool {
	return isOverrideGuard(ctx)
}

func isOverrideGuard(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(ctxKeyOverrideGuard{}).(bool)
	return v
}

// WithIncomingInternalize marks a context as internalizing a verified incoming third-party transaction
// so relay never debits buyer change against the receiver's SpendGuard.
func WithIncomingInternalize(ctx context.Context) context.Context {
	return context.WithValue(ctx, ctxKeyIncomingInternalize{}, true)
}

func isIncomingInternalize(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(ctxKeyIncomingInternalize{}).(bool)
	return v
}

// WithPreverifiedTx attaches a consensus-SPV-verified *transaction.Transaction to ctx so downstream
// InternalizeBRC29 and Engine.InternalizeAction skip redundant BEEF parsing and spv.Verify passes.
func WithPreverifiedTx(ctx context.Context, tx *transaction.Transaction) context.Context {
	if tx == nil {
		return ctx
	}
	return context.WithValue(ctx, ctxKeyPreverifiedTx{}, tx)
}

// PreverifiedTxFromCtx returns a previously SPV-verified transaction attached to ctx, if any.
func PreverifiedTxFromCtx(ctx context.Context) *transaction.Transaction {
	if ctx == nil {
		return nil
	}
	tx, _ := ctx.Value(ctxKeyPreverifiedTx{}).(*transaction.Transaction)
	return tx
}

// WithAsyncBroadcast enables zero-conf P2P fast-path broadcast on live networks: SpendGuard runs
// synchronously and ARC HTTP submission is dispatched on a bounded background pool.
func WithAsyncBroadcast(ctx context.Context) context.Context {
	return context.WithValue(ctx, ctxKeyAsyncBroadcast{}, true)
}

func isAsyncBroadcast(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(ctxKeyAsyncBroadcast{}).(bool)
	return v
}

func withExternalSpend(ctx context.Context, sats uint64) context.Context {
	return context.WithValue(ctx, ctxKeyExternalSpend{}, externalSpendHint{set: true, sats: sats})
}

func withSweepAllExternalSpend(ctx context.Context) context.Context {
	return context.WithValue(ctx, ctxKeyExternalSpend{}, externalSpendHint{set: true, sweepAll: true})
}

func externalSpendFromCtx(ctx context.Context) externalSpendHint {
	if ctx == nil {
		return externalSpendHint{}
	}
	h, _ := ctx.Value(ctxKeyExternalSpend{}).(externalSpendHint)
	return h
}

// DefaultNetworkFees matches BSV 100 sat/kB economics: 1 sat floor, 20 sat change dust
// (break-even above 148 B P2PKH spend cost + 34 B output creation so zombie <20-sat change
// outputs are never created, while saving up to 80 sats vs the legacy 100-sat threshold),
// and 100 sat/kB max cap. Explicit 1-sat protocol/carrier outputs are unaffected.
var DefaultNetworkFees = mint.Fees{
	Rate:    mint.Rate{Sats: 100, Bytes: 1000},
	Floor:   1,
	Dust:    20,
	MaxRate: mint.Rate{Sats: 1000, Bytes: 1000},
}

// FuelProfile tunes UTXO fan-out and dust consolidation thresholds.
type FuelProfile struct {
	Name                   string
	FuelTarget             int    // desired spendable fuel UTXOs
	FuelSats               uint64 // satoshis per fuel UTXO
	LowWaterPct            int    // replenish when fuel count < FuelTarget * LowWaterPct / 100
	ReserveTarget          int    // desired reserve UTXOs
	ReserveSats            uint64 // satoshis per reserve UTXO
	MaxFanOutOutputs       int    // max outputs per single fan-out tx
	DustThresholdSats      uint64 // outputs below this (in default/fuel) are eligible for consolidation
	DustConsolidateTrigger int    // trigger idle dust consolidation when dust count >= this
	DefaultAcceptDelayed   bool   // throughput hint when caller leaves AcceptDelayedBroadcast nil
}

// StandardFuelProfile is tuned for ordinary agent nodes (64 pre-split coins handle 50x parallel bursts with 0 contention).
func StandardFuelProfile() FuelProfile {
	return FuelProfile{
		Name:                   "standard",
		FuelTarget:             64,
		FuelSats:               2000,
		LowWaterPct:            35,
		ReserveTarget:          4,
		ReserveSats:            50_000,
		MaxFanOutOutputs:       64,
		DustThresholdSats:      5000,
		DustConsolidateTrigger: 200,
		DefaultAcceptDelayed:   false,
	}
}

// ThroughputFuelProfile is tuned for busy Hub or market-maker nodes.
func ThroughputFuelProfile() FuelProfile {
	return FuelProfile{
		Name:                   "throughput",
		FuelTarget:             1024,
		FuelSats:               1500,
		LowWaterPct:            40,
		ReserveTarget:          32,
		ReserveSats:            500_000,
		MaxFanOutOutputs:       512,
		DustThresholdSats:      5000,
		DustConsolidateTrigger: 200,
		DefaultAcceptDelayed:   false,
	}
}

// FuelProfileByName returns ThroughputFuelProfile for "throughput", else StandardFuelProfile.
func FuelProfileByName(name string) FuelProfile {
	if name == "throughput" || name == "high" || name == "hub" {
		return ThroughputFuelProfile()
	}
	return StandardFuelProfile()
}

// SpendGuardCheck is invoked before broadcasting an outgoing transaction.
type SpendGuardCheck func(txid string, feeSats, spendSats uint64, overrideGuard bool) error

// Broadcaster is the streamlined transaction broadcasting and proof-lookup interface.
type Broadcaster interface {
	Name() string
	Broadcast(ctx context.Context, tx *transaction.Transaction) error
	Proof(ctx context.Context, txid string) (*transaction.MerklePath, uint32, bool, error)
}

// BroadcastFunc submits a signed transaction to the network (used for in-memory testchain/tests).
type BroadcastFunc func(ctx context.Context, tx *transaction.Transaction) error

// ProofLookupFunc resolves a mined MerklePath + block height for txid if available.
type ProofLookupFunc func(ctx context.Context, txid string) (*transaction.MerklePath, uint32, bool, error)

// HeaderBytesFunc returns the 80-byte raw block header for height.
type HeaderBytesFunc func(ctx context.Context, height uint32) ([]byte, error)

// MedianTimePastFunc returns the consensus 11-block median time past at the current chain tip.
type MedianTimePastFunc func(ctx context.Context) (uint32, error)

// TxMinedHook is notified when Monitor proves a transaction mined with a verified MerklePath.
type TxMinedHook func(txid string, height uint32, mp *transaction.MerklePath)

// Config configures a pure-Go BRC-100 Engine backed by lightwebinc/bcommon + modernc.org/sqlite.
type Config struct {
	Dir                         string
	InMemoryStore               bool
	Mainnet                     bool
	Originator                  string
	Profile                     bwallet.Profile
	Tracker                     chaintracker.ChainTracker
	HeaderBytes                 HeaderBytesFunc
	MedianTimePast              MedianTimePastFunc
	FeeSource                   feepolicy.Source
	Broadcaster                 Broadcaster
	Chain                       nodeapi.Chain
	WoC                         *nodeapi.WoC
	Broadcast                   BroadcastFunc
	ProofLookup                 ProofLookupFunc
	SpendGuard                  SpendGuardCheck
	SpendGuardCheck             func(feeSats, spendSats uint64) error
	SpendGuardRemainingInterval func() time.Duration
	OnTxMined                   TxMinedHook
	SettleDepth                 int
	FuelProfile                 *FuelProfile
	MaxUnprovenDepth            int
	ReservationTTL              time.Duration
	TxCacheSize                 int
	Logger                      func(format string, args ...any)
}

// TxRecord is one transaction record returned by ListRecentActions / HTTP API / CLI.
type TxRecord struct {
	TxID        string   `json:"txid"`
	Reference   string   `json:"reference,omitempty"`
	Status      string   `json:"status"`
	IsOutgoing  bool     `json:"isOutgoing"`
	Satoshis    int64    `json:"satoshis"`
	FeeSats     uint64   `json:"feeSats"`
	Description string   `json:"description"`
	Labels      []string `json:"labels,omitempty"`
	Version     uint32   `json:"version"`
	LockTime    uint32   `json:"lockTime"`
	BlockHeight uint32   `json:"blockHeight"`
	CreatedAt   int64    `json:"createdAt"`
	UpdatedAt   int64    `json:"updatedAt"`
}

// OutputRecord is one UTXO record returned by ListUTXOs / HTTP API / CLI.
type OutputRecord struct {
	ID                 int64    `json:"id"`
	TxID               string   `json:"txid"`
	Vout               uint32   `json:"vout"`
	Satoshis           uint64   `json:"satoshis"`
	LockingScript      []byte   `json:"-"`
	LockingScriptHex   string   `json:"lockingScriptHex,omitempty"`
	Basket             string   `json:"basket"`
	Spendable          bool     `json:"spendable"`
	Reserved           bool     `json:"reserved,omitempty"`
	KeyKind            string   `json:"keyKind"`
	DerivationPrefix   string   `json:"derivationPrefix,omitempty"`
	DerivationSuffix   string   `json:"derivationSuffix,omitempty"`
	SenderIdentityKey  string   `json:"senderIdentityKey,omitempty"`
	Tags               []string `json:"tags,omitempty"`
	CustomInstructions string   `json:"customInstructions,omitempty"`
	OutputDescription  string   `json:"outputDescription,omitempty"`
	CreatedAt          int64    `json:"createdAt"`
	ParentStatus       string   `json:"parentStatus,omitempty"`
}

// BalanceBreakdown gives full visibility into confirmed, unproven, reserved, and basketed UTXOs.
type BalanceBreakdown struct {
	ConfirmedSats     uint64 `json:"confirmedSats"`
	UnprovenSats      uint64 `json:"unprovenSats"`
	ReservedSats      uint64 `json:"reservedSats"`
	TotalSats         uint64 `json:"totalSats"`
	SpendableSats     uint64 `json:"spendableSats"`
	DepthCappedSats   uint64 `json:"depthCappedSats"`
	UTXOCount         int    `json:"utxoCount"`
	SpendableCount    int    `json:"spendableCount"`
	DepthCappedCount  int    `json:"depthCappedCount"`
	FuelCount         int    `json:"fuelCount"`
	FuelSats          uint64 `json:"fuelSats"`
	ProvenFuelCount   int    `json:"provenFuelCount"`
	UnprovenFuelCount int    `json:"unprovenFuelCount"`
	ProvenFuelSats    uint64 `json:"provenFuelSats"`
	ReserveCount      int    `json:"reserveCount"`
	ReserveSats       uint64 `json:"reserveSats"`
	DefaultCount      int    `json:"defaultCount"`
	DefaultSats       uint64 `json:"defaultSats"`
	FundingCount      int    `json:"fundingCount,omitempty"`
	FundingSats       uint64 `json:"fundingSats,omitempty"`
	CustomCount       int    `json:"customCount"`
	MaxUnprovenDepth  int    `json:"maxUnprovenDepth"`
	PendingTxCount    int    `json:"pendingTxCount"`
}

// SendArgs sends BSV to either a P2PKH address OR a BRC-100 identity public key (BRC-29).
type SendArgs struct {
	ToAddress        string                           `json:"toAddress,omitempty"`
	ToIdentityKey    string                           `json:"toIdentityKey,omitempty"`
	DerivationPrefix string                           `json:"derivationPrefix,omitempty"`
	DerivationSuffix string                           `json:"derivationSuffix,omitempty"`
	Satoshis         uint64                           `json:"satoshis"`
	Description      string                           `json:"description,omitempty"`
	Labels           []string                         `json:"labels,omitempty"`
	ExtraOutputs     []*transaction.TransactionOutput `json:"-"`
	AcceptDelayed    bool                             `json:"acceptDelayed,omitempty"`
	NoSend           bool                             `json:"noSend,omitempty"`
	OverrideGuard    bool                             `json:"overrideGuard,omitempty"`
}

// SendResult returns the signed tx, AtomicBEEF, and BRC-29 remittance.
type SendResult struct {
	TxID              string                   `json:"txid"`
	Satoshis          uint64                   `json:"satoshis"`
	FeeSats           uint64                   `json:"feeSats"`
	InputCount        int                      `json:"inputCount"`
	BEEF              []byte                   `json:"-"`
	BEEFHex           string                   `json:"beefHex,omitempty"`
	Tx                *transaction.Transaction `json:"-"`
	DerivationPrefix  string                   `json:"derivationPrefix,omitempty"`
	DerivationSuffix  string                   `json:"derivationSuffix,omitempty"`
	SenderIdentityKey string                   `json:"senderIdentityKey,omitempty"`
	OutputIndex       uint32                   `json:"outputIndex"`
}

// SweepArgs sweeps spendable UTXOs across default, reserve, fuel, and funding baskets
// (and optionally unspent PushDrop carrier funding slots in BasketCarriers per Paper 009 §3).
type SweepArgs struct {
	ToAddress       string `json:"toAddress,omitempty"`
	ToIdentityKey   string `json:"toIdentityKey,omitempty"`
	WireURL         string `json:"wireUrl,omitempty"`
	Description     string `json:"description,omitempty"`
	MaxPerTx        int    `json:"maxPerTx,omitempty"`
	OverrideGuard   bool   `json:"overrideGuard,omitempty"`
	IncludeCarriers bool   `json:"includeCarriers,omitempty"` // recover net-positive (>20 sat) BasketCarriers slots
	RevokeCarriers  bool   `json:"revokeCarriers,omitempty"`  // Paper 009 §3 kill-switch: also spend 1-sat carrier slots
	DryRun          bool   `json:"dryRun,omitempty"`          // read-only fee/chunk simulation with zero DB writes or broadcasts
}

// PendingBRC29Record durably persists BRC-29 derivation nonces before broadcasting desktop fund/sweep txs.
type PendingBRC29Record struct {
	ID               int64  `json:"id"`
	Direction        string `json:"direction"` // "fund" | "sweep"
	WireURL          string `json:"wireUrl,omitempty"`
	CounterpartyPub  string `json:"counterpartyPub"`
	DerivationPrefix string `json:"derivationPrefix"`
	DerivationSuffix string `json:"derivationSuffix"`
	LockingScriptHex string `json:"lockingScriptHex,omitempty"`
	Satoshis         uint64 `json:"satoshis"`
	TxID             string `json:"txid,omitempty"`
	OutputIndex      uint32 `json:"outputIndex"`
	AtomicBEEF       []byte `json:"-"`
	Status           string `json:"status"` // "pending" | "done" | "failed"
	CreatedAt        int64  `json:"createdAt"`
	UpdatedAt        int64  `json:"updatedAt"`
}

// PaymentRemittance holds BRC-29 derivation metadata for one payment output.
type PaymentRemittance struct {
	TxID              string `json:"txid"`
	OutputIndex       uint32 `json:"outputIndex"`
	DerivationPrefix  string `json:"derivationPrefix"`
	DerivationSuffix  string `json:"derivationSuffix"`
	SenderIdentityKey string `json:"senderIdentityKey"`
}

// SweepResult summarizes one or more sweep transactions.
type SweepResult struct {
	DryRun              bool                       `json:"dryRun,omitempty"`
	ChunkCount          int                        `json:"chunkCount"`
	TxIDs               []string                   `json:"txids"`
	SweptSats           uint64                     `json:"sweptSats"`
	TotalFeeSats        uint64                     `json:"totalFeeSats"`
	InputsSwept         int                        `json:"inputsSwept"`
	SkippedDustCount    int                        `json:"skippedDustCount,omitempty"`
	SkippedDustSats     uint64                     `json:"skippedDustSats,omitempty"`
	LockedCovenantCount int                        `json:"lockedCovenantCount,omitempty"`
	LockedCovenantSats  uint64                     `json:"lockedCovenantSats,omitempty"`
	BEEFs               [][]byte                   `json:"-"`
	Txs                 []*transaction.Transaction `json:"-"`
	DerivationPrefix    string                     `json:"derivationPrefix,omitempty"`
	DerivationSuffix    string                     `json:"derivationSuffix,omitempty"`
	SenderIdentityKey   string                     `json:"senderIdentityKey,omitempty"`
	OutputIndices       []uint32                   `json:"outputIndices,omitempty"`
	Remittances         []PaymentRemittance        `json:"remittances,omitempty"`
}

// ConsolidateArgs merges fragmented small UTXOs into clean reserve outputs.
type ConsolidateArgs struct {
	BelowSats     uint64 `json:"belowSats,omitempty"`
	MaxInputs     int    `json:"maxInputs,omitempty"`
	TargetBasket  string `json:"targetBasket,omitempty"`
	ExcludeFuel   bool   `json:"excludeFuel,omitempty"`
	OverrideGuard bool   `json:"overrideGuard,omitempty"`
}

// ConsolidateResult reports a UTXO consolidation pass.
type ConsolidateResult struct {
	TxID         string `json:"txid,omitempty"`
	MergedCount  int    `json:"mergedCount"`
	OutputSats   uint64 `json:"outputSats"`
	FeeSats      uint64 `json:"feeSats"`
	TargetBasket string `json:"targetBasket"`
}

// ImportResult summarizes a BEEF or txid import.
type ImportResult struct {
	TxID    string `json:"txid"`
	Outputs int    `json:"outputs"`
	Sats    uint64 `json:"sats"`
	Mined   bool   `json:"mined"`
	Height  uint32 `json:"height"`
}

// SyncReport summarizes a Monitor reconciliation pass.
// PendingDeposit describes an incoming external deposit seen at FundAddress() that could not yet
// be SPV-internalized (for example, awaiting block confirmation or ancestor BEEF proof).
type PendingDeposit struct {
	TxID   string `json:"txid"`
	Vout   uint32 `json:"vout"`
	Sats   uint64 `json:"sats"`
	Height uint32 `json:"height"`
	Reason string `json:"reason"`
}

type SyncReport struct {
	AddedOutputs    int              `json:"addedOutputs"`
	ProvedTxs       int              `json:"provedTxs"`
	SentWaiting     int              `json:"sentWaiting"`
	AbortedStale    int              `json:"abortedStale"`
	PrunedSpent     int              `json:"prunedSpent"`
	PendingExternal []PendingDeposit `json:"pendingExternal,omitempty"`
}

// IsSpendingBasket reports whether basket is part of the wallet's spendable balance.
func IsSpendingBasket(basket string) bool {
	return basket == BasketDefault || basket == BasketReserve || basket == BasketFuel || basket == BasketFunding || basket == BasketFundingLegacy
}

// SafeAtomicBEEF encodes tx as a strict BRC-95 AtomicBEEF via lightwebinc/bcommon/funding.BEEF
// (refusing placeholder parents that carry zero inputs).
func SafeAtomicBEEF(tx *transaction.Transaction) ([]byte, error) {
	return funding.BEEF(tx)
}

// CountUnminedAncestors returns the maximum unconfirmed ancestor chain depth beneath tx (0 if tx or all
// direct inputs are mined), capped at maxCap to avoid unbounded recursion on deep graphs.
func CountUnminedAncestors(tx *transaction.Transaction, maxCap int) int {
	if tx == nil || tx.MerklePath != nil {
		return 0
	}
	if maxCap <= 0 {
		maxCap = DefaultMaxUnprovenDepth + 2
	}
	var walk func(t *transaction.Transaction, depth int, seen map[string]bool) int
	walk = func(t *transaction.Transaction, depth int, seen map[string]bool) int {
		if t == nil || t.MerklePath != nil || depth >= maxCap {
			return depth
		}
		best := depth
		for _, in := range t.Inputs {
			if in == nil || in.SourceTransaction == nil || in.SourceTransaction.MerklePath != nil {
				continue
			}
			id := in.SourceTransaction.TxID().String()
			if seen[id] {
				continue
			}
			seen[id] = true
			if d := walk(in.SourceTransaction, depth+1, seen); d > best {
				best = d
			}
			delete(seen, id)
		}
		return best
	}
	return walk(tx, 0, make(map[string]bool))
}

// ComputeTxFee computes sum(inputs) - sum(outputs) when SourceTransaction outputs are populated.
func ComputeTxFee(tx *transaction.Transaction) uint64 {
	if tx == nil {
		return 0
	}
	var inSum uint64
	for _, in := range tx.Inputs {
		if in == nil {
			return 0
		}
		out := in.SourceTxOutput()
		if out == nil {
			return 0
		}
		inSum += out.Satoshis
	}
	outSum := tx.TotalOutputSatoshis()
	if inSum < outSum {
		return 0
	}
	return inSum - outSum
}

// IsAlreadyKnownBroadcastError reports whether err indicates the transaction is already accepted
// in the network mempool or chain.
func IsAlreadyKnownBroadcastError(err error) bool {
	if err == nil {
		return false
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "already in mempool") ||
		strings.Contains(low, "already known") ||
		strings.Contains(low, "txn-already-known") ||
		strings.Contains(low, "transaction already in block chain")
}

// ErrWalletUserDeclined is returned when the user explicitly declines or cancels an interactive
// signing/spending prompt inside BSV Desktop / Metanet Desktop (mapped to BRC-326 permission-denied).
var ErrWalletUserDeclined = errors.New("wallet: user declined action in BSV Desktop")

// IsWalletUserDeclinedError reports whether err indicates an explicit human refusal or cancellation
// in an external BRC-100 wallet (such as clicking Deny in BSV Desktop).
func IsWalletUserDeclinedError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrWalletUserDeclined) {
		return true
	}
	low := strings.ToLower(err.Error())
	for _, tok := range []string{
		"err_user_rejected",
		"user rejected",
		"user declined",
		"declined by user",
		"rejected by user",
		"action cancelled",
		"action canceled",
		"user cancelled",
		"user canceled",
		"permission denied by user",
		"spending authorization denied",
		"status 403",
		"http 403",
	} {
		if strings.Contains(low, tok) {
			return true
		}
	}
	return false
}

// IsUncertainBroadcastError reports whether err is a timeout, canceled context, network transport
// failure, rate-limit (429), or 5xx response where the transaction MAY have been accepted by the
// network. Definite network refusals classified by bcommon/chainview and explicit user declines return false.
func IsUncertainBroadcastError(err error) bool {
	if err == nil {
		return false
	}
	if IsWalletUserDeclinedError(err) {
		return false
	}
	if errors.Is(err, ErrBroadcastUnknown) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return true
	}
	if _, ok := errors.AsType[net.Error](err); ok {
		return true
	}
	if _, refused := chainview.RefusedAnswer(err); refused {
		return false
	}
	low := strings.ToLower(err.Error())
	for _, tok := range []string{
		"timeout", "deadline exceeded", "eof", "connection reset", "connection refused",
		"broken pipe", "http 5", "status 5", "http 429", "status 429",
		"too many requests", "service unavailable", "bad gateway", "gateway timeout",
		"temporary failure", "context canceled",
	} {
		if strings.Contains(low, tok) {
			return true
		}
	}
	return false
}

const walletSchemaSQL = `
CREATE TABLE IF NOT EXISTS wallet_txs (
	id             INTEGER PRIMARY KEY AUTOINCREMENT,
	txid           TEXT NOT NULL DEFAULT '',
	reference      TEXT NOT NULL UNIQUE,
	status         TEXT NOT NULL,
	is_outgoing    INTEGER NOT NULL DEFAULT 1,
	satoshis       INTEGER NOT NULL DEFAULT 0,
	external_spend INTEGER NOT NULL DEFAULT 0,
	fee_sats       INTEGER NOT NULL DEFAULT 0,
	description    TEXT NOT NULL DEFAULT '',
	labels_json    TEXT NOT NULL DEFAULT '[]',
	raw_tx         BLOB,
	atomic_beef    BLOB,
	pending_json   TEXT NOT NULL DEFAULT '',
	bump           BLOB,
	block_height     INTEGER NOT NULL DEFAULT 0,
	block_hash       TEXT NOT NULL DEFAULT '',
	merkle_root      TEXT NOT NULL DEFAULT '',
	last_checked_tip INTEGER NOT NULL DEFAULT 0,
	version          INTEGER NOT NULL DEFAULT 1,
	lock_time      INTEGER NOT NULL DEFAULT 0,
	created_at     INTEGER NOT NULL,
	updated_at     INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_wallet_txs_txid ON wallet_txs(txid) WHERE txid != '';
CREATE INDEX IF NOT EXISTS idx_wallet_txs_status_updated ON wallet_txs(status, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_wallet_txs_created ON wallet_txs(created_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS wallet_outputs (
	id                  INTEGER PRIMARY KEY AUTOINCREMENT,
	tx_row_id           INTEGER NOT NULL DEFAULT 0,
	txid                TEXT NOT NULL,
	vout                INTEGER NOT NULL,
	satoshis            INTEGER NOT NULL,
	locking_script      BLOB NOT NULL,
	basket              TEXT NOT NULL DEFAULT 'default',
	spendable           INTEGER NOT NULL DEFAULT 1,
	reserved_by_tx_id   INTEGER NOT NULL DEFAULT 0,
	spent_by_tx_id      INTEGER NOT NULL DEFAULT 0,
	utxo_status         TEXT NOT NULL DEFAULT 'unproven',
	key_kind            TEXT NOT NULL DEFAULT 'fund',
	derivation_prefix   TEXT NOT NULL DEFAULT '',
	derivation_suffix   TEXT NOT NULL DEFAULT '',
	sender_identity_key TEXT NOT NULL DEFAULT '',
	tags_json           TEXT NOT NULL DEFAULT '[]',
	custom_instructions TEXT NOT NULL DEFAULT '',
	output_description  TEXT NOT NULL DEFAULT '',
	is_coinbase         INTEGER NOT NULL DEFAULT 0,
	block_height        INTEGER NOT NULL DEFAULT 0,
	unproven_depth      INTEGER NOT NULL DEFAULT 0,
	created_at          INTEGER NOT NULL,
	UNIQUE(txid, vout)
);
CREATE INDEX IF NOT EXISTS idx_wallet_outputs_unspent ON wallet_outputs(basket, reserved_by_tx_id, utxo_status, satoshis) WHERE spendable = 1;
CREATE INDEX IF NOT EXISTS idx_wallet_outputs_reserved ON wallet_outputs(reserved_by_tx_id) WHERE reserved_by_tx_id != 0;
CREATE INDEX IF NOT EXISTS idx_wallet_outputs_spent ON wallet_outputs(spent_by_tx_id) WHERE spent_by_tx_id != 0;
CREATE INDEX IF NOT EXISTS idx_wallet_outputs_tx_row ON wallet_outputs(tx_row_id);

CREATE TABLE IF NOT EXISTS nektar_pending_brc29 (
	id                  INTEGER PRIMARY KEY AUTOINCREMENT,
	direction           TEXT NOT NULL,
	wire_url            TEXT NOT NULL DEFAULT '',
	counterparty_pub    TEXT NOT NULL,
	derivation_prefix   TEXT NOT NULL,
	derivation_suffix   TEXT NOT NULL,
	locking_script_hex  TEXT NOT NULL DEFAULT '',
	satoshis            INTEGER NOT NULL DEFAULT 0,
	tx_id               TEXT NOT NULL DEFAULT '',
	output_index        INTEGER NOT NULL DEFAULT 0,
	atomic_beef         BLOB,
	status              TEXT NOT NULL DEFAULT 'pending',
	created_at          INTEGER NOT NULL,
	updated_at          INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_pending_brc29_status ON nektar_pending_brc29(status, id ASC);
`
