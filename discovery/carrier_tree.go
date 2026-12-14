package discovery

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/funding"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/chain"
	"github.com/kryptokrates/nektar-core/store"
	nwallet "github.com/kryptokrates/nektar-core/wallet"
)

const (
	// DefaultFundingTreeWidth pre-mints 31 equal-valued 1-sat outputs per funding.Tree
	// (31 carrier slots + 1 P2PKH change output = 32 total tx outputs == bstack.MaxUnminedFundingTreeOutputs,
	// giving ~4x carrier capacity per unmined hop while downsizing to 8..16 on <1,500-sat micro-wallets).
	DefaultFundingTreeWidth = bstack.MaxUnminedFundingTreeOutputs - 1
	// DefaultFundingTreeAheadThreshold pre-mints the next funding.Tree at <=25% remaining slots (7 outputs).
	DefaultFundingTreeAheadThreshold = DefaultFundingTreeWidth / 4
	carrierTreeKVKey                 = "carrier_funding_tree_bcommon_v2"
)

// FundingTreeRecord projects a LightBSV funding.Tree for status/diagnostic callers.
type FundingTreeRecord struct {
	TxID      string   `json:"txid"`
	BEEFHex   string   `json:"beefHex"`
	Vouts     []uint32 `json:"vouts"`
	NextIndex int      `json:"nextIndex"`
	Mined     bool     `json:"mined"`
	CreatedAt int64    `json:"createdAt"`
}

// FundingTreeState projects the active, ahead, and retired LightBSV funding.Tree records.
type FundingTreeState struct {
	Active  *FundingTreeRecord   `json:"active,omitempty"`
	Ahead   *FundingTreeRecord   `json:"ahead,omitempty"`
	Retired []*FundingTreeRecord `json:"retired,omitempty"`
}

// CarrierTreeManager wraps bstack.CarrierPostage (lightwebinc/bcommon/producer.Trees + bcommon/funding.Tree)
// for Nektar market carrier postage (`tm_nektar_*`).
type CarrierTreeManager struct {
	warmMu    sync.Mutex
	postage   *bstack.CarrierPostage
	port      *chain.Port
	db        *store.DB
	signer    *nwallet.MarketSigner
	width     int
	sponsorFn func(ctx context.Context, fundLock *script.Script, count int) (*transaction.Transaction, *transaction.MerklePath, uint32, error)
}

// NewCarrierTreeManager initializes a CarrierTreeManager backed directly by bcommon/producer.Trees.
func NewCarrierTreeManager(port *chain.Port, db *store.DB, signer *nwallet.MarketSigner) *CarrierTreeManager {
	var idPub string
	if signer != nil {
		idPub = signer.PubHex()
	} else if port != nil {
		idPub = port.IdentityPubHex()
	}

	treeWidth := DefaultFundingTreeWidth
	if port != nil && port.Network() == "memory" {
		// Synthetic in-memory testchains stamp MerklePaths synchronously on broadcast, so module.go's
		// unmined 32-output bound never applies and 256-slot trees avoid mid-burst rollover txs.
		treeWidth = 256
	}
	m := &CarrierTreeManager{
		port:   port,
		db:     db,
		signer: signer,
		width:  treeWidth,
	}

	m.postage = bstack.NewCarrierPostage(bstack.CarrierPostageConfig{
		IdentityPubHex: idPub,
		Params:         bstack.MarketCarrierParams,
		Topic:          "tm_nektar",
		Width:          treeWidth,
		Ahead:          DefaultFundingTreeAheadThreshold,
		Fund:           m.fundCarrierTree,
		LookupProof: func(ctx context.Context, txid string) (*transaction.MerklePath, uint32, bool) {
			if m.port == nil {
				return nil, 0, false
			}
			return m.port.Proof(ctx, txid)
		},
		LookupProofLocal: func(ctx context.Context, txid string) (*transaction.MerklePath, uint32, bool) {
			if m.port == nil {
				return nil, 0, false
			}
			return m.port.ProofLocal(ctx, txid)
		},
		VerifyRoot: func(ctx context.Context, root *chainhash.Hash, height uint32) bool {
			if m.port == nil || m.port.Tracker() == nil {
				return true
			}
			ok, err := m.port.Tracker().IsValidRootForHeight(ctx, root, height)
			return err == nil && ok
		},
		LoadState: func() (bstack.PersistedCarrierTrees, bool) {
			var st bstack.PersistedCarrierTrees
			if db == nil {
				return st, false
			}
			ok, err := db.GetJSON(carrierTreeKVKey, &st)
			return st, err == nil && ok
		},
		SaveState: func(st bstack.PersistedCarrierTrees) error {
			if db == nil {
				return nil
			}
			return db.SetJSON(carrierTreeKVKey, st)
		},
		SaveFlushInterval: 100 * time.Millisecond,
	})
	if m.port != nil {
		m.port.OnTxMined(func(txid string, height uint32, mp *transaction.MerklePath) {
			m.OnTxMined(txid, height, mp)
		})
	}
	return m
}

func (m *CarrierTreeManager) fundCarrierTree(ctx context.Context, fundLock *script.Script, count int) (*transaction.Transaction, *transaction.MerklePath, uint32, error) {
	if m.port == nil {
		return nil, nil, 0, errors.New("discovery: chain port required to fund carrier tree")
	}
	if count <= 0 {
		count = m.width
	}
	// Each nk\x02 slot locks 1 satoshi (31 slots + ~135 sat relay fee ≈ 166 sats total),
	// so any wallet with >= 350 sats safely mints the full 31-slot width in a single unmined
	// hop (staying within live Hub MaxUnminedFundingTreeDepth=3 and 1-tree-per-mined-UTXO limits).
	if bal, err := m.port.BalanceChecked(ctx); err == nil && bal > 0 {
		switch {
		case bal < 220 && count > 8:
			count = 8
		case bal < 350 && count > 16:
			count = 16
		case bal < 5000 && count > bstack.MaxUnminedFundingTreeOutputs-1:
			count = bstack.MaxUnminedFundingTreeOutputs - 1
		}
	}
	if m.port.Network() != "memory" && count >= bstack.MaxUnminedFundingTreeOutputs {
		count = bstack.MaxUnminedFundingTreeOutputs - 1
	}
	outputs := make([]*transaction.TransactionOutput, count)
	for i := range outputs {
		outputs[i] = &transaction.TransactionOutput{Satoshis: 1, LockingScript: fundLock}
	}
	treeMeta := nwallet.ActionFundCarrierTree(count)
	treeSpec := &nwallet.OutputTagSpec{
		Basket:             nwallet.BasketCarriers,
		Tags:               []string{"carrier", "slot"},
		CustomInstructions: fmt.Sprintf(`{"v":2,"kind":"carrier-slot","width":%d}`, count),
		ApplyToAll:         true,
	}
	fundTx, _, feeSats, spendSats, err := m.port.BuildFundedTxWithBasket(ctx, outputs, treeMeta.Description, treeMeta.Labels, treeSpec)
	if err != nil {
		// 0-sat cold-start seller onboarding: automatically claim a 4-slot starter nk\x02 funding tree
		// from Hub/Spine `POST /v1/postage/sponsor` when local balance is 0 sats!
		if m.sponsorFn != nil && isInsufficientFundsForCarrier(err) {
			if stx, smp, sh, sErr := m.sponsorFn(ctx, fundLock, 4); sErr == nil && stx != nil {
				return stx, smp, sh, nil
			}
		}
		return nil, nil, 0, fmt.Errorf("discovery: build M=%d funding tree: %w", count, err)
	}
	bcastCtx := ctx
	if bstack.IsBackgroundTreeRefill(ctx) && m.port.Network() != "memory" && m.port.Network() != "regtest" {
		bcastCtx = nwallet.WithAsyncBroadcast(ctx)
	}
	if _, bErr := m.port.Broadcast(bcastCtx, fundTx, feeSats, spendSats); bErr != nil {
		return nil, nil, 0, fmt.Errorf("discovery: broadcast M=%d funding tree: %w", count, bErr)
	}
	var mp *transaction.MerklePath
	var h uint32
	if fundTx.MerklePath != nil {
		mp = fundTx.MerklePath
		h = mp.BlockHeight
	}
	return fundTx, mp, h, nil
}

func (m *CarrierTreeManager) walletInterface() (sdkwallet.Interface, string, error) {
	if m.signer != nil && (m.port == nil || m.port.WalletMode() != "client") {
		pw, err := m.signer.ProtoWallet()
		return pw, m.signer.PubHex(), err
	}
	if m.port != nil && m.port.WalletInterface() != nil {
		return m.port.WalletInterface(), m.port.IdentityPubHex(), nil
	}
	if m.signer != nil {
		pw, err := m.signer.ProtoWallet()
		return pw, m.signer.PubHex(), err
	}
	return nil, "", errors.New("discovery: carrier tree requires BRC-100 wallet or signing key")
}

// PostageDepth returns total remaining nk\x02 carrier slots across active and Held trees.
func (m *CarrierTreeManager) PostageDepth() int {
	if m == nil || m.postage == nil {
		return 0
	}
	return m.postage.PostageDepth()
}

// WarmStock pre-warms the active funding.Tree on boot so the first MintCarrier allocates in memory.
func (m *CarrierTreeManager) WarmStock(ctx context.Context) error {
	if m == nil || m.postage == nil {
		return errors.New("discovery: carrier tree requires chain port and signing key")
	}
	m.warmMu.Lock()
	defer m.warmMu.Unlock()
	if m.postage.PostageDepth() > 0 {
		return nil
	}
	pw, idPubHex, err := m.walletInterface()
	if err != nil {
		return err
	}
	fundLock, err := m.deriveLock(ctx, pw)
	if err != nil {
		return err
	}
	tx, mp, h, err := m.fundCarrierTree(ctx, fundLock, m.width)
	if err != nil {
		return err
	}
	beefHex, err := funding.KeepBEEF(tx, mp)
	if err != nil {
		return err
	}
	rec := funding.Tree{
		IdentityKeyHex: idPubHex,
		Txid:           tx.TxID().String(),
		RawHex:         tx.Hex(),
		BumpHex:        funding.BumpHex(mp),
		BeefHex:        beefHex,
		Height:         h,
		Sats:           1,
		Count:          uint32(countMatchingLock(tx, *fundLock)),
		Next:           0,
		Funder:         "wallet",
	}
	return m.holdWarmTree(rec)
}

func (m *CarrierTreeManager) deriveLock(ctx context.Context, pw sdkwallet.Interface) (*script.Script, error) {
	return bstack.DeriveCarrierFundingLock(ctx, pw, bstack.MarketCarrierParams)
}

// MintCarrier encodes MarketPayload as canonical CBOR and mints a PushDrop carrier via bstack.CarrierPostage.
func (m *CarrierTreeManager) MintCarrier(ctx context.Context, p bstack.MarketPayload) ([]byte, string, string, error) {
	if m == nil || m.postage == nil {
		return nil, "", "", errors.New("discovery: carrier tree requires chain port and signing key")
	}
	cborBytes, err := bstack.EncodePayload(p)
	if err != nil {
		return nil, "", "", err
	}
	pw, _, err := m.walletInterface()
	if err != nil {
		return nil, "", "", err
	}
	return m.postage.MintCarrier(ctx, pw, cborBytes)
}

// RetractCarrier executes the 1BSV kill-switch sweep spending (treeTxID, vout).
func (m *CarrierTreeManager) RetractCarrier(ctx context.Context, treeTxID string, vout uint32) (string, []byte, error) {
	if m == nil || m.postage == nil {
		return "", nil, errors.New("discovery: carrier tree requires chain port and signing key")
	}
	pw, _, err := m.walletInterface()
	if err != nil {
		return "", nil, err
	}
	return m.postage.RetractSlot(ctx, pw, treeTxID, vout)
}

// OnTxMined attaches a verified BUMP to any held funding.Tree matching txid.
func (m *CarrierTreeManager) OnTxMined(txid string, height uint32, mp *transaction.MerklePath) {
	if m != nil && m.postage != nil {
		m.postage.OnTxMined(txid, height, mp)
	}
}

// HandleReorg strips cached BUMPs at or above forkHeight.
func (m *CarrierTreeManager) HandleReorg(forkHeight uint32) {
	if m != nil && m.postage != nil {
		m.postage.HandleReorg(forkHeight)
	}
}

// Close drains background Ahead mints cleanly.
func (m *CarrierTreeManager) Close() {
	if m == nil || m.postage == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	m.postage.Close(ctx)
}

// State returns a snapshot of the active, ahead, and retired funding trees.
func (m *CarrierTreeManager) State() FundingTreeState {
	if m == nil || m.postage == nil {
		return FundingTreeState{}
	}
	cur, held, hist := m.postage.Snapshot()
	var out FundingTreeState
	if cur != nil {
		out.Active = toFundingTreeRecord(*cur)
	}
	if len(held) > 0 {
		out.Ahead = toFundingTreeRecord(held[0])
	}
	for _, h := range hist {
		if cur != nil && h.Txid == cur.Txid {
			continue
		}
		out.Retired = append(out.Retired, toFundingTreeRecord(h))
	}
	return out
}

func toFundingTreeRecord(t funding.Tree) *FundingTreeRecord {
	vouts := make([]uint32, t.Count)
	for i := range vouts {
		vouts[i] = uint32(i)
	}
	beefHex := t.BeefHex
	if beefHex == "" && t.RawHex != "" {
		if tx, err := funding.Rebuild(t.RawHex, t.BumpHex, ""); err == nil && tx != nil {
			if b, bErr := tx.AtomicBEEF(false); bErr == nil {
				beefHex = hex.EncodeToString(b)
			}
		}
	}
	return &FundingTreeRecord{
		TxID:      t.Txid,
		BEEFHex:   beefHex,
		Vouts:     vouts,
		NextIndex: int(t.Next),
		Mined:     t.BumpHex != "",
	}
}

func countMatchingLock(tx *transaction.Transaction, lock []byte) int {
	n := 0
	for _, o := range tx.Outputs {
		if o != nil && o.LockingScript != nil && string(*o.LockingScript) == string(lock) {
			n++
		}
	}
	return n
}

func (m *CarrierTreeManager) holdWarmTree(rec funding.Tree) error {
	return m.postage.HoldTree(rec)
}

// AdvancePastOutpoint advances the active carrier slot cursor past a Hub-reported consumed outpoint
// ("<txid>.<vout>") and flushes state synchronously (post-SIGKILL 100ms group-commit self-healing).
func (m *CarrierTreeManager) AdvancePastOutpoint(fundingOutpoint string) bool {
	if m == nil || m.postage == nil {
		return false
	}
	return m.postage.AdvancePastOutpoint(fundingOutpoint)
}

// CarrierTree returns (lazily initializing) the Service's persistent CarrierTreeManager.
func (s *Service) CarrierTree(signer *nwallet.MarketSigner) *CarrierTreeManager {
	if signer == nil {
		signer = s.signer
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.carrierTree == nil {
		var port *chain.Port
		var db *store.DB
		if s.mem != nil {
			port = s.mem.Chain()
			db = s.mem.DB()
		}
		s.carrierTree = NewCarrierTreeManager(port, db, signer)
		s.carrierTree.sponsorFn = s.RequestSponsoredPostage
	}
	return s.carrierTree
}

// MarketPostageDepth returns remaining carrier slots in the market postage tree without triggering lazy initialization.
func (s *Service) MarketPostageDepth() int {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	ct := s.carrierTree
	s.mu.Unlock()
	if ct == nil || ct.postage == nil {
		return 0
	}
	return ct.postage.PostageDepth()
}

// Close drains any background CarrierPostage Ahead warm-up goroutines cleanly before wallet/DB shutdown.
func (s *Service) Close(ctx context.Context) {
	if s == nil {
		return
	}
	s.mu.Lock()
	ct := s.carrierTree
	s.mu.Unlock()
	if ct != nil && ct.postage != nil {
		ct.postage.Close(ctx)
	}
}
