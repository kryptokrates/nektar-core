package wallet

import (
	"context"
	"encoding/hex"
	"errors"
	"sync"
	"testing"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/template/p2pkh"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/testchain"
	"pgregory.net/rapid"
)

type walletAccountingSM struct {
	ctx        context.Context
	tc         *testchain.Chain
	tcMu       *sync.Mutex
	eng        *Engine
	failMode   string // "ok" | "reject" | "unknown"
	destScript []byte
	mintedSats uint64
	sentSats   uint64
	feeSats    uint64
	pending    map[string]struct {
		spend uint64
		fee   uint64
		state string // "nosend" | "unknown"
	}
}

type coinbaseDispenser struct {
	mu      sync.Mutex
	tc      *testchain.Chain
	addr    string
	lockHex string
	used    map[string]bool
	queue   []string
}

func newCoinbaseDispenser(t *testing.T, addr, lockHex string) *coinbaseDispenser {
	t.Helper()
	tc := testchain.New(1)
	// Mine Maturity+1 blocks once so every subsequent rapid check only needs 1 block (O(1)).
	if _, err := tc.Generate(testchain.Maturity+1, addr); err != nil {
		t.Fatalf("testchain.Generate initial maturity: %v", err)
	}
	d := &coinbaseDispenser{
		tc:      tc,
		addr:    addr,
		lockHex: lockHex,
		used:    make(map[string]bool),
	}
	for _, txid := range tc.Txids() {
		tx := tc.Tx(txid)
		if tx != nil && len(tx.Outputs) > 0 && tx.Outputs[0].LockingScript != nil && tx.Outputs[0].LockingScript.String() == lockHex {
			d.queue = append(d.queue, txid)
		}
	}
	return d
}

func (d *coinbaseDispenser) nextMature(t *rapid.T) (*transaction.Transaction, *transaction.MerklePath, uint32) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for {
		tip := d.tc.Height()
		for len(d.queue) > 0 {
			txid := d.queue[0]
			mp, h, ok := d.tc.Proof(txid)
			if !ok || h+testchain.Maturity > tip {
				break
			}
			d.queue = d.queue[1:]
			if d.used[txid] {
				continue
			}
			d.used[txid] = true
			return d.tc.Tx(txid), mp, h
		}
		before := len(d.tc.Txids())
		if _, err := d.tc.Generate(1, d.addr); err != nil {
			t.Fatalf("testchain.Generate(+1): %v", err)
		}
		all := d.tc.Txids()
		for _, txid := range all[before:] {
			tx := d.tc.Tx(txid)
			if tx != nil && len(tx.Outputs) > 0 && tx.Outputs[0].LockingScript != nil && tx.Outputs[0].LockingScript.String() == d.lockHex {
				d.queue = append(d.queue, txid)
			}
		}
	}
}

func (m *walletAccountingSM) BuildNoSend(t *rapid.T) {
	amt := rapid.Uint64Range(100, 3000).Draw(t, "spendSats")
	noSend := true
	// Single-goroutine state machine: bound reserveMemoryUTXOsWithWait when all UTXOs are
	// intentionally parked in un-sent NoSend transactions by this same state machine.
	callCtx, cancel := context.WithTimeout(m.ctx, 20*time.Millisecond)
	defer cancel()
	res, err := m.eng.CreateAction(callCtx, sdkwallet.CreateActionArgs{
		Description: "rapid nosend payment",
		Outputs: []sdkwallet.CreateActionOutput{{
			LockingScript:     m.destScript,
			Satoshis:          amt,
			OutputDescription: "rapid recipient",
		}},
		Options: &sdkwallet.CreateActionOptions{NoSend: &noSend},
	}, "")
	if errors.Is(err, ErrInsufficient) || errors.Is(err, context.DeadlineExceeded) || errors.Is(callCtx.Err(), context.DeadlineExceeded) {
		return
	}
	if err != nil {
		t.Fatalf("CreateAction NoSend(%d): %v", amt, err)
	}
	txid := res.Txid.String()
	var fee uint64
	if qErr := m.eng.sqlDB.QueryRowContext(m.ctx, `SELECT fee_sats FROM wallet_txs WHERE txid = ?`, txid).Scan(&fee); qErr != nil {
		t.Fatalf("query fee_sats for %s: %v", txid, qErr)
	}
	m.pending[txid] = struct {
		spend uint64
		fee   uint64
		state string
	}{spend: amt, fee: fee, state: "nosend"}
}

func (m *walletAccountingSM) BroadcastNoSendOK(t *rapid.T) {
	txid := m.pickPendingByState(t, "nosend")
	if txid == "" {
		return
	}
	m.failMode = "ok"
	if err := m.eng.SendNoSendTx(m.ctx, txid); err != nil {
		t.Fatalf("SendNoSendTx(%s) ok: %v", txid, err)
	}
	p := m.pending[txid]
	delete(m.pending, txid)
	m.sentSats += p.spend
	m.feeSats += p.fee
}

func (m *walletAccountingSM) AbortNoSend(t *rapid.T) {
	txid := m.pickPendingByState(t, "nosend")
	if txid == "" {
		return
	}
	if err := m.eng.AbortNoSendByTxID(m.ctx, txid); err != nil {
		t.Fatalf("AbortNoSendByTxID(%s): %v", txid, err)
	}
	delete(m.pending, txid)
}

func (m *walletAccountingSM) MarkUnknown(t *rapid.T) {
	txid := m.pickPendingByState(t, "nosend")
	if txid == "" {
		return
	}
	if err := m.eng.MarkSubmissionUnknown(m.ctx, txid); err != nil {
		t.Fatalf("MarkSubmissionUnknown(%s): %v", txid, err)
	}
	p := m.pending[txid]
	p.state = "unknown"
	m.pending[txid] = p
}

func (m *walletAccountingSM) pickPendingByState(t *rapid.T, wantState string) string {
	var keys []string
	for k, v := range m.pending {
		if v.state == wantState {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return ""
	}
	return rapid.SampledFrom(keys).Draw(t, "pendingTx_"+wantState)
}

func (m *walletAccountingSM) Check(t *rapid.T) {
	var orphaned int
	if err := m.eng.sqlDB.QueryRowContext(m.ctx, `
		SELECT COUNT(*) FROM wallet_outputs o
		LEFT JOIN wallet_txs t ON t.id = o.reserved_by_tx_id
		WHERE o.reserved_by_tx_id != 0
		  AND (t.id IS NULL OR t.status NOT IN ('unsigned', 'unprocessed', 'nosend', 'sending', 'submission_unknown'))`).Scan(&orphaned); err != nil {
		t.Fatalf("query orphaned reservations: %v", err)
	}
	if orphaned != 0 {
		t.Fatalf("invariant violation: %d orphaned UTXO reservation locks", orphaned)
	}

	var spendableSum, reservedSum, unknownLockedSum uint64
	if err := m.eng.sqlDB.QueryRowContext(m.ctx,
		`SELECT COALESCE(SUM(satoshis),0) FROM wallet_outputs WHERE spendable = 1 AND spent_by_tx_id = 0 AND reserved_by_tx_id = 0`).Scan(&spendableSum); err != nil {
		t.Fatalf("query spendable sum: %v", err)
	}
	if err := m.eng.sqlDB.QueryRowContext(m.ctx,
		`SELECT COALESCE(SUM(satoshis),0) FROM wallet_outputs WHERE spent_by_tx_id = 0 AND reserved_by_tx_id != 0`).Scan(&reservedSum); err != nil {
		t.Fatalf("query reserved sum: %v", err)
	}
	if err := m.eng.sqlDB.QueryRowContext(m.ctx,
		`SELECT COALESCE(SUM(o.satoshis),0) FROM wallet_outputs o JOIN wallet_txs t ON t.id = o.spent_by_tx_id WHERE t.status = 'submission_unknown'`).Scan(&unknownLockedSum); err != nil {
		t.Fatalf("query unknown locked sum: %v", err)
	}
	gotTotal := spendableSum + reservedSum + unknownLockedSum + m.sentSats + m.feeSats
	if gotTotal != m.mintedSats {
		t.Fatalf("SATOSHI CONSERVATION VIOLATION: spendable(%d)+reserved(%d)+unknown(%d)+sent(%d)+fees(%d)=%d != minted(%d) (hex dest=%s)",
			spendableSum, reservedSum, unknownLockedSum, m.sentSats, m.feeSats, gotTotal, m.mintedSats, hex.EncodeToString(m.destScript[:4]))
	}
}

func TestRapidStateMachineWalletAccounting(t *testing.T) {
	// Share one identity.json on disk (with pure InMemoryStore SQLite per check) and one
	// O(1) coinbase dispenser so 100 stateful checks run in a few seconds while exercising
	// real Bitcoin Script signing, Chronicle verification, and SQLite UTXO locking.
	idDir := t.TempDir()
	probe, err := Open(Config{Dir: idDir, InMemoryStore: true, Mainnet: false})
	if err != nil {
		t.Fatalf("probe Open: %v", err)
	}
	fundAddr := probe.FundAddress()
	fundLockHex := probe.FundScript().String()
	_ = probe.Close()

	dispenser := newCoinbaseDispenser(t, fundAddr, fundLockHex)

	destKey, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatalf("dest key: %v", err)
	}
	addr, err := script.NewAddressFromPublicKey(destKey.PubKey(), false)
	if err != nil {
		t.Fatalf("dest addr: %v", err)
	}
	ls, err := p2pkh.Lock(addr)
	if err != nil {
		t.Fatalf("p2pkh lock: %v", err)
	}
	destScript := append([]byte(nil), (*ls)...)

	rapid.Check(t, func(t *rapid.T) {
		sm := &walletAccountingSM{
			tc:         dispenser.tc,
			tcMu:       &dispenser.mu,
			destScript: destScript,
		}
		sm.initFast(t, idDir, dispenser)
		t.Repeat(rapid.StateMachineActions(sm))
	})
}

func (m *walletAccountingSM) initFast(t *rapid.T, idDir string, dispenser *coinbaseDispenser) {
	m.ctx = context.Background()
	m.failMode = "ok"
	eng, err := Open(Config{
		Dir:           idDir,
		InMemoryStore: true,
		Mainnet:       false,
		Tracker:       m.tc,
		Broadcast: func(_ context.Context, tx *transaction.Transaction) error {
			switch m.failMode {
			case "reject":
				return ErrSpendRejected
			case "unknown":
				return ErrBroadcastUnknown
			default:
				m.tcMu.Lock()
				defer m.tcMu.Unlock()
				if err := m.tc.Send(tx); err != nil {
					return err
				}
				if mp, _, ok := m.tc.Proof(tx.TxID().String()); ok {
					tx.MerklePath = mp
				}
				return nil
			}
		},
		ProofLookup: func(_ context.Context, txid string) (*transaction.MerklePath, uint32, bool, error) {
			m.tcMu.Lock()
			defer m.tcMu.Unlock()
			mp, h, ok := m.tc.Proof(txid)
			return mp, h, ok, nil
		},
	})
	if err != nil {
		t.Fatalf("wallet Open: %v", err)
	}
	t.Cleanup(func() { _ = eng.Close() })
	m.eng = eng
	m.pending = make(map[string]struct {
		spend uint64
		fee   uint64
		state string
	})
	cbTx, mp, h := dispenser.nextMature(t)
	if err := m.eng.SeedCoinbaseOutput(cbTx, 0, mp, h); err != nil {
		t.Fatalf("SeedCoinbaseOutput: %v", err)
	}
	m.mintedSats += cbTx.Outputs[0].Satoshis
}
