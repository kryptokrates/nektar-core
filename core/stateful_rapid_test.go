package core_test

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"pgregory.net/rapid"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/spendguard"
)

type spendGuardSM struct {
	dir       string
	path      string
	now       time.Time
	maxFee    uint64
	maxDay    uint64
	resTTL    time.Duration
	guard     *spendguard.SpendGuard
	dayKey    string
	spent     uint64
	txCount   int
	txSpend   map[string]uint64
	activeRes map[string]struct {
		amt     uint64
		created time.Time
	}
	nextTx int
}

func (m *spendGuardSM) init(t *rapid.T) {
	dir, err := os.MkdirTemp("", "nektar-sg-rapid-*")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	m.dir = dir
	m.path = filepath.Join(m.dir, "spend-guard.json")
	m.now = time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	m.maxFee = 1000
	m.maxDay = 10000
	m.resTTL = 5 * time.Minute
	m.dayKey = m.now.Format("2006-01-02")
	m.txSpend = make(map[string]uint64)
	m.activeRes = make(map[string]struct {
		amt     uint64
		created time.Time
	})
	m.guard = m.openGuard()
}

func (m *spendGuardSM) openGuard() *spendguard.SpendGuard {
	return spendguard.NewSpendGuard(spendguard.SpendGuardOpts{
		MaxFeeSatsPerTx: m.maxFee,
		MaxSpendSatsDay: m.maxDay,
		ReservationTTL:  m.resTTL,
		StatePath:       m.path,
		Now:             func() time.Time { return m.now },
	})
}

func (m *spendGuardSM) syncModelClock() {
	today := m.now.UTC().Format("2006-01-02")
	if today > m.dayKey {
		m.dayKey = today
		m.spent = 0
		m.txCount = 0
		clear(m.txSpend)
	}
	for id, r := range m.activeRes {
		if m.now.Sub(r.created) >= m.resTTL {
			delete(m.activeRes, id)
		}
	}
}

func (m *spendGuardSM) reservedSum() uint64 {
	var sum uint64
	for _, r := range m.activeRes {
		sum += r.amt
	}
	return sum
}

func (m *spendGuardSM) Reserve(t *rapid.T) {
	fee := rapid.Uint64Range(0, 1500).Draw(t, "fee")
	spend := rapid.Uint64Range(0, 4000).Draw(t, "spend")
	m.syncModelClock()
	total := max(spend, fee)
	resID, err := m.guard.Reserve(fee, spend)
	wantReject := fee > m.maxFee || m.spent+m.reservedSum()+total > m.maxDay
	if wantReject {
		if err == nil {
			t.Fatalf("expected Reserve(fee=%d,spend=%d) rejection (spent=%d res=%d)", fee, spend, m.spent, m.reservedSum())
		}
		return
	}
	if err != nil {
		t.Fatalf("unexpected Reserve error: %v", err)
	}
	m.activeRes[resID] = struct {
		amt     uint64
		created time.Time
	}{amt: total, created: m.now}
}

func (m *spendGuardSM) CancelReservation(t *rapid.T) {
	if len(m.activeRes) == 0 {
		m.guard.CancelReservation("res-nonexistent")
		return
	}
	keys := make([]string, 0, len(m.activeRes))
	for k := range m.activeRes {
		keys = append(keys, k)
	}
	pick := rapid.SampledFrom(keys).Draw(t, "resID")
	m.syncModelClock()
	m.guard.CancelReservation(pick)
	delete(m.activeRes, pick)
}

func (m *spendGuardSM) CommitReservation(t *rapid.T) {
	m.syncModelClock()
	var resID string
	if len(m.activeRes) > 0 {
		keys := make([]string, 0, len(m.activeRes))
		for k := range m.activeRes {
			keys = append(keys, k)
		}
		resID = rapid.SampledFrom(keys).Draw(t, "resID")
	}
	dup := rapid.Bool().Draw(t, "duplicateTx")
	var txid string
	if dup && len(m.txSpend) > 0 {
		for k := range m.txSpend {
			txid = k
			break
		}
	} else {
		m.nextTx++
		txid = fmt.Sprintf("tx-%04d", m.nextTx)
	}
	actualFee := rapid.Uint64Range(1, 1200).Draw(t, "actualFee")
	actualSpend := rapid.Uint64Range(1, 2000).Draw(t, "actualSpend")
	if err := m.guard.CommitReservation(resID, txid, actualFee, actualSpend); err != nil {
		t.Fatalf("CommitReservation(%s,%s): %v", resID, txid, err)
	}
	delete(m.activeRes, resID)
	if _, existed := m.txSpend[txid]; !existed {
		total := max(actualSpend, actualFee)
		m.spent += total
		m.txCount++
		m.txSpend[txid] = total
	}
}

func (m *spendGuardSM) CheckAndRecord(t *rapid.T) {
	m.syncModelClock()
	fee := rapid.Uint64Range(0, 1200).Draw(t, "fee")
	spend := rapid.Uint64Range(0, 3000).Draw(t, "spend")
	m.nextTx++
	txid := fmt.Sprintf("rec-%04d", m.nextTx)
	total := max(spend, fee)
	err := m.guard.CheckAndRecord(txid, fee, spend)
	wantReject := fee > m.maxFee || m.spent+m.reservedSum()+total > m.maxDay
	if wantReject {
		if err == nil {
			t.Fatalf("expected CheckAndRecord rejection (fee=%d spend=%d spent=%d res=%d)", fee, spend, m.spent, m.reservedSum())
		}
		return
	}
	if err != nil {
		t.Fatalf("unexpected CheckAndRecord error: %v", err)
	}
	m.spent += total
	m.txCount++
	m.txSpend[txid] = total
}

func (m *spendGuardSM) Refund(t *rapid.T) {
	m.syncModelClock()
	if len(m.txSpend) == 0 {
		if err := m.guard.Refund("missing-tx"); err != nil {
			t.Fatalf("Refund missing: %v", err)
		}
		return
	}
	keys := make([]string, 0, len(m.txSpend))
	for k := range m.txSpend {
		keys = append(keys, k)
	}
	txid := rapid.SampledFrom(keys).Draw(t, "refundTx")
	if err := m.guard.Refund(txid); err != nil {
		t.Fatalf("Refund(%s): %v", txid, err)
	}
	amt := m.txSpend[txid]
	delete(m.txSpend, txid)
	if m.spent >= amt {
		m.spent -= amt
	} else {
		m.spent = 0
	}
	if m.txCount > 0 {
		m.txCount--
	}
}

func (m *spendGuardSM) AdvanceClock(t *rapid.T) {
	deltaSec := rapid.Int64Range(-120, 90000).Draw(t, "deltaSec")
	m.now = m.now.Add(time.Duration(deltaSec) * time.Second)
}

func (m *spendGuardSM) CrashAndReload(_ *rapid.T) {
	m.guard = m.openGuard()
}

func (m *spendGuardSM) Check(t *rapid.T) {
	m.syncModelClock()
	spent, maxDay, maxFee, count := m.guard.Stats()
	res := m.guard.ReservedToday()
	if maxDay != m.maxDay || maxFee != m.maxFee {
		t.Fatalf("limits drifted: got (%d,%d) want (%d,%d)", maxDay, maxFee, m.maxDay, m.maxFee)
	}
	if spent != m.spent || count != m.txCount {
		t.Fatalf("RAM spend drift: got (spent=%d,count=%d) want (spent=%d,count=%d)", spent, count, m.spent, m.txCount)
	}
	if res != m.reservedSum() {
		t.Fatalf("RAM reserved drift: got %d want %d", res, m.reservedSum())
	}
	reloaded := m.openGuard()
	rSpent, _, _, rCount := reloaded.Stats()
	rRes := reloaded.ReservedToday()
	if rSpent != spent || rCount != count || rRes != res {
		t.Fatalf("WAL reload mismatch: RAM=(spent=%d,count=%d,res=%d) WAL=(spent=%d,count=%d,res=%d)",
			spent, count, res, rSpent, rCount, rRes)
	}
}

func TestRapidStateMachineSpendGuard(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		sm := &spendGuardSM{}
		sm.init(t)
		t.Repeat(rapid.StateMachineActions(sm))
	})
}

func TestSpendGuardMutationBoundaries(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sg.json")
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	newG := func() *spendguard.SpendGuard {
		return spendguard.NewSpendGuard(spendguard.SpendGuardOpts{
			MaxFeeSatsPerTx: 500,
			MaxSpendSatsDay: 1000,
			ReservationTTL:  60 * time.Second,
			StatePath:       path,
			Now:             func() time.Time { return now },
		})
	}
	g := newG()

	if err := g.Check(500, 500); err != nil {
		t.Fatalf("exact maxFee boundary should succeed: %v", err)
	}
	if err := g.Check(501, 501); err == nil {
		t.Fatalf("fee > maxFeePerTx must fail")
	}

	r1, err := g.Reserve(100, 400)
	if err != nil {
		t.Fatalf("reserve 400: %v", err)
	}
	if err := g.CommitReservation(r1, "tx-1", 100, 400); err != nil {
		t.Fatalf("commit tx-1: %v", err)
	}
	if err := g.Check(100, 600); err != nil {
		t.Fatalf("exact daily cap boundary (400+600==1000) should succeed: %v", err)
	}
	if err := g.Check(100, 601); err == nil {
		t.Fatalf("daily cap +1 must fail")
	}

	r2, err := g.Reserve(100, 300)
	if err != nil {
		t.Fatalf("reserve 300: %v", err)
	}
	if err := g.CommitReservation(r2, "tx-1", 100, 300); err != nil {
		t.Fatalf("commit dup tx-1: %v", err)
	}
	reloaded := newG()
	if got := reloaded.ReservedToday(); got != 0 {
		t.Fatalf("duplicate CommitReservation resurrected reservation on reload: reserved=%d", got)
	}

	now = now.Add(-48 * time.Hour)
	spent, _, _, _ := g.Stats()
	if spent != 400 {
		t.Fatalf("backward clock skew reset spentToday to %d, want 400", spent)
	}
}

func FuzzCBORSeqReaderAndSplitMap(f *testing.F) {
	f.Add([]byte{0xa1, 0x01, 0x61, 'a'})
	f.Add([]byte{0xa2, 0x00, 0x01, 0x03, 0x62, 'o', 'k'})
	f.Add([]byte{0xff, 0x00, 0x9f})
	known := map[uint64]struct{}{0: {}, 2: {}, 4: {}}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 4096 {
			return
		}
		if v, err := core.DecodeCBOR(data); err == nil {
			re, rErr := core.EncodeCBOR(v)
			if rErr != nil {
				t.Fatalf("re-encode valid CBOR failed: %v", rErr)
			}
			if !bytes.Equal(re, data) {
				t.Fatalf("non-canonical CBOR accepted: in=%x re=%x", data, re)
			}
			_, _, _ = core.SplitCBORMap(v, known)
		}
		r := core.NewCBORSeqReader(bytes.NewReader(data), 4096)
		for range 16 {
			if _, _, err := r.Next(); err != nil {
				break
			}
		}
	})
}

func FuzzDecodeTransitionCBOR(f *testing.F) {
	f.Add([]byte{0xa0})
	f.Add([]byte{0xa1, 0x00, 0x01})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 8192 {
			return
		}
		_, _ = core.DecodeTransitionCBOR(data)
	})
}
