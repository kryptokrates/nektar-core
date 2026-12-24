package spendguard

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

func (g *SpendGuard) Check(feeSats, spendSats uint64) error {
	if err := g.runPreCheck(); err != nil {
		return err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	g.rollDayLocked(now)
	_, err := g.checkLocked(now, feeSats, spendSats)
	return err
}

// CheckAndRecord enforces fee cap, daily cap, and rate limit before recording a spend.
// Fails closed if persisting the journal entry fails, rolling back the in-memory delta.
func (g *SpendGuard) CheckAndRecord(txid string, feeSats, spendSats uint64) error {
	if err := g.runPreCheck(); err != nil {
		return err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	g.rollDayLocked(now)

	isNamed := txid != "" && txid != "pending" && txid != "client-pending" && txid != "sweep-pending"
	if isNamed {
		if _, dup := g.txSpend[txid]; dup {
			return nil
		}
	}

	g.paceMinIntervalLocked(&now)
	totalSpend, err := g.checkLocked(now, feeSats, spendSats)
	if err != nil {
		return err
	}

	txKey := txid
	if !isNamed && txid != "" {
		if _, exists := g.txSpend[txid]; exists {
			txKey = fmt.Sprintf("%s#%d", txid, g.txCount+1)
		}
	}
	prevSpent := g.spentToday
	prevLast := g.lastBroadcast
	prevCount := g.txCount
	prevHadTx := false
	var prevTxAmt uint64
	if txKey != "" {
		prevTxAmt, prevHadTx = g.txSpend[txKey]
	}

	g.spentToday = addSaturatingUint64(g.spentToday, totalSpend)
	g.lastBroadcast = now
	g.txCount++
	if txKey != "" {
		g.txSpend[txKey] = totalSpend
	}
	g.consumeBurstTokenLocked(now)
	if err := g.appendEntryLocked(spendLogEntry{
		Op:        "rec",
		Day:       g.dayKey,
		TxID:      txKey,
		FeeSats:   feeSats,
		SpendSats: totalSpend,
		TS:        now.Unix(),
	}); err != nil {
		g.spentToday = prevSpent
		g.lastBroadcast = prevLast
		g.txCount = prevCount
		if txKey != "" {
			if prevHadTx {
				g.txSpend[txKey] = prevTxAmt
			} else {
				delete(g.txSpend, txKey)
			}
		}
		return err
	}
	g.emitAudit(SpendAuditEvent{
		Op: "rec", TxID: txid, FeeSats: feeSats, SpendSats: totalSpend,
		SpentToday: g.spentToday, ReservedSats: g.reservedToday, Timestamp: now.Unix(),
	})
	return nil
}

// Refund reverses a recorded spend ONLY on definitive pre-broadcast refusal (never on post-submit
// error strings or unknown timeouts) and propagates any persistence failure.
func (g *SpendGuard) Refund(txid string) error {
	if txid == "" {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	g.rollDayLocked(now)
	refundKey := txid
	if txid == "pending" || txid == "client-pending" || txid == "sweep-pending" {
		pfx := txid + "#"
		bestSeq := -1
		for k := range g.txSpend {
			if rest, ok := strings.CutPrefix(k, pfx); ok {
				if seq, err := strconv.Atoi(rest); err == nil && seq > bestSeq {
					bestSeq = seq
					refundKey = k
				}
			}
		}
	}
	amt, ok := g.txSpend[refundKey]
	if !ok {
		return nil
	}
	prevSpent := g.spentToday
	prevCount := g.txCount
	if g.spentToday >= amt {
		g.spentToday -= amt
	} else {
		g.spentToday = 0
	}
	if g.txCount > 0 {
		g.txCount--
	}
	delete(g.txSpend, refundKey)
	if err := g.appendEntryLocked(spendLogEntry{
		Op:        "refund",
		Day:       g.dayKey,
		TxID:      refundKey,
		SpendSats: amt,
		TS:        now.Unix(),
	}); err != nil {
		g.spentToday = prevSpent
		g.txCount = prevCount
		g.txSpend[refundKey] = amt
		return err
	}
	return nil
}

// MinInterval returns the configured minimum spacing between outgoing broadcasts.
func (g *SpendGuard) MinInterval() time.Duration {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.minInterval
}

// RemainingInterval returns how long remains before the next outgoing broadcast is permitted.
func (g *SpendGuard) RemainingInterval() time.Duration {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.minInterval <= 0 {
		return 0
	}
	now := g.now()
	if g.burst > 1 {
		g.refillBurstTokensLocked(now)
		if g.burstTokens >= 1.0 {
			return 0
		}
		need := (1.0 - g.burstTokens) * float64(g.minInterval)
		return time.Duration(need)
	}
	lastActivity := g.effectiveLastBroadcastLocked()
	if lastActivity.IsZero() {
		return 0
	}
	if rem := g.minInterval - now.Sub(lastActivity); rem > 0 {
		return rem
	}
	return 0
}

// Stats returns current UTC day spend and caps.
func (g *SpendGuard) Stats() (spentToday, maxDay, maxFee uint64, count int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.rollDayLocked(g.now())
	return g.spentToday, g.maxSpendDay, g.maxFeePerTx, g.txCount
}

// ReservedToday returns currently active pre-broadcast reserved satoshis.
func (g *SpendGuard) ReservedToday() uint64 {
	if g == nil {
		return 0
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.rollDayLocked(g.now())
	return g.reservedToday
}

// SetLimits updates per-tx fee and UTC daily spend ceilings atomically at runtime.
func (g *SpendGuard) SetLimits(maxFeePerTx, maxSpendDay uint64) {
	if g == nil {
		return
	}
	g.mu.Lock()
	if maxFeePerTx > 0 {
		g.maxFeePerTx = maxFeePerTx
	}
	if maxSpendDay > 0 {
		g.maxSpendDay = maxSpendDay
	}
	spent := g.spentToday
	res := g.reservedToday
	now := g.now().Unix()
	g.mu.Unlock()
	g.emitAudit(SpendAuditEvent{
		Op: "set_limits", FeeSats: maxFeePerTx, SpendSats: maxSpendDay,
		SpentToday: spent, ReservedSats: res, Timestamp: now,
	})
}
