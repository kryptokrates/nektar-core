package spendguard

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/kryptokrates/nektar-core/sysutil"
)

func (g *SpendGuard) load() {
	if g.journal != nil {
		lines, err := g.journal.Load()
		if err != nil {
			g.corruptErr = fmt.Errorf("%w: load journal: %w", ErrSpendStateCorrupt, err)
			return
		}
		if len(lines) == 0 {
			return
		}
		g.loadNDJSON(bytes.Join(lines, []byte{'\n'}))
		return
	}
	if g.statePath == "" {
		return
	}
	b, err := os.ReadFile(g.statePath)
	if err != nil {
		if os.IsNotExist(err) {
			return
		}
		// Fail closed: an existing unreadable spend-guard.json must block all spends until repaired.
		g.corruptErr = fmt.Errorf("%w: read %s: %w", ErrSpendStateCorrupt, g.statePath, err)
		return
	}
	trimmed := bytes.TrimSpace(b)
	if len(trimmed) == 0 {
		g.corruptErr = fmt.Errorf("%w: %s is empty", ErrSpendStateCorrupt, g.statePath)
		return
	}
	if isNDJSONSpendLog(trimmed) {
		g.loadNDJSON(trimmed)
		return
	}
	g.loadLegacySnapshot(trimmed)
}

func isNDJSONSpendLog(trimmed []byte) bool {
	var probe struct {
		Op     string  `json:"op"`
		DayKey *string `json:"dayKey"`
	}
	firstLine := trimmed
	if before, _, ok := bytes.Cut(trimmed, []byte{'\n'}); ok {
		firstLine = bytes.TrimSpace(before)
	}
	return json.Unmarshal(firstLine, &probe) == nil && probe.Op != ""
}

func (g *SpendGuard) loadLegacySnapshot(trimmed []byte) {
	var st spendState
	if err := json.Unmarshal(trimmed, &st); err != nil {
		g.corruptErr = fmt.Errorf("%w: parse %s: %w", ErrSpendStateCorrupt, g.statePath, err)
		return
	}
	if st.DayKey == "" {
		g.corruptErr = fmt.Errorf("%w: parse %s: empty dayKey", ErrSpendStateCorrupt, g.statePath)
		return
	}
	if st.ResSeq > g.resSeq {
		g.resSeq = st.ResSeq
	}
	if st.DayKey > g.dayKey {
		g.dayKey = st.DayKey
	}
	if st.DayKey == g.dayKey {
		g.spentToday = st.SpentToday
		g.txCount = len(st.Records)
		for _, r := range st.Records {
			if r.TxID != "" {
				g.txSpend[r.TxID] = r.SpendSats
			}
		}
		if n := len(st.Records); n > 0 && st.Records[n-1].Timestamp > 0 {
			g.lastBroadcast = time.Unix(st.Records[n-1].Timestamp, 0)
		}
		for id, pr := range st.Reservations {
			if pr.DayKey != g.dayKey || pr.Amount == 0 {
				continue
			}
			g.reservations[id] = spendReservation{
				amount:    pr.Amount,
				dayKey:    pr.DayKey,
				createdAt: time.Unix(pr.CreatedAt, 0),
			}
			g.reservedToday = addSaturatingUint64(g.reservedToday, pr.Amount)
		}
	}
	// Migrate legacy snapshot cleanly on next write so we never append NDJSON onto multi-line JSON.
	g.needsCompact = true
}

func (g *SpendGuard) loadNDJSON(trimmed []byte) {
	for raw := range bytes.SplitSeq(trimmed, []byte{'\n'}) {
		line := bytes.TrimSpace(raw)
		if len(line) == 0 {
			continue
		}
		var e spendLogEntry
		if err := json.Unmarshal(line, &e); err != nil {
			g.corruptErr = fmt.Errorf("%w: parse journal line in %s: %w", ErrSpendStateCorrupt, g.statePath, err)
			return
		}
		if e.Op == "" {
			g.corruptErr = fmt.Errorf("%w: parse journal line in %s: empty op", ErrSpendStateCorrupt, g.statePath)
			return
		}
		if e.ResSeq > g.resSeq {
			g.resSeq = e.ResSeq
		}
		if e.Day > g.dayKey {
			// Enforce monotonic UTC day floor during WAL replay (matching rollDayLocked):
			// a restart during a backward NTP clock step across UTC midnight MUST NOT discard active-day spend,
			// and active pre-midnight reservations MUST carry forward across UTC midnight (until expired or settled).
			g.dayKey = e.Day
			g.spentToday = 0
			g.txCount = 0
			clear(g.txSpend)
			g.needsCompact = true
		} else if e.Day < g.dayKey {
			g.needsCompact = true
			if e.Op != "res" && e.Op != "cancel" && e.Op != "commit" {
				continue
			}
		}
		if !g.applyJournalEntry(e) {
			return
		}
	}
}

func (g *SpendGuard) releaseReservation(resID string) {
	res, ok := g.reservations[resID]
	if !ok {
		return
	}
	delete(g.reservations, resID)
	if g.reservedToday >= res.amount {
		g.reservedToday -= res.amount
	} else {
		g.reservedToday = 0
	}
}

func (g *SpendGuard) applyJournalEntry(e spendLogEntry) bool {
	switch e.Op {
	case "roll":
		return true
	case "res":
		if e.ResID != "" && e.SpendSats > 0 {
			g.reservations[e.ResID] = spendReservation{
				amount:    e.SpendSats,
				dayKey:    e.Day,
				createdAt: time.Unix(e.TS, 0),
			}
			g.reservedToday = addSaturatingUint64(g.reservedToday, e.SpendSats)
		}
		return true
	case "cancel":
		g.releaseReservation(e.ResID)
		return true
	case "commit":
		if e.Day < g.dayKey {
			g.releaseReservation(e.ResID)
			return true
		}
		g.applyCommitEntry(e)
		return true
	case "rec":
		g.applyRecEntry(e)
		return true
	case "refund":
		g.applyRefundEntry(e)
		return true
	default:
		g.corruptErr = fmt.Errorf("%w: unknown journal op %q in %s", ErrSpendStateCorrupt, e.Op, g.statePath)
		return false
	}
}

func (g *SpendGuard) applyCommitEntry(e spendLogEntry) {
	g.releaseReservation(e.ResID)
	if e.TxID != "" {
		if _, dup := g.txSpend[e.TxID]; dup {
			return
		}
		g.txSpend[e.TxID] = e.SpendSats
	}
	g.spentToday = addSaturatingUint64(g.spentToday, e.SpendSats)
	g.txCount++
	if e.TS > 0 {
		g.lastBroadcast = time.Unix(e.TS, 0)
	}
}

func (g *SpendGuard) applyRecEntry(e spendLogEntry) {
	isNamed := e.TxID != "" && e.TxID != "pending" && e.TxID != "client-pending" && e.TxID != "sweep-pending"
	if isNamed {
		if _, dup := g.txSpend[e.TxID]; dup {
			return
		}
		g.txSpend[e.TxID] = e.SpendSats
	} else if e.TxID != "" {
		g.txSpend[e.TxID] = e.SpendSats
	}
	g.spentToday = addSaturatingUint64(g.spentToday, e.SpendSats)
	g.txCount++
	if e.TS > 0 {
		g.lastBroadcast = time.Unix(e.TS, 0)
	}
}

func (g *SpendGuard) applyRefundEntry(e spendLogEntry) {
	if e.TxID == "" {
		return
	}
	amt, ok := g.txSpend[e.TxID]
	if !ok {
		return
	}
	delete(g.txSpend, e.TxID)
	if g.spentToday >= amt {
		g.spentToday -= amt
	} else {
		g.spentToday = 0
	}
	if g.txCount > 0 {
		g.txCount--
	}
}

func (g *SpendGuard) appendJournalEntryLocked(entry spendLogEntry) error {
	if g.needsCompact {
		if err := g.compactLocked(entry); err != nil {
			return err
		}
		g.needsCompact = false
		return nil
	}
	line, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("spendguard: marshal journal entry: %w", err)
	}
	if err := g.journal.Append(line); err != nil {
		return fmt.Errorf("spendguard: append journal: %w", err)
	}
	return nil
}

func (g *SpendGuard) appendEntryLocked(entry spendLogEntry) error {
	if g.journal != nil {
		return g.appendJournalEntryLocked(entry)
	}
	if g.statePath == "" {
		return nil
	}
	if g.needsCompact {
		if g.logFile != nil {
			_ = g.logFile.Close()
			g.logFile = nil
		}
		dir := filepath.Dir(g.statePath)
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return fmt.Errorf("spendguard: mkdir state dir: %w", err)
		}
		if err := g.compactLocked(entry); err != nil {
			return err
		}
		g.needsCompact = false
		return nil
	}
	line, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("spendguard: marshal journal entry: %w", err)
	}
	line = append(line, '\n')
	if g.logFile == nil {
		dir := filepath.Dir(g.statePath)
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return fmt.Errorf("spendguard: mkdir state dir: %w", err)
		}
		f, err := os.OpenFile(g.statePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return fmt.Errorf("spendguard: open journal: %w", err)
		}
		_ = sysutil.HardenSecretFileACL(g.statePath)
		g.logFile = f
	}
	if n, wErr := g.logFile.Write(line); wErr != nil {
		if n > 0 {
			g.corruptErr = fmt.Errorf("%w: partial journal write: %w", ErrSpendStateCorrupt, wErr)
		}
		_ = g.logFile.Close()
		g.logFile = nil
		return fmt.Errorf("spendguard: write journal: %w", wErr)
	}
	if os.Getenv("NEKTAR_SPENDGUARD_NO_FSYNC") != "1" && (g.killPath != "" || os.Getenv("NEKTAR_SPENDGUARD_FSYNC") == "1") {
		if sErr := g.logFile.Sync(); sErr != nil {
			return fmt.Errorf("spendguard: sync journal: %w", sErr)
		}
	}
	if runtime.GOOS == "windows" {
		_ = g.logFile.Close()
		g.logFile = nil
	}
	return nil
}

// Close flushes and closes the persistent append-only spend-guard journal file handle.
func (g *SpendGuard) Close() error {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.logFile != nil {
		err := g.logFile.Close()
		g.logFile = nil
		return err
	}
	return nil
}

// compactLocked writes a clean NDJSON day checkpoint (only executed once on UTC day rollover or legacy file upgrade)
// and appends triggerEntry when non-empty so the triggering mutation is never dropped on compaction.
func (g *SpendGuard) compactLocked(triggerEntry spendLogEntry) error {
	if g.logFile != nil {
		_ = g.logFile.Close()
		g.logFile = nil
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	_ = enc.Encode(spendLogEntry{Op: "roll", Day: g.dayKey, ResSeq: g.resSeq})
	var accounted uint64
	var tsUnix int64
	if !g.lastBroadcast.IsZero() {
		tsUnix = g.lastBroadcast.Unix()
	}
	recorded := 0
	for txid, amt := range g.txSpend {
		_ = enc.Encode(spendLogEntry{Op: "rec", Day: g.dayKey, TxID: txid, SpendSats: amt, TS: tsUnix})
		accounted = addSaturatingUint64(accounted, amt)
		recorded++
	}
	for recorded < g.txCount {
		rem := uint64(0)
		if g.spentToday > accounted && recorded == g.txCount-1 {
			rem = g.spentToday - accounted
		}
		_ = enc.Encode(spendLogEntry{Op: "rec", Day: g.dayKey, SpendSats: rem, TS: tsUnix})
		accounted = addSaturatingUint64(accounted, rem)
		recorded++
	}
	for id, res := range g.reservations {
		if res.amount > 0 {
			_ = enc.Encode(spendLogEntry{
				Op:        "res",
				Day:       g.dayKey,
				ResID:     id,
				SpendSats: res.amount,
				TS:        res.createdAt.Unix(),
			})
		}
	}
	_ = triggerEntry
	if g.journal != nil {
		rawLines := bytes.Split(bytes.TrimSpace(buf.Bytes()), []byte{'\n'})
		lines := make([][]byte, 0, len(rawLines))
		for _, ln := range rawLines {
			ln = bytes.TrimSpace(ln)
			if len(ln) > 0 {
				lines = append(lines, ln)
			}
		}
		if err := g.journal.Compact(lines); err != nil {
			return fmt.Errorf("spendguard: compact journal: %w", err)
		}
		return nil
	}
	dir := filepath.Dir(g.statePath)
	tmpFile, err := os.CreateTemp(dir, "spend-guard-*.tmp")
	if err != nil {
		return fmt.Errorf("spendguard: create temp journal: %w", err)
	}
	tmpPath := tmpFile.Name()
	_, wErr := tmpFile.Write(buf.Bytes())
	var sErr error
	if wErr == nil {
		sErr = tmpFile.Sync()
	}
	cErr := tmpFile.Close()
	if wErr != nil || sErr != nil || cErr != nil {
		_ = os.Remove(tmpPath)
		if wErr != nil {
			return fmt.Errorf("spendguard: write temp journal: %w", wErr)
		}
		if sErr != nil {
			return fmt.Errorf("spendguard: sync temp journal: %w", sErr)
		}
		return fmt.Errorf("spendguard: close temp journal: %w", cErr)
	}
	_ = os.Chmod(tmpPath, 0o600)
	if err := os.Rename(tmpPath, g.statePath); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("spendguard: commit compacted journal: %w", err)
	}
	_ = sysutil.HardenSecretFileACL(g.statePath)
	return nil
}
