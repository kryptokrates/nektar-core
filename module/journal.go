package module

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/bsv-blockchain/go-sdk/transaction"
)

// Journal records admitted and spent market outpoints in NEKTAR_STATE_DIR/rows.jsonl
// with timed group-commit fsyncs (matching LightBSV's bbox/borg/bsecret state dir layout).
type Journal interface {
	RecordAdmit(op transaction.Outpoint, topic string, admittedAt int64)
	RecordSpend(op transaction.Outpoint)
	Lines() int64
	Close() error
}

type journalEntry struct {
	Op         string `json:"op"`
	Outpoint   string `json:"outpoint"`
	Topic      string `json:"topic,omitempty"`
	AdmittedAt int64  `json:"admittedAt,omitempty"`
}

// FileJournal appends JSONL rows to <stateDir>/rows.jsonl with optional group-commit fsyncs.
type FileJournal struct {
	mu        sync.Mutex
	f         *os.File
	syncEvery time.Duration
	onSync    func(lines int, took time.Duration, err error)
	pending   int
	total     int64
	stopCh    chan struct{}
	doneCh    chan struct{}
	closed    bool
}

// NewFileJournal opens or creates <stateDir>/rows.jsonl.
func NewFileJournal(stateDir string, syncEvery time.Duration, onSync func(lines int, took time.Duration, err error)) (*FileJournal, error) {
	if err := os.MkdirAll(stateDir, 0o750); err != nil {
		return nil, fmt.Errorf("nektar journal: mkdir %s: %w", stateDir, err)
	}
	path := filepath.Join(stateDir, "rows.jsonl")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("nektar journal: open %s: %w", path, err)
	}
	j := &FileJournal{
		f:         f,
		syncEvery: syncEvery,
		onSync:    onSync,
		stopCh:    make(chan struct{}),
		doneCh:    make(chan struct{}),
	}
	if syncEvery > 0 {
		go j.syncLoop()
	} else {
		close(j.doneCh)
	}
	return j, nil
}

func (j *FileJournal) syncLoop() {
	defer close(j.doneCh)
	t := time.NewTicker(j.syncEvery)
	defer t.Stop()
	for {
		select {
		case <-j.stopCh:
			j.flushPending()
			return
		case <-t.C:
			j.flushPending()
		}
	}
}

func (j *FileJournal) flushPending() {
	j.mu.Lock()
	if j.closed || j.pending == 0 || j.f == nil {
		j.mu.Unlock()
		return
	}
	n := j.pending
	j.pending = 0
	f := j.f
	cb := j.onSync
	j.mu.Unlock()

	t0 := time.Now()
	err := f.Sync()
	if cb != nil {
		cb(n, time.Since(t0), err)
	}
}

func (j *FileJournal) writeLine(e journalEntry) {
	raw, err := json.Marshal(e)
	if err != nil {
		return
	}
	raw = append(raw, '\n')

	j.mu.Lock()
	if j.closed || j.f == nil {
		j.mu.Unlock()
		return
	}
	_, wErr := j.f.Write(raw)
	if wErr == nil {
		j.total++
		j.pending++
	}
	syncNow := j.syncEvery <= 0 && wErr == nil
	f := j.f
	cb := j.onSync
	if syncNow {
		j.pending = 0
	}
	j.mu.Unlock()

	if syncNow {
		t0 := time.Now()
		sErr := f.Sync()
		if cb != nil {
			cb(1, time.Since(t0), sErr)
		}
	}
}

func (j *FileJournal) RecordAdmit(op transaction.Outpoint, topic string, admittedAt int64) {
	j.writeLine(journalEntry{
		Op:         "admit",
		Outpoint:   op.String(),
		Topic:      topic,
		AdmittedAt: admittedAt,
	})
}

func (j *FileJournal) RecordSpend(op transaction.Outpoint) {
	j.writeLine(journalEntry{
		Op:       "spend",
		Outpoint: op.String(),
	})
}

func (j *FileJournal) Lines() int64 {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.total
}

func (j *FileJournal) Close() error {
	j.mu.Lock()
	if j.closed {
		j.mu.Unlock()
		return nil
	}
	if j.syncEvery > 0 {
		close(j.stopCh)
	}
	j.mu.Unlock()
	<-j.doneCh

	j.mu.Lock()
	defer j.mu.Unlock()
	j.closed = true
	if j.f == nil {
		return nil
	}
	_ = j.f.Sync()
	err := j.f.Close()
	j.f = nil
	return err
}
