package chain

import (
	"fmt"
	"sort"
	"strings"
	"time"

	nwallet "github.com/kryptokrates/nektar-core/wallet"
)

const defaultWalletApprovalDebounce = 800 * time.Millisecond

// WalletApprovalEvent describes an in-flight or resolved interactive confirmation inside
// BSV Desktop / Metanet Desktop (`--wallet client`) so the Console can show a calm amber
// banner while waiting instead of an unexplained spinner.
type WalletApprovalEvent struct {
	ID        string `json:"id"`
	State     string `json:"state"` // pending | approved | declined | timeout | error
	Action    string `json:"action"`
	Satoshis  uint64 `json:"satoshis,omitempty"`
	WireURL   string `json:"wireUrl,omitempty"`
	StartedAt int64  `json:"startedAt"`
	Detail    string `json:"detail,omitempty"`
}

// SetWalletApprovalHook installs an optional callback invoked whenever a client-mode BRC-100
// wallet action awaits user confirmation (> debounce threshold) or finishes.
func (p *Port) SetWalletApprovalHook(fn func(WalletApprovalEvent)) {
	if p == nil {
		return
	}
	p.approvalMu.Lock()
	p.approvalHook = fn
	p.approvalMu.Unlock()
}

// SetWalletApprovalDebounce overrides the quiet grace window before emitting a "pending" approval event
// (defaults to 800ms so auto-approved spending-limit actions never flicker the UI).
func (p *Port) SetWalletApprovalDebounce(d time.Duration) {
	if p == nil {
		return
	}
	p.approvalMu.Lock()
	p.approvalDebounce = d
	p.approvalMu.Unlock()
}

// PendingWalletApprovals returns all currently awaiting BSV Desktop confirmation prompts in start order.
func (p *Port) PendingWalletApprovals() []WalletApprovalEvent {
	if p == nil {
		return nil
	}
	p.approvalMu.RLock()
	defer p.approvalMu.RUnlock()
	if len(p.pendingApprovals) == 0 {
		return nil
	}
	out := make([]WalletApprovalEvent, 0, len(p.pendingApprovals))
	for _, ev := range p.pendingApprovals {
		out = append(out, ev)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].StartedAt != out[j].StartedAt {
			return out[i].StartedAt < out[j].StartedAt
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func (p *Port) trackClientWalletApproval(action string, satoshis uint64, fn func() error) error {
	if p == nil || p.engine != nil {
		return fn()
	}
	label := strings.TrimSpace(action)
	if label == "" {
		label = "BSV Desktop confirmation"
	}
	p.approvalMu.Lock()
	p.approvalSeq++
	id := fmt.Sprintf("wa-%d-%d", time.Now().UnixMilli(), p.approvalSeq)
	debounce := p.approvalDebounce
	if debounce <= 0 {
		debounce = defaultWalletApprovalDebounce
	}
	wireURL := p.wireURL
	p.approvalMu.Unlock()

	base := WalletApprovalEvent{
		ID:        id,
		State:     "pending",
		Action:    label,
		Satoshis:  satoshis,
		WireURL:   wireURL,
		StartedAt: time.Now().Unix(),
	}

	done := make(chan struct{})
	var emittedPending bool
	timer := time.AfterFunc(debounce, func() {
		select {
		case <-done:
			return
		default:
		}
		p.approvalMu.Lock()
		select {
		case <-done:
			p.approvalMu.Unlock()
			return
		default:
		}
		if p.pendingApprovals == nil {
			p.pendingApprovals = make(map[string]WalletApprovalEvent)
		}
		p.pendingApprovals[id] = base
		emittedPending = true
		hook := p.approvalHook
		p.approvalMu.Unlock()
		if hook != nil {
			hook(base)
		}
	})

	err := fn()

	close(done)
	timer.Stop()

	p.approvalMu.Lock()
	_, wasPending := p.pendingApprovals[id]
	if wasPending {
		delete(p.pendingApprovals, id)
	}
	shouldNotify := wasPending || emittedPending
	hook := p.approvalHook
	p.approvalMu.Unlock()

	if shouldNotify && hook != nil {
		final := base
		switch {
		case err == nil:
			final.State = "approved"
		case nwallet.IsWalletUserDeclinedError(err):
			final.State = "declined"
			final.Detail = err.Error()
		case nwallet.IsUncertainBroadcastError(err):
			final.State = "timeout"
			final.Detail = err.Error()
		default:
			final.State = "error"
			final.Detail = err.Error()
		}
		hook(final)
	}
	return err
}
