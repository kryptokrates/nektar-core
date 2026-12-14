package store

import (
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestBRC181EscalationAtomicClaimScrubAndStartupRecovery(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "esc-store.sqlite")
	db, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	now := time.Now().Unix()
	secretPayload := []byte(`{"keyRing":{"seeds":["super-secret-ggm-seed"]},"unsignedTxHex":"0100"}`)
	if err := db.CreateBRC181Escalation(BRC181EscalationRecord{
		ID:               "esc-race-1",
		Kind:             "vault_cosign",
		Status:           "pending",
		VaultID:          "vault-1",
		AccountID:        1,
		OriginToken:      "02aaaa",
		Shard:            "finance",
		EscalationKind:   "over_per_tx",
		EscalationReason: "over per-tx cap",
		AmountSats:       1500,
		FeeSats:          250,
		DestSummary:      "1A1z...",
		PolicyDigestHex:  "deadbeef",
		RequestSHA256:    "cafebabe",
		RequestJSON:      secretPayload,
		CreatedAt:        now,
		ExpiresAt:        now + 900,
	}); err != nil {
		t.Fatal(err)
	}

	// ListBRC181Escalations must NEVER expose RequestJSON!
	listed, err := db.ListBRC181Escalations("pending", "", 10)
	if err != nil || len(listed) != 1 {
		t.Fatalf("ListBRC181Escalations: len=%d err=%v", len(listed), err)
	}
	if len(listed[0].RequestJSON) != 0 {
		t.Fatalf("ListBRC181Escalations leaked RequestJSON (%d bytes)!", len(listed[0].RequestJSON))
	}

	// 16 concurrent double-click claims -> strictly ONE wins (RowsAffected == 1)!
	var won atomic.Int32
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if rec, ok, cErr := db.ClaimBRC181EscalationForDecision("esc-race-1", now); cErr == nil && ok && rec != nil {
				won.Add(1)
			}
		}()
	}
	wg.Wait()
	if won.Load() != 1 {
		t.Fatalf("expected exactly 1 atomic claim winner, got %d", won.Load())
	}

	// Finalizing must immediately scrub RequestJSON to "{}"!
	if err := db.FinalizeBRC181Escalation("esc-race-1", "denied", "", "operator declined", "no", now+1); err != nil {
		t.Fatal(err)
	}
	got, ok, err := db.GetBRC181Escalation("esc-race-1")
	if err != nil || !ok {
		t.Fatalf("GetBRC181Escalation: ok=%v err=%v", ok, err)
	}
	if string(got.RequestJSON) != "{}" {
		t.Fatalf("FinalizeBRC181Escalation failed to scrub RequestJSON, got %q", string(got.RequestJSON))
	}

	// Startup crash recovery: stranded 'deciding' row + expired 'pending' row both transition & scrub!
	if err := db.CreateBRC181Escalation(BRC181EscalationRecord{
		ID:               "esc-crash-deciding",
		Kind:             "vault_cosign",
		Status:           "deciding",
		AccountID:        1,
		OriginToken:      "02bbbb",
		EscalationKind:   "over_per_tx",
		EscalationReason: "over per-tx cap",
		AmountSats:       1000,
		FeeSats:          200,
		DestSummary:      "dest",
		PolicyDigestHex:  "abc",
		RequestSHA256:    "def",
		RequestJSON:      secretPayload,
		CreatedAt:        now - 100,
		ExpiresAt:        now + 800,
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateBRC181Escalation(BRC181EscalationRecord{
		ID:               "esc-expired-pending",
		Kind:             "vault_cosign",
		Status:           "pending",
		AccountID:        1,
		OriginToken:      "02cccc",
		EscalationKind:   "off_allowlist",
		EscalationReason: "off-allowlist destination(s)",
		AmountSats:       500,
		FeeSats:          200,
		DestSummary:      "dest2",
		PolicyDigestHex:  "abc",
		RequestSHA256:    "def",
		RequestJSON:      secretPayload,
		CreatedAt:        now - 1000,
		ExpiresAt:        now - 10,
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.RecoverStaleBRC181Escalations(now); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"esc-crash-deciding", "esc-expired-pending"} {
		r, found, err := db.GetBRC181Escalation(id)
		if err != nil || !found {
			t.Fatalf("Get(%s): found=%v err=%v", id, found, err)
		}
		if r.Status != "expired" || string(r.RequestJSON) != "{}" {
			t.Fatalf("Recover(%s): want status=expired & scrubbed request_json='{}', got status=%q json=%q", id, r.Status, string(r.RequestJSON))
		}
	}
}
