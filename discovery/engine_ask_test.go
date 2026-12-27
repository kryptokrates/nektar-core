package discovery

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kryptokrates/nektar-core/bstack"
)

func TestOverlayEngineAskerLoopbackGuardAndTopicRegistration(t *testing.T) {
	// 1. Non-loopback URL must fail closed (SSRF & admin-surface protection).
	if _, err := NewOverlayEngineAsker(OverlayEngineAskSpec{
		EngineAdminURL: "https://overlay.example.com:8280",
		Network:        "main",
	}); err == nil {
		t.Fatal("expected non-loopback EngineAdminURL to fail closed")
	}

	// 2. Co-located loopback overlay-engine receives canonical POST /admin/topics payload via bcommon/engineask.
	var calls atomic.Int32
	var gotID string
	var gotTTL int64
	var gotSettings map[string][]string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/admin/topics" {
			http.NotFound(w, r)
			return
		}
		var body struct {
			ID       string              `json:"id"`
			TTL      int64               `json:"ttl_seconds"`
			Settings map[string][]string `json:"settings"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		gotID = body.ID
		gotTTL = body.TTL
		gotSettings = body.Settings
		calls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	asker, err := NewOverlayEngineAsker(OverlayEngineAskSpec{
		EngineAdminURL: srv.URL,
		AskID:          "nektar-local",
		TTL:            2 * time.Minute,
		Network:        "main",
		Domains:        []string{"security", "ops"},
		BboxOffices:    []string{"nektar"},
		BstoreBuckets:  []string{"packets"},
		BorgHalls:      []string{"personal_abcdefghij"},
	})
	if err != nil {
		t.Fatalf("NewOverlayEngineAsker: %v", err)
	}
	if err := asker.Ask(context.Background()); err != nil {
		t.Fatalf("asker.Ask: %v", err)
	}
	if calls.Load() != 1 || gotID != "nektar-local" || gotTTL != 120 {
		t.Fatalf("unexpected /admin/topics call: calls=%d id=%q ttl=%d", calls.Load(), gotID, gotTTL)
	}
	topics := gotSettings["OVERLAY_TOPICS"]
	wantBbox := "tm_bbox_" + bstack.NormalizeBboxOffice("nektar")
	for _, want := range []string{wantBbox, "tm_bstore_packets", "tm_borg_personal_abcdefghij"} {
		if !slices.Contains(topics, want) {
			t.Fatalf("expected OVERLAY_TOPICS %v to contain %q", topics, want)
		}
	}

	// 3. StartOverlayEngineAsker background loop shuts down cleanly when ctx cancels.
	ctx, cancel := context.WithCancel(context.Background())
	var svc *Service
	done, err := svc.StartOverlayEngineAsker(ctx, OverlayEngineAskSpec{
		EngineAdminURL: srv.URL,
		TTL:            2 * time.Second,
		Network:        "test",
	}, nil)
	if err != nil {
		t.Fatalf("StartOverlayEngineAsker: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for calls.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("StartOverlayEngineAsker did not exit promptly after context cancel")
	}
}
