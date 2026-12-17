package hub

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func readNextSSEEvent(t *testing.T, r *bufio.Reader, timeout time.Duration) (eventName, data string) {
	t.Helper()
	type res struct {
		ev   string
		data string
		err  error
	}
	ch := make(chan res, 1)
	go func() {
		var ev, d string
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				ch <- res{err: err}
				return
			}
			line = strings.TrimRight(line, "\r\n")
			if line == "" {
				if ev != "" || d != "" {
					ch <- res{ev: ev, data: d}
					return
				}
				continue
			}
			if strings.HasPrefix(line, ":") {
				continue
			}
			if v, ok := strings.CutPrefix(line, "event:"); ok {
				ev = strings.TrimSpace(v)
			} else if v, ok := strings.CutPrefix(line, "data:"); ok {
				d = strings.TrimSpace(v)
			}
		}
	}()
	select {
	case out := <-ch:
		if out.err != nil {
			t.Fatalf("read SSE event: %v", out.err)
		}
		return out.ev, out.data
	case <-time.After(timeout):
		t.Fatalf("timed out waiting %v for SSE event", timeout)
		return "", ""
	}
}

func TestSSETopicHubScopedWakeupIsolation(t *testing.T) {
	h := newSSETopicHub(nil)
	defer h.Close()

	srv := httptest.NewServer(h)
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Subscribe User A to sync:group_a and User B to sync:group_b.
	reqA, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/v1/events/topics?keys=sync:group_a", nil)
	respA, err := srv.Client().Do(reqA)
	if err != nil {
		t.Fatalf("connect A: %v", err)
	}
	defer func() { _ = respA.Body.Close() }()

	reqB, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/v1/events/topics?keys=sync:group_b", nil)
	respB, err := srv.Client().Do(reqB)
	if err != nil {
		t.Fatalf("connect B: %v", err)
	}
	defer func() { _ = respB.Body.Close() }()

	rA := bufio.NewReader(respA.Body)
	rB := bufio.NewReader(respB.Body)
	// Drain initial `: connected` comment.
	if _, err := rA.ReadString('\n'); err != nil {
		t.Fatalf("drain A: %v", err)
	}
	if _, err := rB.ReadString('\n'); err != nil {
		t.Fatalf("drain B: %v", err)
	}

	// Publish global carrier BEEF: scoped wakeup-only clients must NOT receive it!
	h.Publish([]string{"tm_log_default"}, []byte("big-carrier-bytes"))

	// Publish scoped wakeup strictly for group_a, then strictly for group_b.
	h.PublishWakeup(SSEWakeupEvent{Key: "sync:group_a", Seq: 7, Writer: "02aaaa"})
	h.PublishWakeup(SSEWakeupEvent{Key: "sync:group_b", Seq: 3, Writer: "02bbbb"})

	evA, dataA := readNextSSEEvent(t, rA, 2*time.Second)
	if evA != "wakeup" {
		t.Fatalf("expected event=wakeup for A, got %q (%s)", evA, dataA)
	}
	var wA SSEWakeupEvent
	if err := json.Unmarshal([]byte(dataA), &wA); err != nil {
		t.Fatalf("unmarshal A: %v", err)
	}
	if wA.Key != "sync:group_a" || wA.Seq != 7 {
		t.Fatalf("unexpected wakeup for A: %+v", wA)
	}

	evB, dataB := readNextSSEEvent(t, rB, 2*time.Second)
	if evB != "wakeup" {
		t.Fatalf("expected event=wakeup for B, got %q (%s)", evB, dataB)
	}
	var wB SSEWakeupEvent
	if err := json.Unmarshal([]byte(dataB), &wB); err != nil {
		t.Fatalf("unmarshal B: %v", err)
	}
	if wB.Key != "sync:group_b" || wB.Seq != 3 {
		t.Fatalf("unexpected wakeup for B: %+v", wB)
	}

	sent, dropped := h.WakeupStats()
	if sent != 2 || dropped != 0 {
		t.Fatalf("expected sent=2 dropped=0, got sent=%d dropped=%d", sent, dropped)
	}
}

func TestSSETopicHubPerClientCapAndScaleO1(t *testing.T) {
	h := newSSETopicHub(func(k string) string {
		switch k {
		case "NEKTAR_HUB_MAX_SSE_SUBS":
			return "5000"
		case "NEKTAR_HUB_MAX_SSE_PER_CLIENT":
			return "2"
		default:
			return ""
		}
	})
	defer h.Close()

	// Verify per-client non-loopback cap = 2.
	s1 := &sseTopicSub{keys: []string{"sync:x"}, clientKey: "203.0.113.10", ch: make(chan []byte, 4)}
	s2 := &sseTopicSub{keys: []string{"sync:x"}, clientKey: "203.0.113.10", ch: make(chan []byte, 4)}
	s3 := &sseTopicSub{keys: []string{"sync:x"}, clientKey: "203.0.113.10", ch: make(chan []byte, 4)}
	if !h.registerSub(s1, true) || !h.registerSub(s2, true) {
		t.Fatal("expected first 2 connections from client IP to succeed")
	}
	if h.registerSub(s3, true) {
		t.Fatal("expected 3rd connection from same non-loopback client IP to be rejected")
	}
	h.unregisterSub(s1, true)
	h.unregisterSub(s2, true)

	// Register 2,000 distinct Hermes users and verify O(1) wakeup latency & strict isolation.
	const numUsers = 2000
	subs := make([]*sseTopicSub, numUsers)
	for i := range numUsers {
		sub := &sseTopicSub{
			keys:      []string{fmt.Sprintf("sync:user-%04d", i)},
			clientKey: fmt.Sprintf("198.51.100.%d", i%250),
			ch:        make(chan []byte, 4),
		}
		if !h.registerSub(sub, false) {
			t.Fatalf("failed to register subscriber %d", i)
		}
		subs[i] = sub
	}
	defer func() {
		for _, sub := range subs {
			h.unregisterSub(sub, false)
		}
	}()

	start := time.Now()
	const targetIdx = 1337
	h.PublishWakeup(SSEWakeupEvent{Key: fmt.Sprintf("sync:user-%04d", targetIdx), Seq: 99})
	elapsed := time.Since(start)
	if elapsed > 10*time.Millisecond {
		t.Fatalf("O(1) wakeup took too long (%v) across %d subscribers", elapsed, numUsers)
	}

	if len(subs[targetIdx].ch) != 1 {
		t.Fatalf("expected target subscriber %d to receive 1 frame, got %d", targetIdx, len(subs[targetIdx].ch))
	}
	for i, sub := range subs {
		if i == targetIdx {
			continue
		}
		if len(sub.ch) != 0 {
			t.Fatalf("cross-tenant leak: subscriber %d unexpectedly received frame", i)
		}
	}
}
