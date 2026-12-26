package sysutil

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestWithHeldAnswersETag_ShortCircuitsUnchangedJSONAndStreamsSSE(t *testing.T) {
	payload := `{"ok":true,"items":["` + strings.Repeat("fragment-alpha-", 24) + `"]}`
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(payload))
	})
	mux.HandleFunc("GET /events", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprint(w, "data: {\"topic\":\"connected\"}\n\n")
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
	})

	h := WithHeldAnswersETag(mux)

	// 1. Initial GET returns 200 OK + full JSON + strong SHA-256 ETag.
	req1 := httptest.NewRequest(http.MethodGet, "/v1/status", nil)
	rec1 := httptest.NewRecorder()
	h.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", rec1.Code)
	}
	etag := rec1.Header().Get("ETag")
	if etag == "" || rec1.Body.String() != payload {
		t.Fatalf("expected ETag and full payload, got etag=%q body=%q", etag, rec1.Body.String())
	}

	// 2. Subsequent GET with matching If-None-Match returns 304 Not Modified with 0 body bytes.
	req2 := httptest.NewRequest(http.MethodGet, "/v1/status", nil)
	req2.Header.Set("If-None-Match", etag)
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusNotModified || rec2.Body.Len() != 0 {
		t.Fatalf("expected 304 with empty body, got code=%d len=%d", rec2.Code, rec2.Body.Len())
	}
	if rec2.Header().Get("ETag") != etag {
		t.Fatalf("expected 304 response to preserve ETag %q, got %q", etag, rec2.Header().Get("ETag"))
	}

	// 3. Stale If-None-Match returns 200 OK + full JSON.
	req3 := httptest.NewRequest(http.MethodGet, "/v1/status", nil)
	req3.Header.Set("If-None-Match", `"stale-digest"`)
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusOK || rec3.Body.String() != payload {
		t.Fatalf("expected 200 on stale ETag, got code=%d", rec3.Code)
	}

	// 4. SSE /events bypasses ETag buffering completely.
	reqSSE := httptest.NewRequest(http.MethodGet, "/events", nil)
	recSSE := httptest.NewRecorder()
	h.ServeHTTP(recSSE, reqSSE)
	if recSSE.Code != http.StatusOK || recSSE.Header().Get("ETag") != "" || !strings.Contains(recSSE.Body.String(), "connected") {
		t.Fatalf("expected unbuffered SSE response without ETag, got code=%d etag=%q body=%q", recSSE.Code, recSSE.Header().Get("ETag"), recSSE.Body.String())
	}
}
