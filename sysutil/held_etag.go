package sysutil

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"strconv"
	"strings"
)

const (
	// HeldAnswerMinBytes is the minimum JSON response size eligible for SHA-256 ETag 304 short-circuiting.
	HeldAnswerMinBytes = 256
	// HeldAnswerMaxBufferBytes bounds per-request response buffering so large downloads stream directly.
	HeldAnswerMaxBufferBytes = 4 << 20
)

// ComputeHeldETag returns a strong RFC 9110 ETag (`"<base64url-sha256>"`) for body.
func ComputeHeldETag(body []byte) string {
	sum := sha256.Sum256(body)
	return `"` + base64.RawURLEncoding.EncodeToString(sum[:]) + `"`
}

// MatchIfNoneMatch reports whether an If-None-Match header matches targetETag.
func MatchIfNoneMatch(ifNoneMatch, targetETag string) bool {
	ifNoneMatch = strings.TrimSpace(ifNoneMatch)
	targetETag = strings.TrimSpace(targetETag)
	if ifNoneMatch == "" || targetETag == "" {
		return false
	}
	if ifNoneMatch == "*" {
		return true
	}
	cleanTarget := strings.TrimPrefix(targetETag, "W/")
	for part := range strings.SplitSeq(ifNoneMatch, ",") {
		cand := strings.TrimSpace(part)
		cand = strings.TrimPrefix(cand, "W/")
		if cand == cleanTarget {
			return true
		}
	}
	return false
}

// WithHeldAnswersETag wraps an HTTP handler with SHA-256 ETag / 304 Not Modified short-circuiting
// for read-only JSON GET responses (>= 256 bytes), while streaming SSE, MCP, and binary attachments
// without buffering. Because it wraps the inner mux handler, auth checks execute before any ETag comparison.
func WithHeldAnswersETag(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isHeldAnswerCandidateRequest(r) {
			next.ServeHTTP(w, r)
			return
		}
		hw := &heldETagWriter{
			ResponseWriter: w,
			status:         http.StatusOK,
		}
		next.ServeHTTP(hw, r)
		hw.finalize(r)
	})
}

func isHeldAnswerCandidateRequest(r *http.Request) bool {
	if r == nil || r.Method != http.MethodGet {
		return false
	}
	p := r.URL.Path
	if p == "/mcp" || p == "/events" || p == "/v1/events" ||
		strings.HasSuffix(p, "/events") || strings.HasPrefix(p, "/chirp/") {
		return false
	}
	if strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/event-stream") {
		return false
	}
	return true
}

type heldETagWriter struct {
	http.ResponseWriter
	buf         bytes.Buffer
	status      int
	wroteHeader bool
	passthrough bool
}

func (hw *heldETagWriter) Unwrap() http.ResponseWriter {
	return hw.ResponseWriter
}

func (hw *heldETagWriter) WriteHeader(code int) {
	if hw.wroteHeader {
		return
	}
	hw.status = code
	hw.wroteHeader = true
	if hw.shouldBypassBuffering() {
		hw.switchToPassthrough()
	}
}

func (hw *heldETagWriter) shouldBypassBuffering() bool {
	if hw.status != http.StatusOK {
		return true
	}
	ct := strings.ToLower(hw.Header().Get("Content-Type"))
	if strings.Contains(ct, "text/event-stream") {
		return true
	}
	cd := strings.ToLower(hw.Header().Get("Content-Disposition"))
	return strings.Contains(cd, "attachment")
}

func (hw *heldETagWriter) switchToPassthrough() {
	if hw.passthrough {
		return
	}
	hw.passthrough = true
	hw.ResponseWriter.WriteHeader(hw.status)
	if hw.buf.Len() > 0 {
		_, _ = hw.ResponseWriter.Write(hw.buf.Bytes())
		hw.buf.Reset()
	}
}

func (hw *heldETagWriter) Write(p []byte) (int, error) {
	if !hw.wroteHeader {
		hw.WriteHeader(http.StatusOK)
	}
	if hw.passthrough {
		return hw.ResponseWriter.Write(p)
	}
	if hw.buf.Len()+len(p) > HeldAnswerMaxBufferBytes || hw.shouldBypassBuffering() {
		hw.switchToPassthrough()
		return hw.ResponseWriter.Write(p)
	}
	return hw.buf.Write(p)
}

func (hw *heldETagWriter) Flush() {
	if !hw.wroteHeader {
		hw.wroteHeader = true
	}
	hw.switchToPassthrough()
	if f, ok := hw.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (hw *heldETagWriter) finalize(r *http.Request) {
	if hw.passthrough {
		return
	}
	body := hw.buf.Bytes()
	ct := strings.ToLower(hw.Header().Get("Content-Type"))
	if hw.status == http.StatusOK &&
		len(body) >= HeldAnswerMinBytes &&
		strings.Contains(ct, "application/json") &&
		hw.Header().Get("ETag") == "" {
		etag := ComputeHeldETag(body)
		hw.Header().Set("ETag", etag)
		if MatchIfNoneMatch(r.Header.Get("If-None-Match"), etag) {
			hw.Header().Del("Content-Length")
			hw.ResponseWriter.WriteHeader(http.StatusNotModified)
			return
		}
	}
	if len(body) > 0 && hw.Header().Get("Content-Length") == "" {
		hw.Header().Set("Content-Length", strconv.Itoa(len(body)))
	}
	hw.ResponseWriter.WriteHeader(hw.status)
	if len(body) > 0 {
		_, _ = hw.ResponseWriter.Write(body)
	}
}
