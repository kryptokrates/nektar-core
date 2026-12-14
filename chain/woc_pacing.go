package chain

import (
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/cenkalti/backoff/v5"
	"golang.org/x/time/rate"
)

// wocPacingTransport serializes requests to unkeyed api.whatsonchain.com under its public
// 3 req/sec free-tier rate limit using x/time/rate and retries transient HTTP 429 responses
// with jittered cenkalti/backoff/v5 (honoring Retry-After headers).
// Non-WoC hosts (Arcade, Chaintracks, local Hubs, A2A peers) bypass pacing completely.
type wocPacingTransport struct {
	base    http.RoundTripper
	limiter *rate.Limiter
}

var (
	globalDefaultWoCLimiter = rate.NewLimiter(rate.Every(400*time.Millisecond), 2)
	// globalHeaderWoCLimiter isolates latency-critical 80-byte SPV block header consensus
	// from bulk background wallet UTXO/proof synchronization on unkeyed WhatsOnChain.
	globalHeaderWoCLimiter = rate.NewLimiter(rate.Every(350*time.Millisecond), 3)
)

func newHeaderWoCHTTPClient(base *http.Client) *http.Client {
	if base == nil {
		return &http.Client{
			Timeout:   15 * time.Second,
			Transport: &wocPacingTransport{base: http.DefaultTransport, limiter: globalHeaderWoCLimiter},
		}
	}
	inner := base.Transport
	if wp, ok := inner.(*wocPacingTransport); ok && wp.base != nil {
		inner = wp.base
	}
	if inner == nil {
		inner = http.DefaultTransport
	}
	cp := *base
	cp.Transport = &wocPacingTransport{base: inner, limiter: globalHeaderWoCLimiter}
	return &cp
}

func newWoCPacingTransport(base http.RoundTripper, minSpacing time.Duration) *wocPacingTransport {
	if base == nil {
		base = http.DefaultTransport
	}
	lim := globalDefaultWoCLimiter
	if minSpacing > 0 {
		lim = rate.NewLimiter(rate.Every(minSpacing), 1)
	}
	return &wocPacingTransport{
		base:    base,
		limiter: lim,
	}
}

func isWoCHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if idx := strings.IndexByte(h, ':'); idx >= 0 {
		h = h[:idx]
	}
	return h == "api.whatsonchain.com" || strings.HasSuffix(h, ".whatsonchain.com")
}

func (t *wocPacingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil || !isWoCHost(req.URL.Host) {
		return t.base.RoundTrip(req)
	}
	// Only retry safe idempotent GET/HEAD requests on 429.
	maxAttempts := uint(1)
	if req.Method == http.MethodGet || req.Method == http.MethodHead {
		maxAttempts = 3
	}
	bo := backoff.NewExponentialBackOff()
	bo.InitialInterval = 1500 * time.Millisecond
	bo.MaxInterval = 10 * time.Second

	var lastResp *http.Response
	resp, err := backoff.Retry(req.Context(), func() (*http.Response, error) {
		if wErr := t.limiter.Wait(req.Context()); wErr != nil {
			return nil, backoff.Permanent(wErr)
		}
		r, rErr := t.base.RoundTrip(req)
		if rErr != nil {
			return nil, backoff.Permanent(rErr)
		}
		if r.StatusCode != http.StatusTooManyRequests || maxAttempts <= 1 {
			return r, nil
		}
		lastResp = r
		if ra := strings.TrimSpace(r.Header.Get("Retry-After")); ra != "" {
			if secs, pErr := strconv.Atoi(ra); pErr == nil && secs > 0 && secs <= 10 {
				_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 4096))
				_ = r.Body.Close()
				lastResp = nil
				return nil, backoff.RetryAfter(secs)
			}
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 4096))
		_ = r.Body.Close()
		lastResp = nil
		return nil, errors.New("woc: http 429")
	}, backoff.WithBackOff(bo), backoff.WithMaxTries(maxAttempts))
	if err != nil {
		if lastResp != nil {
			return lastResp, nil
		}
		// Final attempt returned 429 after closing body — synthesize a clean 429 response for callers if context wasn't canceled.
		if req.Context().Err() == nil && err.Error() == "woc: http 429" {
			return &http.Response{
				StatusCode: http.StatusTooManyRequests,
				Status:     "429 Too Many Requests",
				Body:       io.NopCloser(strings.NewReader("")),
				Header:     make(http.Header),
				Request:    req,
			}, nil
		}
		return nil, err
	}
	return resp, nil
}
