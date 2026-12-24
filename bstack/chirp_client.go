package bstack

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	authhttp "github.com/bsv-blockchain/go-sdk/auth/clients/authhttp"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/chirp"
	"github.com/lightwebinc/bcommon/heldpay"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/kryptokrates/nektar-core/protocol"
)

// ChirpOrigin strips any `/chirp/v1/...` path suffix from baseURL (such as `ad.URL` from `storerec.DecodeAdvertisement`)
// and returns the clean base origin/prefix below which `/chirp/v1/` routes live.
func ChirpOrigin(baseURL string) string {
	u := strings.TrimSpace(baseURL)
	if idx := strings.Index(u, "/chirp/v1/"); idx >= 0 {
		u = u[:idx]
	}
	return strings.TrimRight(u, "/")
}

// ChirpObjectURL returns the canonical BRC-167 3-segment object URL:
// `<origin>/chirp/v1/<chirp.Identifier(root)>/objects/<chirp.Identifier(obj)>`.
func ChirpObjectURL(baseURL string, root, obj [32]byte) string {
	return ChirpOrigin(baseURL) + "/chirp/v1/" + chirp.Identifier(root) + "/objects/" + chirp.Identifier(obj)
}

// FetchChirpObject fetches and SHA-256-verifies one object of root's closure over BRC-167's 3-segment GET route.
func FetchChirpObject(ctx context.Context, hc *http.Client, baseURL string, root, obj [32]byte) ([]byte, error) {
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	target := ChirpObjectURL(baseURL, root, obj)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, ErrChirpObjectMissing
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("bstore: GET %s HTTP %d", target, resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, MaxChirpObjectBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxChirpObjectBytes {
		return nil, fmt.Errorf("bstore: object exceeds max %d bytes", MaxChirpObjectBytes)
	}
	if sha256.Sum256(raw) != obj {
		return nil, errors.New("bstore: object SHA-256 mismatch")
	}
	return raw, nil
}

// UploadChirpClosure stages and commits a complete CHIRP closure onto a LightBSV `bstore/provider`
// (or `ChirpHost`) over authenticated BRC-104 upload sessions (`POST /chirp/v1/uploads` ->
// `PUT /chirp/v1/uploads/{id}/objects/{id}` -> `POST /chirp/v1/uploads/{id}/commit`).
func UploadChirpClosure(
	ctx context.Context,
	walletIfc sdkwallet.Interface,
	baseHTTP *http.Client,
	providerURL string,
	rootHash [32]byte,
	objStore ObjectStore,
	hashes [][32]byte,
	retentionSec uint64,
) error {
	if objStore == nil || len(hashes) == 0 {
		return nil
	}
	origin := ChirpOrigin(providerURL)
	if origin == "" {
		return errors.New("bstore: provider URL is required")
	}
	if rootHash == ([32]byte{}) {
		rootHash = detectChirpRootFromHashes(objStore, hashes)
	}
	if walletIfc == nil {
		priv, err := ec.NewPrivateKey()
		if err != nil {
			return fmt.Errorf("bstore: ephemeral BRC-104 key: %w", err)
		}
		pw, err := sdkwallet.NewCompletedProtoWallet(priv)
		if err != nil {
			return fmt.Errorf("bstore: ephemeral BRC-104 wallet: %w", err)
		}
		walletIfc = pw
	}

	timeout := 60 * time.Second
	var nextRT http.RoundTripper
	var checkRedir func(*http.Request, []*http.Request) error
	if baseHTTP != nil {
		nextRT = baseHTTP.Transport
		checkRedir = baseHTTP.CheckRedirect
		if baseHTTP.Timeout > 0 {
			timeout = baseHTTP.Timeout
		}
	}
	tap429 := &chirp429Tap{next: nextRT}
	tap := &heldpay.Tap{Next: tap429}
	hpClient := &http.Client{Transport: tap, Timeout: timeout, CheckRedirect: checkRedir}
	af := authhttp.New(walletIfc, authhttp.WithHttpClient(hpClient), authhttp.WithoutLogging())

	var logicalLen *string
	if rb, err := objStore.GetObject(rootHash); err == nil {
		if rNode, dErr := chirp.DecodeRoot(rb); dErr == nil {
			s := strconv.FormatUint(rNode.Length, 10)
			logicalLen = &s
		}
	}
	if retentionSec == 0 {
		retentionSec = 7 * 24 * 3600
	}
	openBody, _ := json.Marshal(map[string]any{
		"retentionSeconds": strconv.FormatUint(retentionSec, 10),
		"logicalLength":    logicalLen,
	})
	uploadsBase := origin + "/chirp/v1/uploads"
	openStatus, openRaw, err := fetchChirpWithRetry(ctx, af, tap429, chirpFetchReq{
		url:         uploadsBase,
		method:      http.MethodPost,
		contentType: "application/json",
		body:        openBody,
		maxRead:     64 << 10,
	})
	if err != nil {
		return fmt.Errorf("bstore: open upload session at %s: %w", origin, err)
	}
	if openStatus != http.StatusCreated {
		return fmt.Errorf("bstore: open upload session HTTP %d at %s: %s", openStatus, origin, strings.TrimSpace(string(openRaw)))
	}
	var opened struct {
		UploadID string `json:"uploadId"`
	}
	if err := json.Unmarshal(openRaw, &opened); err != nil || opened.UploadID == "" || strings.ContainsAny(opened.UploadID, "/?#") {
		return errors.New("bstore: invalid uploadId from provider")
	}

	sessBase := uploadsBase + "/" + opened.UploadID
	seen := make(map[[32]byte]bool, len(hashes))
	unique := make([][32]byte, 0, len(hashes))
	for _, h := range hashes {
		if seen[h] {
			continue
		}
		seen[h] = true
		unique = append(unique, h)
	}
	uploadOne := func(uCtx context.Context, h [32]byte) error {
		data, gErr := objStore.GetObject(h)
		if gErr != nil {
			return fmt.Errorf("bstore: load local object %x: %w", h[:8], gErr)
		}
		putURL := sessBase + "/objects/" + chirp.Identifier(h)
		putStatus, putMsg, pErr := fetchChirpWithRetry(uCtx, af, tap429, chirpFetchReq{
			url:         putURL,
			method:      http.MethodPut,
			contentType: "application/octet-stream",
			body:        data,
			maxRead:     16 << 10,
		})
		if pErr != nil {
			return fmt.Errorf("bstore: PUT object %x: %w", h[:8], pErr)
		}
		if putStatus != http.StatusCreated && putStatus != http.StatusNoContent {
			return fmt.Errorf("bstore: PUT object %x HTTP %d: %s", h[:8], putStatus, strings.TrimSpace(string(putMsg)))
		}
		return nil
	}
	if len(unique) <= 1 {
		for _, h := range unique {
			if err := uploadOne(ctx, h); err != nil {
				return err
			}
		}
	} else {
		// AuthFetch shares one concurrent-safe AuthPeer per origin; upload up to 4 chunks in parallel.
		workers := min(4, len(unique))
		uCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		jobs := make(chan [32]byte, len(unique))
		for _, h := range unique {
			jobs <- h
		}
		close(jobs)
		var (
			wg       sync.WaitGroup
			errOnce  sync.Once
			firstErr error
		)
		for range workers {
			wg.Go(func() {
				for h := range jobs {
					if uCtx.Err() != nil {
						return
					}
					if err := uploadOne(uCtx, h); err != nil {
						errOnce.Do(func() {
							firstErr = err
							cancel()
						})
						return
					}
				}
			})
		}
		wg.Wait()
		if firstErr != nil {
			return firstErr
		}
	}

	commitBody, _ := json.Marshal(map[string]string{
		"rootIdentifier": chirp.Identifier(rootHash),
	})
	commitStatus, commitMsg, err := fetchChirpWithRetry(ctx, af, tap429, chirpFetchReq{
		url:         sessBase + "/commit",
		method:      http.MethodPost,
		contentType: "application/json",
		body:        commitBody,
		maxRead:     64 << 10,
	})
	if err != nil {
		return fmt.Errorf("bstore: commit closure %x: %w", rootHash[:8], err)
	}
	if commitStatus != http.StatusCreated && commitStatus != http.StatusAccepted {
		return fmt.Errorf("bstore: commit closure %x HTTP %d: %s", rootHash[:8], commitStatus, strings.TrimSpace(string(commitMsg)))
	}
	return nil
}

type chirp429Record struct {
	status       int
	retryAfter   string
	powChallenge string
}

type chirp429Tap struct {
	next http.RoundTripper
	mu   sync.Mutex
	seen map[string]chirp429Record
}

func chirp429Key(method, rawURL string) string {
	return strings.ToUpper(strings.TrimSpace(method)) + " " + strings.TrimSpace(rawURL)
}

func (t *chirp429Tap) clear(method, rawURL string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	delete(t.seen, chirp429Key(method, rawURL))
	t.mu.Unlock()
}

func (t *chirp429Tap) take(method, rawURL string) (chirp429Record, bool) {
	if t == nil {
		return chirp429Record{}, false
	}
	k := chirp429Key(method, rawURL)
	t.mu.Lock()
	rec, ok := t.seen[k]
	delete(t.seen, k)
	t.mu.Unlock()
	return rec, ok
}

func (t *chirp429Tap) RoundTrip(req *http.Request) (*http.Response, error) {
	rt := t.next
	if rt == nil {
		rt = http.DefaultTransport
	}
	resp, err := rt.RoundTrip(req)
	if err == nil && resp != nil && resp.StatusCode == http.StatusTooManyRequests && req != nil && req.URL != nil {
		k := chirp429Key(req.Method, req.URL.String())
		t.mu.Lock()
		if t.seen == nil {
			t.seen = make(map[string]chirp429Record, 8)
		}
		t.seen[k] = chirp429Record{
			status:       resp.StatusCode,
			retryAfter:   strings.TrimSpace(resp.Header.Get("Retry-After")),
			powChallenge: strings.TrimSpace(resp.Header.Get("X-Nektar-PoW-Challenge")),
		}
		t.mu.Unlock()
	}
	return resp, err
}

func chirpRetryDelay(retryAfter string, attempt int) time.Duration {
	if raw := strings.TrimSpace(retryAfter); raw != "" {
		if sec, err := strconv.Atoi(raw); err == nil && sec > 0 {
			return min(time.Duration(sec)*time.Second, 5*time.Second)
		}
	}
	switch attempt {
	case 0:
		return 500 * time.Millisecond
	case 1:
		return 1500 * time.Millisecond
	default:
		return 3 * time.Second
	}
}

type chirpFetchReq struct {
	url         string
	method      string
	contentType string
	body        []byte
	maxRead     int64
}

func resolveChirp429Retry(ctx context.Context, headers map[string]string, retryAfter, powChal string, attempt int) (retry bool, err error) {
	if powChal != "" {
		if sol, sErr := protocol.SolvePoW(powChal); sErr == nil && sol != "" {
			headers["x-nektar-pow"] = sol
			return true, nil
		}
		return false, nil
	}
	if waitErr := waitChirpRetry(ctx, chirpRetryDelay(retryAfter, attempt)); waitErr != nil {
		return false, waitErr
	}
	return true, nil
}

func fetchChirpWithRetry(
	ctx context.Context,
	af *authhttp.AuthFetch,
	tap429 *chirp429Tap,
	req chirpFetchReq,
) (int, []byte, error) {
	const maxAttempts = 4
	headers := map[string]string{"content-type": req.contentType}
	var lastStatus int
	var lastBody []byte
	for attempt := range maxAttempts {
		tap429.clear(req.method, req.url)
		resp, err := af.Fetch(ctx, req.url, &authhttp.SimplifiedFetchRequestOptions{
			Method:  req.method,
			Headers: headers,
			Body:    req.body,
		})
		if err != nil {
			rec, ok := tap429.take(req.method, req.url)
			if !ok || rec.status != http.StatusTooManyRequests || attempt == maxAttempts-1 {
				return 0, nil, err
			}
			retry, rErr := resolveChirp429Retry(ctx, headers, rec.retryAfter, rec.powChallenge, attempt)
			if rErr != nil {
				return 0, nil, rErr
			}
			if !retry {
				return 0, nil, err
			}
			continue
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, req.maxRead))
		_ = resp.Body.Close()
		lastStatus, lastBody = resp.StatusCode, raw
		if resp.StatusCode != http.StatusTooManyRequests || attempt == maxAttempts-1 {
			return resp.StatusCode, raw, nil
		}
		retry, rErr := resolveChirp429Retry(ctx, headers, resp.Header.Get("Retry-After"), strings.TrimSpace(resp.Header.Get("X-Nektar-PoW-Challenge")), attempt)
		if rErr != nil {
			return 0, nil, rErr
		}
		if !retry {
			return resp.StatusCode, raw, nil
		}
	}
	return lastStatus, lastBody, nil
}

func waitChirpRetry(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	select {
	case <-ctx.Done():
		timer.Stop()
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func detectChirpRootFromHashes(objStore ObjectStore, hashes [][32]byte) [32]byte {
	for _, hashe := range slices.Backward(hashes) {
		if raw, err := objStore.GetObject(hashe); err == nil {
			if _, dErr := chirp.DecodeRoot(raw); dErr == nil {
				return hashe
			}
		}
	}
	return hashes[len(hashes)-1]
}
