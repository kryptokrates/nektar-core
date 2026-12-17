package hub

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	authhttp "github.com/bsv-blockchain/go-sdk/auth/clients/authhttp"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	lru "github.com/hashicorp/golang-lru/v2"
	"golang.org/x/time/rate"
	_ "modernc.org/sqlite" // pure zero-CGO SQLite WAL ring store across Linux, macOS, and Windows

	"github.com/kryptokrates/nektar-core/core"
)

const (
	defaultSyncMaxFrameBytes      = 256 << 10 // 256 KiB max encrypted delta frame (>180 KiB raw overflows to CHIRP)
	defaultSyncMaxDeltasPerGroup  = 512
	defaultSyncMaxBytesPerGroup   = 16 << 20 // 16 MiB free rolling quota per sync group
	defaultSyncTTLDays            = 30
	defaultSyncPullLimit          = 64
	maxSyncPullLimit              = 256
	syncBurstPoWBits              = 14
	syncPeerForwardQueueDepth     = 512
	syncPeerForwardTimeout        = 8 * time.Second
)

var syncGroupTagRe = regexp.MustCompile(`^[0-9a-f]{32,64}$`)

// SyncRingFrame is one opaque, E2E-encrypted delta frame stored in the Hub's durable 0-sat sync ring.
// The Hub never sees plaintext, Law Book names, or encryption keys.
type SyncRingFrame struct {
	GroupTag      string `json:"groupTag"`
	Seq           uint64 `json:"seq"`
	WriterPub     string `json:"writerPub"`
	PrevHash      string `json:"prevHash"`
	FrameHash     string `json:"frameHash"`
	CiphertextB64 string `json:"ciphertextB64"`
	CreatedAt     int64  `json:"createdAt"`
}

// SyncRingPushRequest submits an opaque E2E-encrypted sync frame at 0 sats over BRC-104.
type SyncRingPushRequest struct {
	GroupTag      string   `json:"groupTag"`
	WriterPub     string   `json:"writerPub,omitempty"`
	WriterSigHex  string   `json:"writerSigHex,omitempty"`
	PrevHash      string   `json:"prevHash,omitempty"`
	CiphertextB64 string   `json:"ciphertextB64"`
	PoW           string   `json:"pow,omitempty"`
	PushHop       bool     `json:"pushHop,omitempty"`
	PushTTL       int      `json:"pushTtl,omitempty"`
	PushVisited   []string `json:"pushVisited,omitempty"`
}

// SyncRingPushResponse reports the durable monotonic sequence assigned by the Hub.
type SyncRingPushResponse struct {
	OK        bool   `json:"ok"`
	GroupTag  string `json:"groupTag"`
	Seq       uint64 `json:"seq"`
	FrameHash string `json:"frameHash"`
	Duplicate bool   `json:"duplicate,omitempty"`
	CreatedAt int64  `json:"createdAt"`
}

// SyncRingPullResponse returns missed encrypted frames for offline catch-up.
type SyncRingPullResponse struct {
	OK       bool            `json:"ok"`
	GroupTag string          `json:"groupTag"`
	HeadSeq  uint64          `json:"headSeq"`
	Frames   []SyncRingFrame `json:"frames"`
}

// SyncRingStats snapshots Hub sync ring telemetry for Prometheus /metrics.
type SyncRingStats struct {
	Pushes     uint64
	Pulls      uint64
	TotalRows  int64
	TotalBytes int64
}

type syncForwardJob struct {
	req     SyncRingPushRequest
	nextTTL int
	visited []string
}

type hubSyncRing struct {
	db               *sql.DB
	tagLocks         sync.Map // groupTag -> *sync.Mutex
	maxFrameBytes    int
	maxDeltasPerGrp  int
	maxBytesPerGrp   int64
	ttl              time.Duration
	callerLimiters   *lru.Cache[string, *rate.Limiter]
	pushes           atomic.Uint64
	pulls            atomic.Uint64
	fwdCh            chan syncForwardJob
	fwdStop          context.CancelFunc
	fwdWG            sync.WaitGroup
}

func parsePositiveEnvInt(getenv func(string) string, key string, fallback int) int {
	if getenv == nil {
		return fallback
	}
	if raw := strings.TrimSpace(getenv(key)); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			return n
		}
	}
	return fallback
}

func openHubSyncRing(dataDir string, getenv func(string) string) (*hubSyncRing, error) {
	dsn := ":memory:"
	if strings.TrimSpace(dataDir) != "" && dataDir != ":memory:" {
		if err := os.MkdirAll(dataDir, 0o700); err != nil {
			return nil, fmt.Errorf("sync ring: mkdir %s: %w", dataDir, err)
		}
		dbPath := filepath.Join(dataDir, "sync_ring.sqlite")
		dsn = "file:" + filepath.ToSlash(dbPath) + "?_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=busy_timeout(5000)"
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("sync ring: open sqlite: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	const schema = `
CREATE TABLE IF NOT EXISTS sync_frames (
	group_tag   TEXT NOT NULL,
	seq         INTEGER NOT NULL,
	writer_pub  TEXT NOT NULL,
	prev_hash   TEXT NOT NULL,
	frame_hash  TEXT NOT NULL,
	ciphertext  BLOB NOT NULL,
	created_at  INTEGER NOT NULL,
	PRIMARY KEY (group_tag, seq),
	UNIQUE (group_tag, frame_hash)
);
CREATE INDEX IF NOT EXISTS idx_sync_frames_created ON sync_frames(created_at);
`
	if _, err := db.Exec(schema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("sync ring: init schema: %w", err)
	}

	maxDeltas := parsePositiveEnvInt(getenv, "NEKTAR_SYNC_MAX_DELTAS_PER_GROUP", defaultSyncMaxDeltasPerGroup)
	maxBytesMB := parsePositiveEnvInt(getenv, "NEKTAR_SYNC_MAX_BYTES_MB_PER_GROUP", int(defaultSyncMaxBytesPerGroup>>20))
	ttlDays := parsePositiveEnvInt(getenv, "NEKTAR_SYNC_TTL_DAYS", defaultSyncTTLDays)
	cl, _ := lru.New[string, *rate.Limiter](4096)

	return &hubSyncRing{
		db:              db,
		maxFrameBytes:   defaultSyncMaxFrameBytes,
		maxDeltasPerGrp: maxDeltas,
		maxBytesPerGrp:  int64(maxBytesMB) << 20,
		ttl:             time.Duration(ttlDays) * 24 * time.Hour,
		callerLimiters:  cl,
		fwdCh:           make(chan syncForwardJob, syncPeerForwardQueueDepth),
	}, nil
}

func (r *hubSyncRing) close() error {
	if r == nil {
		return nil
	}
	if r.fwdStop != nil {
		r.fwdStop()
		r.fwdWG.Wait()
	}
	if r.db != nil {
		return r.db.Close()
	}
	return nil
}

func (r *hubSyncRing) lockTag(tag string) func() {
	v, _ := r.tagLocks.LoadOrStore(tag, &sync.Mutex{})
	mu := v.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

func (r *hubSyncRing) allowFreePush(callerPub string) bool {
	if r == nil || r.callerLimiters == nil {
		return true
	}
	lim, ok := r.callerLimiters.Get(callerPub)
	if !ok {
		// 30 pushes/min steady-state with burst of 15 free (0-PoW) for normal multi-device edits.
		lim = rate.NewLimiter(rate.Every(2*time.Second), 15)
		r.callerLimiters.Add(callerPub, lim)
	}
	return lim.Allow()
}

// ComputeSyncFrameHash returns the canonical deterministic 64-hex hash for an encrypted sync frame
// so retries and Hub-to-Hub forwarding deduplicate cleanly regardless of local seq assignment.
func ComputeSyncFrameHash(groupTag, writerPub string, ciphertext []byte) string {
	h := sha256.New()
	h.Write([]byte("nektar-sync-frame-v1:"))
	h.Write([]byte(strings.ToLower(strings.TrimSpace(groupTag))))
	h.Write([]byte{':'})
	h.Write([]byte(strings.ToLower(strings.TrimSpace(writerPub))))
	h.Write([]byte{':'})
	h.Write(ciphertext)
	return hex.EncodeToString(h.Sum(nil))
}

func (r *hubSyncRing) push(ctx context.Context, groupTag, writerPub, prevHash string, ciphertext []byte, now time.Time) (SyncRingPushResponse, error) {
	if r == nil || r.db == nil {
		return SyncRingPushResponse{}, errors.New("sync ring unavailable")
	}
	groupTag = strings.ToLower(strings.TrimSpace(groupTag))
	writerPub = strings.ToLower(strings.TrimSpace(writerPub))
	prevHash = strings.ToLower(strings.TrimSpace(prevHash))
	if !syncGroupTagRe.MatchString(groupTag) {
		return SyncRingPushResponse{}, errors.New("invalid groupTag: expected 32..64 lowercase hex chars")
	}
	if len(ciphertext) == 0 || len(ciphertext) > r.maxFrameBytes {
		return SyncRingPushResponse{}, fmt.Errorf("ciphertext length %d out of bounds (1..%d)", len(ciphertext), r.maxFrameBytes)
	}
	frameHash := ComputeSyncFrameHash(groupTag, writerPub, ciphertext)
	nowUnix := now.Unix()
	cutoffUnix := now.Add(-r.ttl).Unix()

	unlock := r.lockTag(groupTag)
	defer unlock()

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return SyncRingPushResponse{}, err
	}
	defer func() { _ = tx.Rollback() }()

	// Idempotent deduplication by (group_tag, frame_hash).
	var existSeq uint64
	var existCreated int64
	err = tx.QueryRowContext(ctx,
		`SELECT seq, created_at FROM sync_frames WHERE group_tag = ? AND frame_hash = ?`,
		groupTag, frameHash,
	).Scan(&existSeq, &existCreated)
	if err == nil {
		_ = tx.Commit()
		return SyncRingPushResponse{
			OK:        true,
			GroupTag:  groupTag,
			Seq:       existSeq,
			FrameHash: frameHash,
			Duplicate: true,
			CreatedAt: existCreated,
		}, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return SyncRingPushResponse{}, err
	}

	var maxSeq sql.NullInt64
	if err := tx.QueryRowContext(ctx,
		`SELECT MAX(seq) FROM sync_frames WHERE group_tag = ?`,
		groupTag,
	).Scan(&maxSeq); err != nil {
		return SyncRingPushResponse{}, err
	}
	nextSeq := uint64(1)
	if maxSeq.Valid && maxSeq.Int64 >= 0 {
		nextSeq = uint64(maxSeq.Int64) + 1
	}

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO sync_frames(group_tag, seq, writer_pub, prev_hash, frame_hash, ciphertext, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		groupTag, nextSeq, writerPub, prevHash, frameHash, ciphertext, nowUnix,
	); err != nil {
		return SyncRingPushResponse{}, err
	}

	// Enforce TTL and rolling per-group delta/byte quotas.
	_, _ = tx.ExecContext(ctx, `DELETE FROM sync_frames WHERE group_tag = ? AND created_at < ?`, groupTag, cutoffUnix)
	if err := r.enforceGroupQuotaTx(ctx, tx, groupTag); err != nil {
		return SyncRingPushResponse{}, err
	}
	if err := tx.Commit(); err != nil {
		return SyncRingPushResponse{}, err
	}
	r.pushes.Add(1)
	return SyncRingPushResponse{
		OK:        true,
		GroupTag:  groupTag,
		Seq:       nextSeq,
		FrameHash: frameHash,
		CreatedAt: nowUnix,
	}, nil
}

func (r *hubSyncRing) enforceGroupQuotaTx(ctx context.Context, tx *sql.Tx, groupTag string) error {
	rows, err := tx.QueryContext(ctx,
		`SELECT seq, LENGTH(ciphertext) FROM sync_frames WHERE group_tag = ? ORDER BY seq DESC`,
		groupTag,
	)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()

	var evictBeforeSeq uint64
	var count int
	var bytesUsed int64
	for rows.Next() {
		var seq uint64
		var sz int64
		if err := rows.Scan(&seq, &sz); err != nil {
			return err
		}
		count++
		bytesUsed += sz
		if count > r.maxDeltasPerGrp || (bytesUsed > r.maxBytesPerGrp && count > 1) {
			evictBeforeSeq = seq
			break
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if evictBeforeSeq > 0 {
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM sync_frames WHERE group_tag = ? AND seq <= ?`,
			groupTag, evictBeforeSeq,
		); err != nil {
			return err
		}
	}
	return nil
}

func (r *hubSyncRing) pull(ctx context.Context, groupTag string, sinceSeq uint64, limit int, now time.Time) (SyncRingPullResponse, error) {
	if r == nil || r.db == nil {
		return SyncRingPullResponse{}, errors.New("sync ring unavailable")
	}
	groupTag = strings.ToLower(strings.TrimSpace(groupTag))
	if !syncGroupTagRe.MatchString(groupTag) {
		return SyncRingPullResponse{}, errors.New("invalid groupTag: expected 32..64 lowercase hex chars")
	}
	if limit <= 0 {
		limit = defaultSyncPullLimit
	}
	if limit > maxSyncPullLimit {
		limit = maxSyncPullLimit
	}
	cutoffUnix := now.Add(-r.ttl).Unix()

	var headNull sql.NullInt64
	if err := r.db.QueryRowContext(ctx,
		`SELECT MAX(seq) FROM sync_frames WHERE group_tag = ? AND created_at >= ?`,
		groupTag, cutoffUnix,
	).Scan(&headNull); err != nil {
		return SyncRingPullResponse{}, err
	}
	headSeq := uint64(0)
	if headNull.Valid && headNull.Int64 > 0 {
		headSeq = uint64(headNull.Int64)
	}

	rows, err := r.db.QueryContext(ctx,
		`SELECT seq, writer_pub, prev_hash, frame_hash, ciphertext, created_at
		 FROM sync_frames
		 WHERE group_tag = ? AND seq > ? AND created_at >= ?
		 ORDER BY seq ASC
		 LIMIT ?`,
		groupTag, sinceSeq, cutoffUnix, limit,
	)
	if err != nil {
		return SyncRingPullResponse{}, err
	}
	defer func() { _ = rows.Close() }()

	frames := make([]SyncRingFrame, 0)
	for rows.Next() {
		var f SyncRingFrame
		var raw []byte
		f.GroupTag = groupTag
		if err := rows.Scan(&f.Seq, &f.WriterPub, &f.PrevHash, &f.FrameHash, &raw, &f.CreatedAt); err != nil {
			return SyncRingPullResponse{}, err
		}
		f.CiphertextB64 = base64.StdEncoding.EncodeToString(raw)
		frames = append(frames, f)
	}
	if err := rows.Err(); err != nil {
		return SyncRingPullResponse{}, err
	}
	r.pulls.Add(1)
	return SyncRingPullResponse{
		OK:       true,
		GroupTag: groupTag,
		HeadSeq:  headSeq,
		Frames:   frames,
	}, nil
}

func (r *hubSyncRing) head(ctx context.Context, groupTag string, now time.Time) (headSeq uint64, frameCount int64, totalBytes int64, err error) {
	if r == nil || r.db == nil {
		return 0, 0, 0, errors.New("sync ring unavailable")
	}
	groupTag = strings.ToLower(strings.TrimSpace(groupTag))
	if !syncGroupTagRe.MatchString(groupTag) {
		return 0, 0, 0, errors.New("invalid groupTag: expected 32..64 lowercase hex chars")
	}
	cutoffUnix := now.Add(-r.ttl).Unix()
	var maxSeq, cnt, sumBytes sql.NullInt64
	if err := r.db.QueryRowContext(ctx,
		`SELECT MAX(seq), COUNT(*), COALESCE(SUM(LENGTH(ciphertext)), 0)
		 FROM sync_frames WHERE group_tag = ? AND created_at >= ?`,
		groupTag, cutoffUnix,
	).Scan(&maxSeq, &cnt, &sumBytes); err != nil {
		return 0, 0, 0, err
	}
	if maxSeq.Valid && maxSeq.Int64 > 0 {
		headSeq = uint64(maxSeq.Int64)
	}
	return headSeq, cnt.Int64, sumBytes.Int64, nil
}

func (r *hubSyncRing) stats(ctx context.Context) SyncRingStats {
	st := SyncRingStats{}
	if r == nil || r.db == nil {
		return st
	}
	st.Pushes = r.pushes.Load()
	st.Pulls = r.pulls.Load()
	var cnt, sumBytes sql.NullInt64
	if err := r.db.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(LENGTH(ciphertext)), 0) FROM sync_frames`).Scan(&cnt, &sumBytes); err == nil {
		st.TotalRows = cnt.Int64
		st.TotalBytes = sumBytes.Int64
	}
	return st
}

func (r *hubSyncRing) pruneExpired(ctx context.Context, now time.Time) {
	if r == nil || r.db == nil {
		return
	}
	_, _ = r.db.ExecContext(ctx, `DELETE FROM sync_frames WHERE created_at < ?`, now.Add(-r.ttl).Unix())
}

func (n *Node) startSyncRingForwarder() {
	if n == nil || n.syncRing == nil || len(n.gaspPeers) == 0 {
		return
	}
	fwdCtx, cancel := context.WithCancel(n.modCtx)
	n.syncRing.fwdStop = cancel
	peers := append([]string(nil), n.gaspPeers...)
	n.syncRing.fwdWG.Go(func() {
		var af *authhttp.AuthFetch
		if n.hostWallet != nil {
			af = authhttp.New(n.hostWallet, authhttp.WithHttpClient(n.httpClient))
		}
		for {
			select {
			case <-fwdCtx.Done():
				return
			case job := <-n.syncRing.fwdCh:
				fwdReq := job.req
				fwdReq.PushHop = true
				fwdReq.PushTTL = job.nextTTL
				fwdReq.PushVisited = append([]string(nil), job.visited...)
				body, err := json.Marshal(fwdReq)
				if err != nil {
					continue
				}
				for _, peer := range peers {
					u := strings.TrimRight(peer, "/") + "/v1/sync/push"
					callCtx, callCancel := context.WithTimeout(fwdCtx, syncPeerForwardTimeout)
					// Keep only BRC-104-allowed headers ("Content-Type") when signing via authhttp.
					if af != nil {
						if resp, fErr := af.Fetch(callCtx, u, &authhttp.SimplifiedFetchRequestOptions{
							Method:  http.MethodPost,
							Headers: map[string]string{"Content-Type": "application/json"},
							Body:    body,
						}); fErr == nil && resp != nil {
							_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
							_ = resp.Body.Close()
						}
					} else if req, rErr := http.NewRequestWithContext(callCtx, http.MethodPost, u, bytes.NewReader(body)); rErr == nil {
						req.Header.Set("Content-Type", "application/json")
						if resp, dErr := n.httpClient.Do(req); dErr == nil && resp != nil {
							_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
							_ = resp.Body.Close()
						}
					}
					callCancel()
				}
			}
		}
	})
}

func (n *Node) handleSyncRingPush(w http.ResponseWriter, r *http.Request) {
	if n == nil || n.syncRing == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "sync ring not enabled on this hub"})
		return
	}
	if n.submitLimiter != nil && !n.submitLimiter.AllowRequest(r) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": ErrRateLimited.Error()})
		return
	}
	callerPub, hasBRC104 := n.BRC104Caller(r)
	if !hasBRC104 && !isLoopbackRemote(r) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "BRC-104 authentication required for /v1/sync/push"})
		return
	}

	rawBody, err := io.ReadAll(io.LimitReader(r.Body, int64(n.syncRing.maxFrameBytes*2+16<<10)))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "read body: " + err.Error()})
		return
	}
	var req SyncRingPushRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}

	hopMeta := parseIncomingPushHop(r, n.nodePushID, n.maxPushHops)
	if !hopMeta.isPeerHop && req.PushHop {
		hopMeta = pushHopMeta{
			isPeerHop:  true,
			hasTTL:     true,
			forwardTTL: min(max(req.PushTTL, 0), maxAllowedPushHops),
			visited:    req.PushVisited,
		}
	}
	isTrustedPeerRelay := hopMeta.isPeerHop && (isLoopbackRemote(r) || n.isOperatorAuthorized(r))

	writerPub := strings.ToLower(strings.TrimSpace(req.WriterPub))
	if writerPub == "" {
		writerPub = callerPub
	}
	if writerPub == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "writerPub is required"})
		return
	}
	pubKey, _, pErr := core.ParseStrictCompressedPubKey(writerPub)
	if pErr != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid writerPub: " + pErr.Error()})
		return
	}

	ciphertext, err := base64.StdEncoding.DecodeString(strings.TrimSpace(req.CiphertextB64))
	if err != nil || len(ciphertext) == 0 || len(ciphertext) > n.syncRing.maxFrameBytes {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid or oversized ciphertextB64"})
		return
	}

	// Verify writer identity: direct BRC-104 match, trusted sibling Hub operator relay, or explicit writer ECDSA signature over frameHash.
	writerVerified := (hasBRC104 && strings.EqualFold(writerPub, callerPub)) || isTrustedPeerRelay
	if !writerVerified && strings.TrimSpace(req.WriterSigHex) != "" {
		frameHash := ComputeSyncFrameHash(req.GroupTag, writerPub, ciphertext)
		sigDigest := sha256.Sum256([]byte("nektar-sync-frame-sig-v1:" + frameHash))
		if sigBytes, hErr := hex.DecodeString(strings.TrimSpace(req.WriterSigHex)); hErr == nil {
			if sig, sErr := ec.ParseDERSignature(sigBytes); sErr == nil && sig.Verify(sigDigest[:], pubKey) {
				writerVerified = true
			}
		}
	}
	if !writerVerified {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "writerPub must match authenticated BRC-104 identity or carry a valid writerSigHex"})
		return
	}
	if n.denyList != nil {
		if reason, blocked := n.denyList.Check("pubkey", writerPub); blocked {
			writeJSON(w, http.StatusUnavailableForLegalReasons, map[string]string{"error": reason})
			return
		}
	}

	now := time.Now()
	if !isTrustedPeerRelay && !n.syncRing.allowFreePush(writerPub) {
		powSol := strings.TrimSpace(r.Header.Get("X-Nektar-PoW"))
		if powSol == "" {
			powSol = strings.TrimSpace(req.PoW)
		}
		if pErr := core.VerifyPoWSolution(core.ProcessHMACSalt(), "sync-ring", syncBurstPoWBits, powSol, now); pErr != nil {
			chal := core.IssuePoWChallenge(core.ProcessHMACSalt(), "sync-ring", syncBurstPoWBits, now)
			w.Header().Set("X-Nektar-PoW-Challenge", chal)
			writeJSON(w, http.StatusTooManyRequests, map[string]any{
				"error":        "pow_required",
				"powChallenge": chal,
			})
			return
		}
	}

	res, err := n.syncRing.push(r.Context(), req.GroupTag, writerPub, req.PrevHash, ciphertext, now)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	if !res.Duplicate {
		if n.sseTopics != nil {
			n.sseTopics.PublishWakeup(SSEWakeupEvent{
				Key:    "sync:" + res.GroupTag,
				Seq:    res.Seq,
				Writer: writerPub,
				Hash:   res.FrameHash,
				HubTS:  res.CreatedAt,
			})
		}
		if len(n.gaspPeers) > 0 && n.syncRing.fwdCh != nil {
			pushCtx := withPushHopMeta(r.Context(), hopMeta)
			if nextTTL, visited, _, ok := resolveForwardPushHop(pushCtx, n.nodePushID, n.maxPushHops); ok {
				fwdReq := SyncRingPushRequest{
					GroupTag:      res.GroupTag,
					WriterPub:     writerPub,
					WriterSigHex:  req.WriterSigHex,
					PrevHash:      req.PrevHash,
					CiphertextB64: req.CiphertextB64,
				}
				select {
				case n.syncRing.fwdCh <- syncForwardJob{req: fwdReq, nextTTL: nextTTL, visited: visited}:
				default:
				}
			}
		}
	}
	w.Header().Set(PushNodeHeader, n.nodePushID)
	status := http.StatusCreated
	if res.Duplicate {
		status = http.StatusOK
	}
	writeJSON(w, status, res)
}

func (n *Node) handleSyncRingPull(w http.ResponseWriter, r *http.Request) {
	if n == nil || n.syncRing == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "sync ring not enabled on this hub"})
		return
	}
	if n.lookupLimiter != nil && !n.lookupLimiter.AllowRequest(r) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": ErrRateLimited.Error()})
		return
	}
	if _, ok := n.BRC104Caller(r); !ok && !isLoopbackRemote(r) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "BRC-104 authentication required for /v1/sync/pull"})
		return
	}
	tag := strings.TrimSpace(r.URL.Query().Get("tag"))
	var sinceSeq uint64
	if raw := strings.TrimSpace(r.URL.Query().Get("since")); raw != "" {
		v, err := strconv.ParseUint(raw, 10, 64)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid since parameter"})
			return
		}
		sinceSeq = v
	}
	limit := defaultSyncPullLimit
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 {
			limit = v
		}
	}
	res, err := n.syncRing.pull(r.Context(), tag, sinceSeq, limit, time.Now())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (n *Node) handleSyncRingHead(w http.ResponseWriter, r *http.Request) {
	if n == nil || n.syncRing == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "sync ring not enabled on this hub"})
		return
	}
	if _, ok := n.BRC104Caller(r); !ok && !isLoopbackRemote(r) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "BRC-104 authentication required for /v1/sync/head"})
		return
	}
	tag := strings.TrimSpace(r.URL.Query().Get("tag"))
	headSeq, cnt, totalBytes, err := n.syncRing.head(r.Context(), tag, time.Now())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"groupTag":   strings.ToLower(tag),
		"headSeq":    headSeq,
		"frameCount": cnt,
		"totalBytes": totalBytes,
	})
}
