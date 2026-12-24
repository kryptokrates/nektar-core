package bstack

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	policy "github.com/kryptokrates/nektar-core/guard"
	"github.com/lightwebinc/bcommon/chirp"
	"github.com/lightwebinc/bstore/auth104"
	"github.com/lightwebinc/bstore/storerec"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-core/protocol"
	"github.com/kryptokrates/nektar-core/sysutil"
)

func (h *ChirpHost) handleUploadCreate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		auth104.Write(w, auth104.Error(http.StatusMethodNotAllowed, "ERR_METHOD", "uploads is a POST"))
		return
	}
	h.mu.RLock()
	q := h.quotas
	dl := h.deny
	payVerifier := h.paymentVerifier
	h.mu.RUnlock()
	if err := sysutil.CheckDiskCircuitBreaker(h.dir, q.MinDiskFreeBytes, q.MinDiskFreeRatio); err != nil {
		auth104.Write(w, auth104.Error(http.StatusInsufficientStorage, "ERR_DISK_FULL", err.Error()))
		return
	}
	if q.UploadPoWBits > 0 {
		now := time.Now()
		if pErr := protocol.VerifyPoWSolution(sysutil.ProcessHMACSalt(), "chirp-upload", q.UploadPoWBits, r.Header.Get("X-Nektar-PoW"), now); pErr != nil {
			chal := protocol.IssuePoWChallenge(sysutil.ProcessHMACSalt(), "chirp-upload", q.UploadPoWBits, now)
			w.Header().Set("X-Nektar-PoW-Challenge", chal)
			auth104.Write(w, auth104.Error(http.StatusTooManyRequests, "ERR_POW_REQUIRED", "solve X-Nektar-PoW-Challenge in X-Nektar-PoW header"))
			return
		}
	}
	subnetKey := sysutil.ClientSubnetSybilKey(r, sysutil.TrustedProxiesFromEnv(), sysutil.ProcessHMACSalt())
	h.auth.Serve(w, r, 4<<10, func(ctx context.Context, reqHTTP *http.Request, body []byte, who *auth104.Caller) auth104.Reply {
		if who == nil {
			return auth104.Error(http.StatusUnauthorized, "ERR_AUTH_REQUIRED", "an upload session is opened over BRC-104 authentication")
		}
		if dl != nil {
			if reason, blocked := dl.Check(policy.DenyKindPubKey, who.Hex); blocked {
				return auth104.Error(http.StatusUnavailableForLegalReasons, "ERR_BLOCKED", reason)
			}
		}
		var req struct {
			RetentionSeconds string  `json:"retentionSeconds"`
			LogicalLength    *string `json:"logicalLength"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			return auth104.Error(http.StatusBadRequest, "ERR_BAD_REQUEST", "the body is not {retentionSeconds, logicalLength}")
		}
		if v, err := strconv.ParseUint(req.RetentionSeconds, 10, 64); err != nil || v == 0 {
			return auth104.Error(http.StatusBadRequest, "ERR_BAD_REQUEST", "retentionSeconds is a positive decimal string")
		}
		var declared uint64
		if req.LogicalLength != nil {
			v, err := strconv.ParseUint(*req.LogicalLength, 10, 64)
			if err != nil {
				return auth104.Error(http.StatusBadRequest, "ERR_BAD_REQUEST", "logicalLength is null or a decimal string")
			}
			if v > MaxChirpTotalBytes {
				return auth104.Error(http.StatusRequestEntityTooLarge, "ERR_TOO_LARGE", "the object exceeds maximum closure size")
			}
			declared = v
		}
		ownerLower := strings.ToLower(who.Hex)
		if q.EnforcePaidAboveFree && q.FreeTierMaxBytes > 0 && (declared == 0 || declared > q.FreeTierMaxBytes) {
			requiredSats := calcChirpUploadFee(declared, q.PricePerMiBSats)
			payHdr := strings.TrimSpace(reqHTTP.Header.Get("X-BSV-Payment"))
			if payHdr == "" {
				return h.issuePaymentChallenge(
					ownerLower,
					requiredSats,
					fmt.Sprintf("free bstore tier is capped at %d bytes; pay %d sats via BRC-105 X-BSV-Payment", q.FreeTierMaxBytes, requiredSats),
				)
			}
			if payVerifier == nil {
				return auth104.Error(http.StatusServiceUnavailable, "ERR_PAYMENT_VERIFIER_UNCONFIGURED", "paid CHIRP uploads are unavailable because no payment verifier is configured")
			}
			if err := payVerifier(ctx, ownerLower, requiredSats, payHdr, h.consumeIssuedPrefixFor(ownerLower)); err != nil {
				return h.issuePaymentChallenge(ownerLower, requiredSats, "bstore payment rejected: "+err.Error())
			}
			h.paidUploads.Add(1)
			h.satsEarned.Add(requiredSats)
		}
		now := time.Now()
		var idBuf [16]byte
		_, _ = rand.Read(idBuf[:])
		sess := &chirpUploadSession{
			id:          hex.EncodeToString(idBuf[:]),
			owner:       ownerLower,
			subnetKey:   subnetKey,
			maxDeclared: declared,
			expires:     now.Add(defaultUploadSessionLife),
			objects:     make(map[[32]byte]uint64),
			committed:   make(map[[32]byte]bool),
		}
		h.mu.Lock()
		orphans := h.sweepExpiredUploadsLocked(now)
		var openGlobal, ownerOpen, subnetOpen int
		for _, active := range h.uploads {
			if len(active.committed) > 0 {
				continue
			}
			openGlobal++
			if active.owner == ownerLower {
				ownerOpen++
			}
			if subnetKey != "" && active.subnetKey == subnetKey {
				subnetOpen++
			}
		}
		if openGlobal >= maxUploadSessionsGlobal || ownerOpen >= maxUploadSessionsPerIdentity || subnetOpen >= maxUploadSessionsPerSubnet {
			h.mu.Unlock()
			for _, obj := range orphans {
				_ = h.store.DeleteObject(obj)
			}
			return auth104.Error(http.StatusTooManyRequests, "ERR_RATE_LIMITED", "upload session quota exceeded for identity or subnet", "Retry-After", "2")
		}
		if q.MaxUnclaimedBytes > 0 && h.totalUnclaimed >= q.MaxUnclaimedBytes {
			h.mu.Unlock()
			for _, obj := range orphans {
				_ = h.store.DeleteObject(obj)
			}
			return auth104.Error(http.StatusTooManyRequests, "ERR_STAGING_FULL", "unclaimed upload staging pool is full")
		}
		h.uploads[sess.id] = sess
		h.mu.Unlock()
		for _, obj := range orphans {
			_ = h.store.DeleteObject(obj)
		}
		return auth104.JSON(http.StatusCreated, map[string]string{
			"uploadId":         sess.id,
			"stagingExpiresAt": strconv.FormatInt(sess.expires.Unix(), 10),
		})
	})
}

func (h *ChirpHost) getSession(id, ownerHex string) *chirpUploadSession {
	h.mu.RLock()
	defer h.mu.RUnlock()
	sess := h.uploads[id]
	if sess == nil || !strings.EqualFold(sess.owner, ownerHex) || time.Now().After(sess.expires) {
		return nil
	}
	return sess
}

func (h *ChirpHost) handleUploadSession(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/chirp/v1/uploads/")
	parts := strings.Split(rest, "/")
	switch {
	case len(parts) == 3 && parts[1] == "objects" && (r.Method == http.MethodPut || r.Method == http.MethodHead):
		obj, err := chirp.ParseIdentifier(parts[2])
		if err != nil {
			auth104.Write(w, auth104.Error(http.StatusNotFound, "ERR_NOT_FOUND", "not an object identifier"))
			return
		}
		h.auth.Serve(w, r, MaxChirpObjectBytes, func(_ context.Context, r *http.Request, body []byte, who *auth104.Caller) auth104.Reply {
			return h.uploadObject(r.Method, parts[0], obj, body, who)
		})
	case len(parts) == 2 && parts[1] == "commit" && r.Method == http.MethodPost:
		h.auth.Serve(w, r, 4<<10, func(_ context.Context, r *http.Request, body []byte, who *auth104.Caller) auth104.Reply {
			return h.uploadCommit(r, parts[0], body, who)
		})
	default:
		auth104.Write(w, auth104.Error(http.StatusNotFound, "ERR_NOT_FOUND", "no such upload route"))
	}
}

func (h *ChirpHost) uploadObject(method, id string, obj [32]byte, body []byte, who *auth104.Caller) auth104.Reply {
	if who == nil {
		return auth104.Error(http.StatusUnauthorized, "ERR_AUTH_REQUIRED", "uploads are over BRC-104 authentication")
	}
	h.mu.RLock()
	dl := h.deny
	q := h.quotas
	h.mu.RUnlock()
	if dl != nil {
		objHex := hex.EncodeToString(obj[:])
		if reason, blocked := dl.Check(policy.DenyKindSHA256, objHex); blocked {
			return auth104.Error(http.StatusUnavailableForLegalReasons, "ERR_BLOCKED", reason)
		}
		if reason, blocked := dl.Check(policy.DenyKindRoot, objHex); blocked {
			return auth104.Error(http.StatusUnavailableForLegalReasons, "ERR_BLOCKED", reason)
		}
	}
	sess := h.getSession(id, who.Hex)
	if sess == nil {
		return auth104.Error(http.StatusNotFound, "ERR_NOT_FOUND", "no such upload session for this identity")
	}
	if method == http.MethodHead {
		h.mu.RLock()
		_, has := sess.objects[obj]
		h.mu.RUnlock()
		if has && h.store.Has(obj) {
			return auth104.Reply{Status: http.StatusOK}
		}
		return auth104.Reply{Status: http.StatusNotFound}
	}
	if err := sysutil.CheckDiskCircuitBreaker(h.dir, q.MinDiskFreeBytes, q.MinDiskFreeRatio); err != nil {
		return auth104.Error(http.StatusInsufficientStorage, "ERR_DISK_FULL", err.Error())
	}
	if sha256.Sum256(body) != obj {
		return auth104.Error(http.StatusUnprocessableEntity, "ERR_DIGEST", "the body does not hash to the object identifier")
	}
	bodyLen := uint64(len(body))
	h.mu.RLock()
	full := len(sess.objects) >= maxUploadObjectsSession
	_, had := sess.objects[obj]
	nextSessBytes := sess.stagedBytes + bodyLen
	nextGlobalBytes := h.totalUnclaimed + bodyLen
	h.mu.RUnlock()
	if full && !had {
		return auth104.Error(http.StatusRequestEntityTooLarge, "ERR_TOO_LARGE", "session object limit reached")
	}
	if !had {
		if nextSessBytes > MaxChirpTotalBytes {
			return auth104.Error(http.StatusRequestEntityTooLarge, "ERR_TOO_LARGE", "session staged bytes exceed max closure size")
		}
		if q.EnforcePaidAboveFree && sess.maxDeclared > 0 {
			headroom := max(uint64(64<<10), sess.maxDeclared/16)
			if nextSessBytes > sess.maxDeclared+headroom {
				return auth104.Error(http.StatusRequestEntityTooLarge, "ERR_TOO_LARGE", "staged bytes exceed paid logicalLength declaration")
			}
		}
		if q.EnforcePaidAboveFree && q.FreeTierMaxBytes > 0 && sess.maxDeclared <= q.FreeTierMaxBytes && nextSessBytes > q.FreeTierMaxBytes+4096 {
			return auth104.Error(http.StatusPaymentRequired, "ERR_PAYMENT_REQUIRED", "staged bytes exceed unpaid free-tier quota")
		}
		if q.MaxUnclaimedBytes > 0 && nextGlobalBytes > q.MaxUnclaimedBytes {
			return auth104.Error(http.StatusTooManyRequests, "ERR_STAGING_FULL", "unclaimed upload staging pool exhausted")
		}
	}
	status := http.StatusCreated
	if h.store.Has(obj) {
		status = http.StatusNoContent
	} else if err := h.store.PutObject(obj, body); err != nil {
		if errors.Is(err, sysutil.ErrInsufficientDiskSpace) {
			return auth104.Error(http.StatusInsufficientStorage, "ERR_DISK_FULL", err.Error())
		}
		return auth104.Error(http.StatusInternalServerError, "ERR_STORE", err.Error())
	}
	h.mu.Lock()
	if _, existed := sess.objects[obj]; !existed {
		sess.objects[obj] = bodyLen
		sess.stagedBytes += bodyLen
		h.totalUnclaimed += bodyLen
	}
	h.mu.Unlock()
	return auth104.Reply{Status: status}
}

func (h *ChirpHost) uploadCommit(r *http.Request, id string, body []byte, who *auth104.Caller) auth104.Reply {
	if who == nil {
		return auth104.Error(http.StatusUnauthorized, "ERR_AUTH_REQUIRED", "uploads are over BRC-104 authentication")
	}
	sess := h.getSession(id, who.Hex)
	if sess == nil {
		return auth104.Error(http.StatusNotFound, "ERR_NOT_FOUND", "no such upload session for this identity")
	}
	var req struct {
		RootIdentifier string `json:"rootIdentifier"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		return auth104.Error(http.StatusBadRequest, "ERR_BAD_REQUEST", "the body is not {rootIdentifier}")
	}
	root, err := chirp.ParseIdentifier(req.RootIdentifier)
	if err != nil {
		return auth104.Error(http.StatusBadRequest, "ERR_BAD_REQUEST", "rootIdentifier is not a UHRP identifier")
	}
	h.mu.RLock()
	dl := h.deny
	h.mu.RUnlock()
	if dl != nil {
		rootHex := hex.EncodeToString(root[:])
		if reason, blocked := dl.Check(policy.DenyKindRoot, rootHex); blocked {
			return auth104.Error(http.StatusUnavailableForLegalReasons, "ERR_BLOCKED", reason)
		}
		if reason, blocked := dl.Check(policy.DenyKindSHA256, rootHex); blocked {
			return auth104.Error(http.StatusUnavailableForLegalReasons, "ERR_BLOCKED", reason)
		}
	}

	closureSet := make(map[[32]byte]bool)
	fetch := func(obj [32]byte) ([]byte, error) {
		h.mu.RLock()
		_, staged := sess.objects[obj]
		held := h.isHeldAnywhereLocked(obj)
		h.mu.RUnlock()
		if !staged && !held {
			return nil, errors.New("not staged in this session")
		}
		raw, gErr := h.store.GetObject(obj)
		if gErr != nil {
			return nil, gErr
		}
		closureSet[obj] = true
		return raw, nil
	}
	if _, vErr := storerec.VerifyCHIRP(root, fetch); vErr != nil {
		return auth104.Error(http.StatusUnprocessableEntity, "ERR_CLOSURE", vErr.Error())
	}

	h.mu.Lock()
	if len(sess.committed) == 0 {
		if h.totalUnclaimed >= sess.stagedBytes {
			h.totalUnclaimed -= sess.stagedBytes
		} else {
			h.totalUnclaimed = 0
		}
		sess.stagedBytes = 0
	}
	sess.committed[root] = true
	h.holdings[root] = closureSet
	delete(h.uploads, id)
	h.mu.Unlock()
	_ = h.persistHeldRoot(root, closureSet)

	locBase := h.baseURL
	if locBase == "" && r != nil && r.Host != "" {
		scheme := "http"
		if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
			scheme = "https"
		}
		locBase = scheme + "://" + r.Host
	}
	return auth104.JSON(http.StatusCreated, map[string]any{
		"chirpURL":           chirp.URL(root),
		"uhrpURL":            "uhrp://" + req.RootIdentifier,
		"hostedFileLocation": ChirpObjectURL(locBase, root, root),
		"expiryTime":         uint64(time.Now().Add(30 * 24 * time.Hour).Unix()),
	})
}

func (h *ChirpHost) isHeldAnywhereLocked(obj [32]byte) bool {
	for _, set := range h.holdings {
		if set[obj] {
			return true
		}
	}
	return false
}

func (h *ChirpHost) handleGetObject(w http.ResponseWriter, r *http.Request) {
	h.mu.RLock()
	dl := h.deny
	h.mu.RUnlock()
	if dl != nil {
		rest := strings.TrimPrefix(r.URL.Path, "/chirp/v1/")
		parts := strings.SplitSeq(rest, "/")
		for seg := range parts {
			if seg == "" || seg == "objects" {
				continue
			}
			if parsed, err := chirp.ParseIdentifier(seg); err == nil {
				hx := hex.EncodeToString(parsed[:])
				if reason, blocked := dl.Check(policy.DenyKindSHA256, hx); blocked {
					dl.WriteHTTP451(w, reason)
					return
				}
				if reason, blocked := dl.Check(policy.DenyKindRoot, hx); blocked {
					dl.WriteHTTP451(w, reason)
					return
				}
			}
		}
	}
	serveChirpThreeSegment(w, r, h.store, func(root, obj [32]byte) bool {
		h.mu.RLock()
		set := h.holdings[root]
		ok := set != nil && set[obj]
		h.mu.RUnlock()
		return ok
	})
}

// TombstoneHash purges root or object hash from ChirpHost memory & disk when an operator issues a takedown.
func (h *ChirpHost) TombstoneHash(hash [32]byte) {
	if h == nil {
		return
	}
	var toDelete [][32]byte
	toDelete = append(toDelete, hash)
	h.mu.Lock()
	if set, ok := h.holdings[hash]; ok {
		delete(h.holdings, hash)
		for obj := range set {
			if !h.isHeldAnywhereLocked(obj) {
				toDelete = append(toDelete, obj)
			}
		}
	}
	for r, set := range h.holdings {
		if set[hash] {
			delete(set, hash)
			if len(set) == 0 {
				delete(h.holdings, r)
			}
		}
	}
	h.mu.Unlock()
	_ = os.Remove(filepath.Join(h.dir, "roots", hex.EncodeToString(hash[:])+".json"))
	for _, obj := range toDelete {
		_ = h.store.DeleteObject(obj)
	}
}

// ServeChirpObjectsHandler returns a standard BRC-167 3-segment HTTP handler (`GET|HEAD|OPTIONS /chirp/v1/{root}/objects/{object}`)
// backed by store. When allowObj is non-nil, only objects approved by allowObj are served; closure membership of obj under root
// is always verified via `bcommon/chirp.Verify` before serving.
func ServeChirpObjectsHandler(store ObjectStore, allowObj func([32]byte) bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if store == nil {
			http.NotFound(w, r)
			return
		}
		serveChirpThreeSegment(w, r, store, func(root, obj [32]byte) bool {
			if allowObj != nil && !allowObj(obj) {
				return false
			}
			inClosure := false
			_, err := chirp.Verify(root, func(h [32]byte) ([]byte, error) {
				if h == obj {
					inClosure = true
				}
				return store.GetObject(h)
			}, DefaultChirpLimits())
			return err == nil && inClosure
		})
	}
}

func serveChirpThreeSegment(
	w http.ResponseWriter,
	r *http.Request,
	store ObjectStore,
	authorize func(root, obj [32]byte) bool,
) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
		w.Header().Set("Allow", "GET, HEAD, OPTIONS")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, HEAD, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Range")
	w.Header().Set("Access-Control-Expose-Headers", "Content-Length, Content-Range, Accept-Ranges")
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	idx := strings.Index(r.URL.Path, "/chirp/v1/")
	if idx < 0 {
		http.NotFound(w, r)
		return
	}
	rest := r.URL.Path[idx+len("/chirp/v1/"):]
	parts := strings.Split(rest, "/")
	if len(parts) != 3 || parts[1] != "objects" {
		http.NotFound(w, r)
		return
	}
	root, err1 := chirp.ParseIdentifier(parts[0])
	obj, err2 := chirp.ParseIdentifier(parts[2])
	if err1 != nil || err2 != nil {
		http.NotFound(w, r)
		return
	}
	if authorize != nil && !authorize(root, obj) {
		http.NotFound(w, r)
		return
	}
	// Prefer zero-allocation streaming directly from bstore/backend.Native's read-only file handle
	// so concurrent GET/Range responses never copy up to 4 MiB objects into heap RAM.
	if opener, ok := store.(interface {
		Open([32]byte) (*os.File, error)
	}); ok {
		if f, oErr := opener.Open(obj); oErr == nil {
			defer f.Close()
			if info, sErr := f.Stat(); sErr == nil && info.Size() <= MaxChirpObjectBytes {
				var magicBuf [len(chirp.Magic)]byte
				n, _ := f.ReadAt(magicBuf[:], 0)
				ct := "application/octet-stream"
				if obj == root || (n == len(chirp.Magic) && bytes.Equal(magicBuf[:], chirp.Magic[:])) {
					ct = "application/vnd.bsv.chirp-node"
				}
				w.Header().Set("Content-Type", ct)
				w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
				w.Header().Set("ETag", `"`+hex.EncodeToString(obj[:])+`"`)
				http.ServeContent(w, r, "", time.Time{}, f)
				return
			}
		}
	}
	data, err := store.GetObject(obj)
	if err != nil || len(data) > MaxChirpObjectBytes || sha256.Sum256(data) != obj {
		http.NotFound(w, r)
		return
	}
	ct := "application/octet-stream"
	if obj == root || (len(data) >= len(chirp.Magic) && bytes.Equal(data[:len(chirp.Magic)], chirp.Magic[:])) {
		ct = "application/vnd.bsv.chirp-node"
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	w.Header().Set("ETag", `"`+hex.EncodeToString(obj[:])+`"`)
	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(data))
}
