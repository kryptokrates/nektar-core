package bstack

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	authhttp "github.com/bsv-blockchain/go-sdk/auth/clients/authhttp"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/chirp"
	"github.com/lightwebinc/bcommon/heldpay"
	"github.com/lightwebinc/bstore/auth104"
	"github.com/lightwebinc/bstore/storerec"

	"github.com/kryptokrates/nektar-core/core"
	policy "github.com/kryptokrates/nektar-core/guard"
)

const (
	defaultUploadSessionLife     = 30 * time.Minute
	maxUploadSessionsGlobal      = 256
	maxUploadSessionsPerIdentity = 8
	maxUploadSessionsPerSubnet   = 24
	maxUploadObjectsSession      = 1 << 14
	defaultMaxUnclaimedBytes     = 512 << 20 // 512 MiB staged pool cap on embedded hub
	DefaultBstoreFreeTierBytes   = 64 << 10  // 64 KiB free tier for small capsules
	DefaultBstorePricePerMiBSats = 10        // default volumetric rate (10 sats/MiB, min 10 sats) on monetized Hubs
	maxIssuedPaymentPrefixes     = 4096
	issuedPaymentPrefixTTL       = 10 * time.Minute
)

// ChirpPaymentVerifier validates and internalizes a BRC-105 X-BSV-Payment header for an upload session.
// consumePrefix validates that prefix was issued by this host to callerPubHex and marks it spent atomically.
type ChirpPaymentVerifier func(
	ctx context.Context,
	callerPubHex string,
	requiredSats uint64,
	paymentHeader string,
	consumePrefix func(prefix string) (uint64, bool),
) error

// ChirpRevenueStats snapshots cumulative volumetric bstore BRC-105 payment counters on ChirpHost.
type ChirpRevenueStats struct {
	PaidUploads uint64 `json:"paidUploads"`
	SatsEarned  uint64 `json:"satsEarned"`
	Refused402  uint64 `json:"refused402"`
}

type chirpIssuedPrefix struct {
	owner        string
	requiredSats uint64
	expires      time.Time
}

// ChirpQuotaConfig configures disk, staging, PoW, and free-tier upload gates on ChirpHost.
type ChirpQuotaConfig struct {
	MinDiskFreeBytes     uint64
	MinDiskFreeRatio     float64
	MaxUnclaimedBytes    uint64
	FreeTierMaxBytes     uint64 // when > 0, closures > FreeTierMaxBytes require X-BSV-Payment
	PricePerMiBSats      uint64 // sats per MiB (ceil, min PricePerMiBSats) when EnforcePaidAboveFree is true
	UploadPoWBits        int    // when > 0, requires stateless Hashcash X-Nektar-PoW on POST /chirp/v1/uploads
	EnforcePaidAboveFree bool
}

type chirpUploadSession struct {
	id          string
	owner       string
	subnetKey   string
	maxDeclared uint64
	stagedBytes uint64
	expires     time.Time
	objects     map[[32]byte]uint64
	committed   map[[32]byte]bool
}

// ChirpHost serves LightBSV's standard BRC-104 + BRC-167 CHIRP upload session and 3-segment
// object endpoints (`POST /.well-known/auth`, `POST /chirp/v1/uploads`,
// `PUT|HEAD /chirp/v1/uploads/{id}/objects/{object}`, `POST /chirp/v1/uploads/{id}/commit`,
// and `GET|HEAD|OPTIONS /chirp/v1/{root}/objects/{object}`) backed by `bstore/backend.Native`.
type ChirpHost struct {
	dir         string
	ownsTempDir bool
	baseURL     string
	store       *NativeBackendStore
	auth        *auth104.Server
	mux         *http.ServeMux

	mu              sync.RWMutex
	uploads         map[string]*chirpUploadSession
	holdings        map[[32]byte]map[[32]byte]bool
	totalUnclaimed  uint64
	deny            *policy.DenyList
	quotas          ChirpQuotaConfig
	paymentVerifier ChirpPaymentVerifier
	issuedPrefixes  map[string]chirpIssuedPrefix

	paidUploads atomic.Uint64
	satsEarned  atomic.Uint64
	refused402  atomic.Uint64
}

// NewChirpHost opens or creates a BRC-104/167 CHIRP host under dir (or a temporary directory if dir == "").
func NewChirpHost(ctx context.Context, dir, baseURL string, walletIfc auth104.Wallet) (*ChirpHost, error) {
	ownsTemp := false
	if strings.TrimSpace(dir) == "" {
		td, err := os.MkdirTemp("", "nektar-chirp-host-*")
		if err != nil {
			return nil, fmt.Errorf("chirp host: temp dir: %w", err)
		}
		dir = td
		ownsTemp = true
	} else if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("chirp host: mkdir: %w", err)
	}

	if walletIfc == nil {
		pw, err := loadOrCreateChirpHostWallet(filepath.Join(dir, "identity.hex"))
		if err != nil {
			if ownsTemp {
				_ = os.RemoveAll(dir)
			}
			return nil, err
		}
		walletIfc = pw
	}

	store, err := OpenNativeBackendStore(filepath.Join(dir, "store"), strings.TrimRight(strings.TrimSpace(baseURL), "/"))
	if err != nil {
		if ownsTemp {
			_ = os.RemoveAll(dir)
		}
		return nil, err
	}

	authSrv, err := auth104.New(ctx, auth104.Config{
		Wallet:     walletIfc,
		Handshakes: auth104.Budget{Rate: 200, Burst: 400},
		PerAddress: auth104.Budget{Rate: 100, Burst: 200},
		Responses:  auth104.Budget{Rate: 250, Burst: 500},
		ClientAddr: func(r *http.Request) string {
			if addr, ok := core.ExtractTrustedClientAddr(r, core.TrustedProxiesFromEnv()); ok {
				return addr.String()
			}
			return r.RemoteAddr
		},
	})
	if err != nil {
		if ownsTemp {
			_ = os.RemoveAll(dir)
		}
		return nil, fmt.Errorf("chirp host: auth104: %w", err)
	}

	h := &ChirpHost{
		dir:            dir,
		ownsTempDir:    ownsTemp,
		baseURL:        strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		store:          store,
		auth:           authSrv,
		uploads:        make(map[string]*chirpUploadSession),
		holdings:       make(map[[32]byte]map[[32]byte]bool),
		issuedPrefixes: make(map[string]chirpIssuedPrefix),
		quotas: ChirpQuotaConfig{
			MinDiskFreeBytes:  256 << 20,
			MinDiskFreeRatio:  0.02,
			MaxUnclaimedBytes: defaultMaxUnclaimedBytes,
			FreeTierMaxBytes:  DefaultBstoreFreeTierBytes,
			PricePerMiBSats:   DefaultBstorePricePerMiBSats,
		},
	}
	if err := os.MkdirAll(filepath.Join(dir, "roots"), 0o700); err != nil {
		if ownsTemp {
			_ = os.RemoveAll(dir)
		}
		return nil, err
	}
	h.replayHeldRoots()
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	h.mux = mux
	return h, nil
}

// LoadOrCreateHostProtoWallet loads or atomically creates a persistent mode-0600 secp256k1 identity
// key at keyPath and wraps it in a BRC-100 *sdkwallet.CompletedProtoWallet (ephemeral in-RAM if keyPath is empty).
func LoadOrCreateHostProtoWallet(keyPath string) (*sdkwallet.CompletedProtoWallet, error) {
	if strings.TrimSpace(keyPath) == "" {
		priv, err := ec.NewPrivateKey()
		if err != nil {
			return nil, err
		}
		return sdkwallet.NewCompletedProtoWallet(priv)
	}
	return loadOrCreateChirpHostWallet(keyPath)
}

func loadOrCreateChirpHostWallet(keyPath string) (*sdkwallet.CompletedProtoWallet, error) {
	var priv *ec.PrivateKey
	if raw, err := os.ReadFile(keyPath); err == nil {
		if kb, dErr := hex.DecodeString(strings.TrimSpace(string(raw))); dErr == nil && len(kb) == 32 {
			priv, _ = ec.PrivateKeyFromBytes(kb)
		}
	}
	if priv == nil {
		var err error
		priv, err = ec.NewPrivateKey()
		if err != nil {
			return nil, fmt.Errorf("chirp host: generate key: %w", err)
		}
		_ = os.WriteFile(keyPath, []byte(hex.EncodeToString(priv.Serialize())), 0o600)
		_ = core.HardenSecretFileACL(keyPath)
	}
	return sdkwallet.NewCompletedProtoWallet(priv)
}

// SetDenyList wires a hot-reloaded operator takedown denylist (`HTTP 451`) onto ChirpHost.
func (h *ChirpHost) SetDenyList(dl *policy.DenyList) {
	if h == nil {
		return
	}
	h.mu.Lock()
	h.deny = dl
	h.mu.Unlock()
}

// SetQuotaConfig updates ChirpHost's disk circuit breaker, staging pool cap, PoW, and free-tier rules.
func (h *ChirpHost) SetQuotaConfig(q ChirpQuotaConfig) {
	if h == nil {
		return
	}
	h.mu.Lock()
	h.quotas = q
	h.mu.Unlock()
}

// QuotaConfig returns a copy of ChirpHost's current quota configuration.
func (h *ChirpHost) QuotaConfig() ChirpQuotaConfig {
	if h == nil {
		return ChirpQuotaConfig{}
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.quotas
}

// SetPaymentVerifier wires a BRC-105 payment verifier (SPV + BRC-29 internalization) for closures
// above FreeTierMaxBytes when EnforcePaidAboveFree is enabled.
func (h *ChirpHost) SetPaymentVerifier(fn ChirpPaymentVerifier) {
	if h == nil {
		return
	}
	h.mu.Lock()
	h.paymentVerifier = fn
	h.mu.Unlock()
}

// RevenueStats snapshots cumulative volumetric bstore BRC-105 payment counters on this ChirpHost.
func (h *ChirpHost) RevenueStats() ChirpRevenueStats {
	if h == nil {
		return ChirpRevenueStats{}
	}
	return ChirpRevenueStats{
		PaidUploads: h.paidUploads.Load(),
		SatsEarned:  h.satsEarned.Load(),
		Refused402:  h.refused402.Load(),
	}
}

func calcChirpUploadFee(declaredBytes, pricePerMiBSats uint64) uint64 {
	rate := pricePerMiBSats
	if rate == 0 {
		rate = DefaultBstorePricePerMiBSats
	}
	if declaredBytes == 0 {
		return rate
	}
	mibs := (declaredBytes + (1 << 20) - 1) / (1 << 20)
	if mibs == 0 {
		mibs = 1
	}
	return max(rate, mibs*rate)
}

func (h *ChirpHost) issuePaymentChallenge(ownerLower string, requiredSats uint64, desc string) auth104.Reply {
	var raw [16]byte
	_, _ = rand.Read(raw[:])
	prefix := base64.StdEncoding.EncodeToString(raw[:])
	now := time.Now()
	h.mu.Lock()
	if h.issuedPrefixes == nil {
		h.issuedPrefixes = make(map[string]chirpIssuedPrefix)
	}
	if len(h.issuedPrefixes) >= maxIssuedPaymentPrefixes {
		for k, v := range h.issuedPrefixes {
			if now.After(v.expires) {
				delete(h.issuedPrefixes, k)
			}
		}
		if len(h.issuedPrefixes) >= maxIssuedPaymentPrefixes {
			for k := range h.issuedPrefixes {
				delete(h.issuedPrefixes, k)
				break
			}
		}
	}
	h.issuedPrefixes[prefix] = chirpIssuedPrefix{
		owner:        ownerLower,
		requiredSats: requiredSats,
		expires:      now.Add(issuedPaymentPrefixTTL),
	}
	h.mu.Unlock()
	h.refused402.Add(1)
	return auth104.Error(
		http.StatusPaymentRequired,
		"ERR_PAYMENT_REQUIRED",
		desc,
		"X-BSV-Payment-Version", "1.0",
		"X-BSV-Payment-Satoshis-Required", strconv.FormatUint(requiredSats, 10),
		"X-BSV-Payment-Derivation-Prefix", prefix,
	)
}

func (h *ChirpHost) consumeIssuedPrefixFor(ownerLower string) func(prefix string) (uint64, bool) {
	return func(prefix string) (uint64, bool) {
		key := strings.TrimSpace(prefix)
		if key == "" {
			return 0, false
		}
		now := time.Now()
		h.mu.Lock()
		defer h.mu.Unlock()
		rec, ok := h.issuedPrefixes[key]
		if !ok {
			return 0, false
		}
		delete(h.issuedPrefixes, key)
		if now.After(rec.expires) || rec.owner != ownerLower {
			return 0, false
		}
		return rec.requiredSats, true
	}
}

func (h *ChirpHost) sweepExpiredUploadsLocked(now time.Time) [][32]byte {
	var orphanObjs [][32]byte
	for id, old := range h.uploads {
		if !now.After(old.expires) {
			continue
		}
		if h.totalUnclaimed >= old.stagedBytes {
			h.totalUnclaimed -= old.stagedBytes
		} else {
			h.totalUnclaimed = 0
		}
		if len(old.committed) == 0 {
			for obj := range old.objects {
				if !h.isHeldAnywhereLocked(obj) {
					orphanObjs = append(orphanObjs, obj)
				}
			}
		}
		delete(h.uploads, id)
	}
	return orphanObjs
}

func (h *ChirpHost) replayHeldRoots() {
	ents, err := os.ReadDir(filepath.Join(h.dir, "roots"))
	if err != nil {
		return
	}
	for _, e := range ents {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		rootHex := strings.TrimSuffix(e.Name(), ".json")
		rb, dErr := hex.DecodeString(rootHex)
		if dErr != nil || len(rb) != 32 {
			continue
		}
		raw, rErr := os.ReadFile(filepath.Join(h.dir, "roots", e.Name()))
		if rErr != nil {
			continue
		}
		var objHexes []string
		if json.Unmarshal(raw, &objHexes) != nil || len(objHexes) == 0 {
			continue
		}
		var root [32]byte
		copy(root[:], rb)
		set := make(map[[32]byte]bool, len(objHexes))
		for _, oh := range objHexes {
			ob, oErr := hex.DecodeString(oh)
			if oErr == nil && len(ob) == 32 {
				var obj [32]byte
				copy(obj[:], ob)
				set[obj] = true
			}
		}
		if len(set) > 0 {
			h.holdings[root] = set
		}
	}
}

func (h *ChirpHost) persistHeldRoot(root [32]byte, set map[[32]byte]bool) error {
	hexes := make([]string, 0, len(set))
	for obj := range set {
		hexes = append(hexes, hex.EncodeToString(obj[:]))
	}
	raw, err := json.Marshal(hexes)
	if err != nil {
		return err
	}
	p := filepath.Join(h.dir, "roots", hex.EncodeToString(root[:])+".json")
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// Store returns the underlying NativeBackendStore.
func (h *ChirpHost) Store() *NativeBackendStore {
	if h == nil {
		return nil
	}
	return h.store
}

// Close releases temporary directory resources when owned by ChirpHost.
func (h *ChirpHost) Close() error {
	if h != nil && h.ownsTempDir && h.dir != "" {
		return os.RemoveAll(h.dir)
	}
	return nil
}

// ServeHTTP implements http.Handler for standalone test servers.
func (h *ChirpHost) Handler() http.Handler { return h }

func (h *ChirpHost) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mux.ServeHTTP(w, r)
}

// SetAuth104 shares a host-level BRC-104 server (`auth104.Server`) with ChirpHost so bare-origin
// Hub routes and `/chirp/v1/uploads*` share one `POST /.well-known/auth` session map.
func (h *ChirpHost) SetAuth104(srv *auth104.Server) {
	if h == nil || srv == nil {
		return
	}
	h.auth = srv
}

// RegisterRoutes mounts BRC-104 handshake, BRC-167 upload sessions, and 3-segment object reads onto mux.
func (h *ChirpHost) RegisterRoutes(mux *http.ServeMux) {
	if h == nil || mux == nil {
		return
	}
	mux.HandleFunc(auth104.HandshakePath, h.auth.Handshake)
	h.RegisterUploadAndObjectRoutes(mux)
}

// RegisterUploadAndObjectRoutes mounts `/chirp/v1/uploads*` and `/chirp/v1/` without re-registering `/.well-known/auth`.
func (h *ChirpHost) RegisterUploadAndObjectRoutes(mux *http.ServeMux) {
	if h == nil || mux == nil {
		return
	}
	mux.HandleFunc("/chirp/v1/uploads", h.handleUploadCreate)
	mux.HandleFunc("/chirp/v1/uploads/", h.handleUploadSession)
	mux.HandleFunc("/chirp/v1/", h.handleGetObject)
}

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
	if err := core.CheckDiskCircuitBreaker(h.dir, q.MinDiskFreeBytes, q.MinDiskFreeRatio); err != nil {
		auth104.Write(w, auth104.Error(http.StatusInsufficientStorage, "ERR_DISK_FULL", err.Error()))
		return
	}
	if q.UploadPoWBits > 0 {
		now := time.Now()
		if pErr := core.VerifyPoWSolution(core.ProcessHMACSalt(), "chirp-upload", q.UploadPoWBits, r.Header.Get("X-Nektar-PoW"), now); pErr != nil {
			chal := core.IssuePoWChallenge(core.ProcessHMACSalt(), "chirp-upload", q.UploadPoWBits, now)
			w.Header().Set("X-Nektar-PoW-Challenge", chal)
			auth104.Write(w, auth104.Error(http.StatusTooManyRequests, "ERR_POW_REQUIRED", "solve X-Nektar-PoW-Challenge in X-Nektar-PoW header"))
			return
		}
	}
	subnetKey := core.ClientSubnetSybilKey(r, core.TrustedProxiesFromEnv(), core.ProcessHMACSalt())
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
			if payVerifier != nil {
				if err := payVerifier(ctx, ownerLower, requiredSats, payHdr, h.consumeIssuedPrefixFor(ownerLower)); err != nil {
					return h.issuePaymentChallenge(ownerLower, requiredSats, "bstore payment rejected: "+err.Error())
				}
				h.paidUploads.Add(1)
				h.satsEarned.Add(requiredSats)
			}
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
	if err := core.CheckDiskCircuitBreaker(h.dir, q.MinDiskFreeBytes, q.MinDiskFreeRatio); err != nil {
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
		if errors.Is(err, core.ErrInsufficientDiskSpace) {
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
		parts := strings.Split(rest, "/")
		for _, seg := range parts {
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
			wg.Add(1)
			go func() {
				defer wg.Done()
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
			}()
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
		if sol, sErr := core.SolvePoW(powChal); sErr == nil && sol != "" {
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
	for i := len(hashes) - 1; i >= 0; i-- {
		if raw, err := objStore.GetObject(hashes[i]); err == nil {
			if _, dErr := chirp.DecodeRoot(raw); dErr == nil {
				return hashes[i]
			}
		}
	}
	return hashes[len(hashes)-1]
}
