package bstack

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	policy "github.com/kryptokrates/nektar-core/guard"
	"github.com/lightwebinc/bstore/auth104"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kryptokrates/nektar-core/sysutil"
)

const (
	defaultUploadSessionLife     = 30 * time.Minute
	maxUploadSessionsGlobal      = 256
	maxUploadSessionsPerIdentity = 8
	maxUploadSessionsPerSubnet   = 24
	maxUploadObjectsSession      = 1 << 14
	defaultMaxUnclaimedBytes     = 512 << 20 // 512 MiB staged pool cap on embedded hub
	DefaultBstoreFreeTierBytes   = 64 << 10  // 64 KiB free tier for small MemoryPackets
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
			if addr, ok := sysutil.ExtractTrustedClientAddr(r, sysutil.TrustedProxiesFromEnv()); ok {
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
		_ = sysutil.HardenSecretFileACL(keyPath)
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
