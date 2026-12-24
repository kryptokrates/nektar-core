package signer

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/ipc"
	"github.com/kryptokrates/nektar-core/lattice"
)

// LockedVaultMinTier is the minimum access zone level gated strictly behind owner/cold-key approval.
const LockedVaultMinTier = 80

// Backend defines the custody operations performed inside the isolated signer boundary.
type Backend interface {
	IdentityPubHex() string
	SigningPubKeyHex(ctx context.Context) (string, error)
	SignDigest(ctx context.Context, digest32 []byte) (sigHex string, pubHex string, err error)
	MintKeyRing(ctx context.Context, req lattice.KeyRingRequest) (*lattice.KeyRing, error)
	UnlockLockedVaultItem(ctx context.Context, shard string, seq int64) ([]byte, error)
}

// Config configures the §7 custody Broker HTTP handler.
type Config struct {
	Backend        Backend
	Seal           KeySealProvider
	OperatorPubHex string // Optional pinned NEKTAR_OPERATOR_PUBKEY (required to approve Locked Vault / tier >= 80)
	WalletHandler  http.Handler
}

// Broker exposes narrow custody endpoints and optional BRC-100 wirewallet.Serve over peer-authenticated IPC.
type Broker struct {
	backend        Backend
	seal           KeySealProvider
	operatorPubHex string
	walletHandler  http.Handler
}

// NewBroker constructs a §7 custody Broker.
func NewBroker(cfg Config) (*Broker, error) {
	if cfg.Backend == nil {
		return nil, errors.New("signer: Backend is required")
	}
	return &Broker{
		backend:        cfg.Backend,
		seal:           cfg.Seal,
		operatorPubHex: strings.TrimSpace(cfg.OperatorPubHex),
		walletHandler:  cfg.WalletHandler,
	}, nil
}

// MintKeyRingRequest requests a bounded GGM KeyRing from the isolated signer.
type MintKeyRingRequest struct {
	Request        lattice.KeyRingRequest `json:"request"`
	Nonce          string                 `json:"nonce,omitempty"`
	OperatorSigHex string                 `json:"operatorSigHex,omitempty"`
}

// UnlockItemRequest requests single-item Locked Vault decryption with cold-operator authorization.
type UnlockItemRequest struct {
	Shard          string `json:"shard"`
	Seq            int64  `json:"seq"`
	Nonce          string `json:"nonce"`
	OperatorSigHex string `json:"operatorSigHex"`
}

// SignDigestRequest requests signing of a 32-byte digest.
type SignDigestRequest struct {
	DigestHex string `json:"digestHex"`
}

// MintLockedVaultApprovalDigest returns the canonical digest an operator cold key signs to permit tier >= 80 grants.
func MintLockedVaultApprovalDigest(req lattice.KeyRingRequest, nonce string) []byte {
	raw, _ := json.Marshal(req)
	return core.SHA256(core.Concat([]byte("nektar:signer:mint-lv:"), core.Field(raw), core.Field([]byte(strings.TrimSpace(nonce)))))
}

// UnlockItemApprovalDigest returns the canonical digest an operator cold key signs to decrypt one Locked Vault item.
func UnlockItemApprovalDigest(shard string, seq int64, nonce string) []byte {
	return core.SHA256(core.Concat(
		[]byte("nektar:signer:unlock:"),
		core.Field([]byte(strings.TrimSpace(shard))),
		core.U64LE(uint64(max(seq, int64(0)))), // #nosec G115 -- non-negative fragment seq
		core.Field([]byte(strings.TrimSpace(nonce))),
	))
}

func requestTargetsLockedVault(req lattice.KeyRingRequest) bool {
	for _, g := range req.Grants {
		for _, tier := range g.AllowedTiers {
			if tier >= LockedVaultMinTier {
				return true
			}
		}
	}
	return false
}

func (b *Broker) verifyOperatorApproval(digest32 []byte, sigHex string) error {
	if b.operatorPubHex == "" {
		return errors.New("signer: Locked Vault access denied (NEKTAR_OPERATOR_PUBKEY not pinned)")
	}
	if strings.TrimSpace(sigHex) == "" {
		return errors.New("signer: Locked Vault access denied (missing operatorSigHex)")
	}
	return core.FastVerifyStrictHex(b.operatorPubHex, sigHex, digest32)
}

// Handler returns the HTTP mux exposing /signer/v1/* and optional /wallet/* (BRC-100 wirewallet).
func (b *Broker) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /signer/v1/info", b.handleInfo)
	mux.HandleFunc("POST /signer/v1/mint-keyring", b.handleMintKeyRing)
	mux.HandleFunc("POST /signer/v1/unlock-locked-vault", b.handleUnlockItem)
	mux.HandleFunc("POST /signer/v1/sign-digest", b.handleSignDigest)
	if b.walletHandler != nil {
		mux.Handle("/", b.walletHandler)
	}
	return mux
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (b *Broker) handleInfo(w http.ResponseWriter, r *http.Request) {
	signPub, _ := b.backend.SigningPubKeyHex(r.Context())
	sealKind := "none"
	if b.seal != nil {
		sealKind = b.seal.Kind()
	}
	peer, _ := ipc.PeerFromContext(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                true,
		"cryptoBackend":     CryptoBackend(),
		"sealKind":          sealKind,
		"operatorPubPinned": b.operatorPubHex != "",
		"lockedVaultGated":  true,
		"identityPub":       b.backend.IdentityPubHex(),
		"signingPub":        signPub,
		"peerVerified":      peer.Verified,
	})
}

func (b *Broker) handleMintKeyRing(w http.ResponseWriter, r *http.Request) {
	var in MintKeyRingRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	if requestTargetsLockedVault(in.Request) {
		dig := MintLockedVaultApprovalDigest(in.Request, in.Nonce)
		if err := b.verifyOperatorApproval(dig, in.OperatorSigHex); err != nil {
			writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": err.Error()})
			return
		}
	}
	kr, err := b.backend.MintKeyRing(r.Context(), in.Request)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "keyRing": kr})
}

func (b *Broker) handleUnlockItem(w http.ResponseWriter, r *http.Request) {
	var in UnlockItemRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	if strings.TrimSpace(in.Shard) == "" || in.Seq <= 0 || strings.TrimSpace(in.Nonce) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "signer: shard, positive seq, and nonce are required"})
		return
	}
	dig := UnlockItemApprovalDigest(in.Shard, in.Seq, in.Nonce)
	if err := b.verifyOperatorApproval(dig, in.OperatorSigHex); err != nil {
		writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	pt, err := b.backend.UnlockLockedVaultItem(r.Context(), in.Shard, in.Seq)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": fmt.Sprintf("unlock failed: %v", err)})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "plaintextHex": hex.EncodeToString(pt)})
}

func (b *Broker) handleSignDigest(w http.ResponseWriter, r *http.Request) {
	var in SignDigestRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	dig, err := hex.DecodeString(strings.TrimSpace(in.DigestHex))
	if err != nil || len(dig) != 32 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "signer: digestHex must be 32-byte hex"})
		return
	}
	sigHex, pubHex, err := b.backend.SignDigest(r.Context(), dig)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "sigHex": sigHex, "pubHex": pubHex})
}
