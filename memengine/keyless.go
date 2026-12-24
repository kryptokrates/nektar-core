package memengine

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/eventbus"
	"github.com/kryptokrates/nektar-core/lattice"
	"github.com/kryptokrates/nektar-core/receipt"
	"github.com/kryptokrates/nektar-core/store"
)

// CustodyMode identifies whether memengine holds an embedded master key (Personal mode)
// or operates strictly keyless against an isolated nektar-signer (Hardened §7 mode).
type CustodyMode string

const (
	CustodyEmbedded      CustodyMode = "embedded"
	CustodyKeylessBroker CustodyMode = "keyless-broker"

	// lockedVaultTierFloor refuses any Locked Vault grant inside a keyless memengine process.
	lockedVaultTierFloor = 80
)

// RemoteSigner delegates signing outside nektar-memory's address space (zero private keys in RAM).
type RemoteSigner interface {
	IdentityPubHex() string
	SigningPubKeyHex(ctx context.Context) (string, error)
	SignDigest(ctx context.Context, digest32 []byte) (sigHex string, pubHex string, err error)
}

// NewKeyless constructs a §7 keyless verifiable memory Service holding ONLY a bounded KeyRing
// (Public / Working Memory — never Locked Vault, never wallet master key, never chain.Port).
func NewKeyless(
	db *store.DB,
	objects bstack.ObjectStore,
	kr *lattice.KeyRing,
	signer RemoteSigner,
	cfg Config,
) (*Service, error) {
	if db == nil {
		return nil, errors.New("memory: db is required for keyless mode")
	}
	if kr == nil {
		return nil, errors.New("memory: bounded KeyRing is required for keyless mode")
	}
	if signer == nil {
		return nil, errors.New("memory: RemoteSigner is required for keyless mode")
	}
	for i, g := range kr.Scope.Grants {
		for _, tier := range g.AllowedTiers {
			if tier >= lockedVaultTierFloor {
				return nil, fmt.Errorf("memory: keyless mode forbids Locked Vault grant (grant[%d] tier=%d >= %d)", i, tier, lockedVaultTierFloor)
			}
		}
	}
	if objects == nil {
		objects = bstack.NewMemoryObjectStore()
	}
	baseURL := strings.TrimSpace(cfg.VerifyBaseURL)
	if baseURL == "" {
		baseURL = DefaultUniversalVerifyBaseURL
	}
	mid := cfg.ModelID
	if mid.Kind == "" {
		mid = receipt.ModelIdentity{Kind: "api", Provider: "nektar", Release: "v0.1"}
	}
	bus := cfg.EventBus
	if bus == nil {
		bus = eventbus.New()
	}
	return &Service{
		publicChirps:   loadPublicChirpAllowlist(db),
		db:             db,
		objects:        objects,
		verifyBaseURL:  baseURL,
		modelID:        mid,
		bus:            bus,
		hooks:          cfg.Hooks,
		revocationSMT:  hydrateRevocationSMT(db),
		unattendedMode: cfg.UnattendedMode,
		custodyMode:    CustodyKeylessBroker,
		activeKeyRing:  kr,
		remoteSigner:   signer,
	}, nil
}

// CustodyMode returns the active custody boundary mode for this memory Service.
func (s *Service) CustodyMode() CustodyMode {
	if s == nil || s.custodyMode == "" {
		return CustodyEmbedded
	}
	return s.custodyMode
}

// HasMasterKey reports whether this Service holds a local wallet/master-key port in its address space.
func (s *Service) HasMasterKey() bool {
	return s != nil && s.port != nil && s.custodyMode != CustodyKeylessBroker
}

// ActiveKeyRing returns the bounded KeyRing held by a keyless Service (nil in embedded mode).
func (s *Service) ActiveKeyRing() *lattice.KeyRing {
	if s == nil {
		return nil
	}
	return s.activeKeyRing
}
