package memengine

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/core"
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

	// lockedVaultTierFloor refuses any Vault Access Level grant inside a keyless memengine process.
	lockedVaultTierFloor = 80
)

// RemoteSigner delegates signing, blind GGM sealing, tier HMAC, and manifest lookup outside
// nektar-memory's address space (zero private keys or Vault Access Level read seeds in RAM).
type RemoteSigner interface {
	IdentityPubHex() string
	SigningPubKeyHex(ctx context.Context) (string, error)
	SignDigest(ctx context.Context, digest32 []byte) (sigHex string, pubHex string, err error)
	SealFragment(ctx context.Context, in lattice.GGMSealInput) (*lattice.SealedEnvelope, error)
	ComputeTierHMAC(ctx context.Context, shard string, epoch uint64, level int, plaintext []byte) (string, error)
	BuildManifest(ctx context.Context, shard string, epoch uint64) (*lattice.Manifest, error)
}

// NewKeyless constructs a §7 keyless verifiable memory Service holding ONLY a bounded KeyRing
// (Public / Context Access Levels — never Vault, never wallet master key, never chain.Port).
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
				return nil, fmt.Errorf("memory: keyless mode forbids Vault Access Level grant (grant[%d] tier=%d >= %d)", i, tier, lockedVaultTierFloor)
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

func (s *Service) signerIdentityPubHex() string {
	if s == nil {
		return ""
	}
	if s.custodyMode == CustodyKeylessBroker && s.remoteSigner != nil {
		return strings.ToLower(strings.TrimSpace(s.remoteSigner.IdentityPubHex()))
	}
	if s.port != nil {
		return strings.ToLower(strings.TrimSpace(s.port.IdentityPubHex()))
	}
	return ""
}

func (s *Service) signerSigningPubHex(ctx context.Context) (string, error) {
	if s == nil {
		return "", errors.New("memory: nil service")
	}
	if s.custodyMode == CustodyKeylessBroker && s.remoteSigner != nil {
		pub, err := s.remoteSigner.SigningPubKeyHex(ctx)
		if err != nil {
			return "", err
		}
		if strings.TrimSpace(pub) == "" {
			pub = s.remoteSigner.IdentityPubHex()
		}
		return strings.ToLower(strings.TrimSpace(pub)), nil
	}
	if s.port == nil {
		return "", errors.New("memory: nil chain port")
	}
	signPub, err := s.port.SigningPubKey(ctx)
	if err != nil || signPub == nil {
		if err == nil {
			err = errors.New("nil signing public key")
		}
		return "", err
	}
	return hex.EncodeToString(signPub.Compressed()), nil
}

func (s *Service) signerSignDigest(ctx context.Context, digest32 []byte) ([]byte, error) {
	if s == nil {
		return nil, errors.New("memory: nil service")
	}
	if s.custodyMode == CustodyKeylessBroker && s.remoteSigner != nil {
		sigHex, _, err := s.remoteSigner.SignDigest(ctx, digest32)
		if err != nil {
			return nil, err
		}
		return hex.DecodeString(strings.TrimSpace(sigHex))
	}
	if s.port == nil {
		return nil, errors.New("memory: signing port unavailable")
	}
	return s.port.SignDigest(ctx, digest32)
}

func (s *Service) sealFragmentGGM(ctx context.Context, in lattice.GGMSealInput) (*lattice.SealedEnvelope, error) {
	if s.custodyMode == CustodyKeylessBroker && s.remoteSigner != nil {
		return s.remoteSigner.SealFragment(ctx, in)
	}
	if s.lattice == nil {
		return nil, errors.New("memory: lattice manager unavailable")
	}
	env, ck, err := s.lattice.SealFragmentGGM(ctx, in)
	core.Zero32Array(&ck)
	return env, err
}

func (s *Service) buildManifestGGM(ctx context.Context, shard string, epoch uint64) (*lattice.Manifest, error) {
	if s.custodyMode == CustodyKeylessBroker && s.remoteSigner != nil {
		return s.remoteSigner.BuildManifest(ctx, shard, epoch)
	}
	if s.lattice != nil {
		return s.lattice.BuildManifestGGM(ctx, shard, epoch)
	}
	return nil, nil
}
