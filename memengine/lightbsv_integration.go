package memengine

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/carrier"

	verifycore "github.com/kryptokrates/nektar-core/archive"
	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/krtransport"
	"github.com/kryptokrates/nektar-core/lattice"
	nwallet "github.com/kryptokrates/nektar-core/wallet"
)

const (
	kvIdentityBfingerProof = "identity:bfinger_proof"
	kvBfingerState         = "identity:bfinger_state"
	kvBfingerPostage       = "identity:bfinger_postage"
	kvMarketCarrierPostage = "overlay:market_carrier_postage"
	kvBeefcatPostage       = "overlay:beefcat_postage"
)

// SignerFingerProof returns the node's persisted offline-verifiable LightBSV `bfinger` handle proof, if registered.
func (s *Service) SignerFingerProof() *core.BfingerHandleProof {
	if s == nil || s.db == nil {
		return nil
	}
	var fp core.BfingerHandleProof
	ok, err := s.db.GetJSON(kvIdentityBfingerProof, &fp)
	if err != nil || !ok || strings.TrimSpace(fp.Handle) == "" || fp.TokenBEEFHex == "" || fp.CarrierBEEFHex == "" {
		return nil
	}
	return &fp
}

// SetSignerFingerProof verifies and persists an offline-verifiable LightBSV `bfinger` handle proof for this node.
func (s *Service) SetSignerFingerProof(ctx context.Context, fp *core.BfingerHandleProof) error {
	if s == nil || s.db == nil {
		return errors.New("memory: database unavailable")
	}
	if fp == nil {
		return s.db.SetJSON(kvIdentityBfingerProof, core.BfingerHandleProof{})
	}
	var wantPub string
	if s.port != nil {
		wantPub = strings.ToLower(strings.TrimSpace(s.port.IdentityPubHex()))
		if wantPub == "" {
			if pub, err := s.port.SigningPubKey(ctx); err == nil && pub != nil {
				wantPub = hex.EncodeToString(pub.Compressed())
			}
		}
	}
	if err := verifycore.VerifyBfingerHandleProof(ctx, fp, wantPub, nil, false); err != nil {
		return err
	}
	return s.db.SetJSON(kvIdentityBfingerProof, *fp)
}

// PublishBfingerHandle mints, settles, SPV-verifies, and persists a genuine LightBSV `bfinger` handle
// transition (`bfr\x01` unmined carrier + `bf\x01` state token) bound to the node's BRC-100 identity key.
func (s *Service) PublishBfingerHandle(ctx context.Context, handle string) (*core.BfingerHandleProof, error) {
	if s == nil || s.port == nil || s.db == nil {
		return nil, errors.New("memory: chain port and database required for bfinger handle publication")
	}
	cleanHandle := strings.ToLower(strings.TrimSpace(handle))
	if cleanHandle == "" {
		return nil, errors.New("memory: bfinger handle is required")
	}
	idPubHex := strings.ToLower(strings.TrimSpace(s.port.IdentityPubHex()))
	if idPubHex == "" {
		pub, err := s.port.SigningPubKey(ctx)
		if err != nil || pub == nil {
			return nil, fmt.Errorf("memory: resolve identity pubkey: %w", err)
		}
		idPubHex = hex.EncodeToString(pub.Compressed())
	}
	prod, err := bstack.NewBfingerProducer(bstack.BfingerProducerConfig{
		IdentityPubHex: idPubHex,
		Wallet:         s.port.WalletInterface(),
		FundTree:       s.makeCarrierTreeFunder("bfinger", bstack.DefaultBfingerTreeWidth, bstack.DefaultBfingerFundSats),
		SettleToken: func(ctx context.Context, tokTx *transaction.Transaction) (*transaction.MerklePath, uint32, error) {
			var inSats, outSats uint64
			for _, in := range tokTx.Inputs {
				if src := in.SourceTxOutput(); src != nil {
					inSats += src.Satoshis
				}
			}
			for _, out := range tokTx.Outputs {
				if out != nil {
					outSats += out.Satoshis
				}
			}
			var feeSats uint64
			if inSats > outSats {
				feeSats = inSats - outSats
			}
			if _, bErr := s.port.Broadcast(ctx, tokTx, feeSats, inSats); bErr != nil {
				return nil, 0, bErr
			}
			var h uint32
			if tokTx.MerklePath != nil {
				h = tokTx.MerklePath.BlockHeight
			}
			return tokTx.MerklePath, h, nil
		},
		LookupProof:  s.port.ProofLocal,
		VerifyRoot:   s.verifyCarrierRoot,
		PublishTopic: s.publishOverlayTopic,
		LoadState: func() (bstack.PersistedBfingerState, bool) {
			var st bstack.PersistedBfingerState
			ok, lErr := s.db.GetJSON(kvBfingerState, &st)
			return st, lErr == nil && ok
		},
		SaveState: func(st bstack.PersistedBfingerState) error {
			return s.db.SetJSON(kvBfingerState, st)
		},
		LoadPostage: func() (bstack.PersistedCarrierTrees, bool) {
			var st bstack.PersistedCarrierTrees
			ok, lErr := s.db.GetJSON(kvBfingerPostage, &st)
			return st, lErr == nil && ok
		},
		SavePostage: func(st bstack.PersistedCarrierTrees) error {
			return s.db.SetJSON(kvBfingerPostage, st)
		},
	})
	if err != nil {
		return nil, err
	}
	res, err := prod.PublishProfile(ctx, map[string]string{
		"handle":     cleanHandle,
		"messagebox": "nektar",
	})
	if err != nil {
		return nil, err
	}
	fp := &core.BfingerHandleProof{
		Handle:         cleanHandle,
		IdentityPubHex: idPubHex,
		Seq:            res.Seq,
		CarrierTxID:    res.CarrierTxID,
		TokenTxID:      res.TokenTxID,
		CarrierBEEFHex: hex.EncodeToString(res.CarrierBEEF),
		TokenBEEFHex:   hex.EncodeToString(res.TokenBEEF),
	}
	if err := verifycore.VerifyBfingerHandleProof(ctx, fp, idPubHex, s.port.Tracker(), false); err != nil {
		return nil, fmt.Errorf("memory: self-verify published bfinger handle proof: %w", err)
	}
	if err := s.db.SetJSON(kvIdentityBfingerProof, *fp); err != nil {
		return nil, err
	}
	return fp, nil
}

// SealKeyRingForRecipient wraps a signed GGM KeyRing inside a LightBSV `bbox` BRC-218 `box\x01`
// ECDH-sealed envelope addressed to `recipientPubHex`.
func (s *Service) SealKeyRingForRecipient(ctx context.Context, kr *lattice.KeyRing, recipientPubHex string) ([]byte, error) {
	if s == nil || s.port == nil || s.port.WalletInterface() == nil || kr == nil {
		return nil, errors.New("memory: BRC-100 wallet and KeyRing required for bbox sealing")
	}
	senderPub := strings.ToLower(strings.TrimSpace(s.port.IdentityPubHex()))
	recipPub := strings.ToLower(strings.TrimSpace(recipientPubHex))
	var ackHex string
	if !strings.EqualFold(strings.TrimSpace(kr.IssuerPubHex), senderPub) {
		signPubHex, spErr := s.port.SigningPubKeyHex(ctx)
		if spErr != nil || !strings.EqualFold(strings.TrimSpace(kr.IssuerPubHex), strings.TrimSpace(signPubHex)) {
			return nil, errors.New("memory: refusing to seal third-party KeyRing not issued by this node")
		}
		sigDER, sErr := s.port.SignDigest(ctx, krtransport.IssuerAckDigest(senderPub, recipPub, kr.ClearanceRoot))
		if sErr != nil {
			return nil, fmt.Errorf("memory: sign KeyRing transport binding: %w", sErr)
		}
		ackHex = hex.EncodeToString(sigDER)
	}
	return krtransport.SealKeyRingWireEnvelope(ctx, s.port.WalletInterface(), senderPub, recipPub, ackHex, kr)
}

// OpenSealedKeyRingWithWallet decrypts a `bbox` KeyRing wire envelope or bare `boxrec` payload
// using any caller-owned BRC-100 `sdkwallet.Interface`, enforcing sender, issuer, and holder binding.
func OpenSealedKeyRingWithWallet(
	ctx context.Context,
	recipientWallet sdkwallet.Interface,
	recipientPubHex, expectedSenderPubHex string,
	boxEnv []byte,
) (*lattice.KeyRing, error) {
	kr, err := krtransport.OpenKeyRingWireEnvelope(ctx, recipientWallet, recipientPubHex, expectedSenderPubHex, boxEnv)
	if errors.Is(err, krtransport.ErrHolderMismatch) {
		return nil, fmt.Errorf("%w: %w", ErrHolderMismatch, err)
	}
	return kr, err
}

// OpenSealedKeyRing decrypts a `bbox` BRC-218 `box\x01` sealed KeyRing envelope using this node's BRC-100 wallet.
func (s *Service) OpenSealedKeyRing(ctx context.Context, boxEnv []byte) (*lattice.KeyRing, error) {
	if s == nil || s.port == nil || s.port.WalletInterface() == nil {
		return nil, errors.New("memory: BRC-100 wallet required for bbox KeyRing decryption")
	}
	recipPub := strings.ToLower(strings.TrimSpace(s.port.IdentityPubHex()))
	return OpenSealedKeyRingWithWallet(ctx, s.port.WalletInterface(), recipPub, "", boxEnv)
}

// VaultKeyRingBsecret seals a GGM KeyRing into an owner-only LightBSV `bsecret` `ses\x01` self-vault record.
func (s *Service) VaultKeyRingBsecret(ctx context.Context, kr *lattice.KeyRing) ([]byte, error) {
	if s == nil || s.port == nil || s.port.WalletInterface() == nil {
		return nil, errors.New("memory: BRC-100 wallet required for bsecret KeyRing vaulting")
	}
	_, orgBytes, err := core.ParseStrictCompressedPubKey(s.port.IdentityPubHex())
	if err != nil {
		return nil, err
	}
	var ephemeralEpochKey [32]byte
	if _, err := rand.Read(ephemeralEpochKey[:]); err != nil {
		return nil, err
	}
	defer core.Zero32Array(&ephemeralEpochKey)
	rec, err := krtransport.SealKeyRingBsecret(ctx, krtransport.SealKeyRingBsecretInput{
		OwnerWallet: s.port.WalletInterface(),
		OrgPub:      orgBytes,
		GroupID:     "self-vault",
		GroupEpoch:  1,
		EpochSymKey: ephemeralEpochKey,
		KeyRing:     kr,
	})
	if err != nil {
		return nil, err
	}
	return rec.Encode()
}

// RestoreKeyRingBsecret unseals a `bsecret` `ses\x01` owner-only KeyRing vault record.
func (s *Service) RestoreKeyRingBsecret(ctx context.Context, secretRec []byte) (*lattice.KeyRing, error) {
	if s == nil || s.port == nil || s.port.WalletInterface() == nil {
		return nil, errors.New("memory: BRC-100 wallet required for bsecret KeyRing restoration")
	}
	rec, err := bstack.DecodeBsecretRecord(secretRec)
	if err != nil {
		return nil, err
	}
	signPubHex, _ := s.port.SigningPubKeyHex(ctx)
	kr, err := krtransport.OpenKeyRingBsecretAsOwner(ctx, s.port.WalletInterface(), s.port.IdentityPubHex(), rec, signPubHex)
	if errors.Is(err, krtransport.ErrHolderMismatch) {
		return nil, fmt.Errorf("%w: %w", ErrHolderMismatch, err)
	}
	return kr, err
}

// StoreArtifactInBstore persists a content-addressed `.zip` archive or `.receipt.json` bundle
// inside the node's LightBSV `bstore` object store, returning its 64-hex SHA-256 object hash.
func (s *Service) StoreArtifactInBstore(data []byte) (string, error) {
	if s == nil || s.objects == nil {
		return "", errors.New("memory: bstore object store unavailable")
	}
	sum := sha256.Sum256(data)
	if err := s.objects.PutObject(sum, data); err != nil {
		return "", err
	}
	return hex.EncodeToString(sum[:]), nil
}

// LoadArtifactFromBstore retrieves and SHA-256-verifies a `.zip` Rules archive or `AuditBundle` from `bstore`.
func (s *Service) LoadArtifactFromBstore(hashHex string) ([]byte, error) {
	if s == nil || s.objects == nil {
		return nil, errors.New("memory: bstore object store unavailable")
	}
	rawHash, err := hex.DecodeString(strings.ToLower(strings.TrimSpace(hashHex)))
	if err != nil || len(rawHash) != 32 {
		return nil, errors.New("memory: bstore hash must be 64-hex SHA-256")
	}
	var key [32]byte
	copy(key[:], rawHash)
	data, err := s.objects.GetObject(key)
	if err != nil {
		return nil, err
	}
	if len(data) == 0 {
		return nil, fmt.Errorf("memory: bstore object %s not found", hashHex)
	}
	if sha256.Sum256(data) != key {
		return nil, errors.New("memory: bstore object SHA-256 integrity mismatch")
	}
	return data, nil
}

// StreamArtifactViaBeefcat chunks and SPV-signs an arbitrarily large (>64 KiB) Rules `.zip` or
// `AuditBundle` into a LightBSV `BEEFCAT\x01` stream backed by mined carrier postage slots.
func (s *Service) StreamArtifactViaBeefcat(ctx context.Context, data []byte, w io.Writer, chunkBytes int) (*bstack.BeefcatSummary, error) {
	if s == nil || s.port == nil || s.db == nil {
		return nil, errors.New("memory: chain port and database required for beefcat streaming")
	}
	postage := s.newManagedCarrierPostage(kvBeefcatPostage, "beefcat", bstack.BeefcatCarrierParams, "", 8, 1)
	return bstack.SendBeefcatStream(ctx, bytes.NewReader(data), w, bstack.SendBeefcatOptions{
		Wallet:         s.port.WalletInterface(),
		IdentityPubHex: s.port.IdentityPubHex(),
		Postage:        postage,
		ChunkBytes:     chunkBytes,
	})
}

// ReceiveArtifactViaBeefcat verifies every carrier's PushDrop signature, stream continuity, and SPV
// funding ancestry in a `BEEFCAT\x01` stream before returning the reconstructed payload bytes.
func (s *Service) ReceiveArtifactViaBeefcat(ctx context.Context, r io.Reader, trustedPubsHex []string) ([]byte, *bstack.BeefcatSummary, error) {
	if s == nil || s.port == nil {
		return nil, nil, errors.New("memory: chain port required for beefcat SPV receive")
	}
	var out bytes.Buffer
	sum, err := bstack.ReceiveBeefcatStream(ctx, r, &out, s.port.Network(), s.port.Tracker(), trustedPubsHex)
	if err != nil {
		return nil, nil, err
	}
	return out.Bytes(), sum, nil
}

func (s *Service) publishOverlayTopic(ctx context.Context, topic string, beef []byte) error {
	s.auditMu.RLock()
	pubFn := s.auditPublish
	s.auditMu.RUnlock()
	if pubFn == nil {
		return nil
	}
	return pubFn(ctx, topic, beef)
}

func (s *Service) makeCarrierTreeFunder(label string, defaultWidth int, outputSats uint64) bstack.CarrierFundFunc {
	return func(ctx context.Context, fundLock *script.Script, count int) (*transaction.Transaction, *transaction.MerklePath, uint32, error) {
		if count <= 0 {
			count = defaultWidth
		}
		outs := bstack.BuildCarrierTreeOutputs(fundLock, count, outputSats)
		spec := &nwallet.OutputTagSpec{
			Basket:             nwallet.BasketCarriers,
			Tags:               []string{label, "slot"},
			CustomInstructions: fmt.Sprintf(`{"v":1,"kind":"%s-slot","width":%d}`, label, count),
			ApplyToAll:         true,
		}
		tx, _, feeSats, spendSats, fErr := s.port.BuildFundedTxWithBasket(ctx, outs, "nektar "+label+" carrier funding tree", []string{label, "carrier"}, spec)
		if fErr != nil {
			return nil, nil, 0, fErr
		}
		if _, fErr = s.port.Broadcast(ctx, tx, feeSats, spendSats); fErr != nil {
			return nil, nil, 0, fErr
		}
		var mp *transaction.MerklePath
		var h uint32
		if tx.MerklePath != nil {
			mp = tx.MerklePath
			h = mp.BlockHeight
		}
		return tx, mp, h, nil
	}
}

func (s *Service) newManagedCarrierPostage(kvKey, label string, params carrier.Params, topic string, width int, sats uint64) *bstack.CarrierPostage {
	return bstack.NewCarrierPostage(bstack.CarrierPostageConfig{
		IdentityPubHex: s.port.IdentityPubHex(),
		Params:         params,
		Topic:          topic,
		Width:          width,
		OutputSats:     sats,
		Fund:           s.makeCarrierTreeFunder(label, width, sats),
		LookupProof:    s.port.ProofLocal,
		VerifyRoot:     s.verifyCarrierRoot,
		LoadState: func() (bstack.PersistedCarrierTrees, bool) {
			var st bstack.PersistedCarrierTrees
			ok, lErr := s.db.GetJSON(kvKey, &st)
			return st, lErr == nil && ok
		},
		SaveState: func(st bstack.PersistedCarrierTrees) error {
			return s.db.SetJSON(kvKey, st)
		},
		PublishTree: func(ctx context.Context, tp string, treeBEEF []byte) {
			if tp != "" {
				_ = s.publishOverlayTopic(ctx, tp, treeBEEF)
			}
		},
	})
}

func (s *Service) verifyCarrierRoot(ctx context.Context, root *chainhash.Hash, height uint32) bool {
	if s == nil || s.port == nil {
		return false
	}
	return verifyCarrierRootForNetwork(ctx, s.port.Network(), s.port.Tracker(), root, height)
}

type rootHeightValidator interface {
	IsValidRootForHeight(ctx context.Context, root *chainhash.Hash, height uint32) (bool, error)
}

func verifyCarrierRootForNetwork(ctx context.Context, network string, tr rootHeightValidator, root *chainhash.Hash, height uint32) bool {
	if root == nil {
		return false
	}
	if tr != nil {
		ok, err := tr.IsValidRootForHeight(ctx, root, height)
		return err == nil && ok
	}
	return strings.EqualFold(strings.TrimSpace(network), "memory")
}
