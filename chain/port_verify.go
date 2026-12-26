package chain

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/transaction"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/nodeapi"

	"github.com/kryptokrates/nektar-core/core"
	nwallet "github.com/kryptokrates/nektar-core/wallet"
)

// VerifyPaymentBEEF verifies an incoming counterparty payment BEEF against this Port's witnessed
// ChainTracker, settleDepth, and LightBSV `bcommon/acceptance.Exposure` + `bcommon/payee.Claims` policy.
func (p *Port) VerifyPaymentBEEF(ctx context.Context, beefBytes []byte, opts PaymentVerifyOpts) (*PaymentVerifyResult, error) {
	tracker := p.tracker
	if tracker == nil && p.engine != nil {
		tracker = p.engine.Tracker()
	}
	if opts.SettleDepth <= 0 {
		opts.SettleDepth = p.settleDepth
	}
	if opts.MaxUnconfirmedAncestors <= 0 {
		opts.MaxUnconfirmedAncestors = p.maxUnconfAnc
	}
	if opts.Exposure == nil {
		opts.Exposure = p.exposure
	}
	if opts.ClaimInputsFn == nil {
		opts.ClaimInputsFn = p.ClaimZeroConfInputs
	}
	return VerifyCounterpartyPaymentBEEF(ctx, beefBytes, tracker, opts)
}

// Height returns the witnessed chain tip height from local SPV/header witnesses.
func (p *Port) Height(ctx context.Context) (uint32, error) {
	if p.testChain != nil {
		p.tcMu.Lock()
		defer p.tcMu.Unlock()
		return p.testChain.Height(), nil
	}
	if p.tracker == nil {
		return 0, nwallet.ErrNoChain
	}
	return p.tracker.CurrentHeight(ctx)
}

// HeightCached returns the latest PoW-verified chain tip height without blocking status/UI callers
// on upstream witness refreshes; falls back to Height(ctx) when no tip has been cached yet.
func (p *Port) HeightCached(ctx context.Context) (uint32, error) {
	if p.testChain != nil {
		p.tcMu.Lock()
		defer p.tcMu.Unlock()
		return p.testChain.Height(), nil
	}
	if p.witnessed != nil {
		return p.witnessed.CachedHeight(ctx)
	}
	return p.Height(ctx)
}

// LatestCachedTip returns the highest locally cached PoW-verified block height and hash
// without performing network I/O (used for cryptographic NotBefore lower time bounds).
func (p *Port) LatestCachedTip() (height uint32, blockHashHex string, ok bool) {
	if p == nil {
		return 0, "", false
	}
	if p.witnessed != nil {
		return p.witnessed.LatestCachedTip()
	}
	return 0, "", false
}

// ProofLocal returns a verified MerklePath + height ONLY if already present in testChain, the
// in-RAM proofCache, or the local embedded wallet SQLite store — performing ZERO upstream
// ARC/WoC HTTP calls so hot-path carrier minting never blocks on WAN pacers.
func (p *Port) ProofLocal(ctx context.Context, txid string) (*transaction.MerklePath, uint32, bool) {
	if p == nil || txid == "" {
		return nil, 0, false
	}
	if p.testChain != nil {
		p.tcMu.Lock()
		mp, h, ok := p.testChain.Proof(txid)
		p.tcMu.Unlock()
		if ok || p.broadcaster == nil {
			return mp, h, ok
		}
	}
	if p.tracker == nil {
		return nil, 0, false
	}
	txHash, err := chainhash.NewHashFromHex(txid)
	if err != nil {
		return nil, 0, false
	}
	mp, h, ok, lErr := p.proofFromLocal(ctx, txid, txHash)
	if lErr != nil || !ok {
		return nil, 0, false
	}
	return mp, h, true
}

// ProofChecked returns the witnessed-header-verified MerklePath + height if txid is mined,
// returning explicit errors on tracker/upstream outages instead of collapsing outages to false.
func (p *Port) ProofChecked(ctx context.Context, txid string) (*transaction.MerklePath, uint32, bool, error) {
	if p.testChain != nil {
		p.tcMu.Lock()
		mp, h, ok := p.testChain.Proof(txid)
		p.tcMu.Unlock()
		if ok || p.broadcaster == nil {
			return mp, h, ok, nil
		}
	}
	if p.tracker == nil {
		return nil, 0, false, fmt.Errorf("%w: no chain tracker configured", ErrTrackerUnavailable)
	}
	txHash, err := chainhash.NewHashFromHex(txid)
	if err != nil {
		return nil, 0, false, fmt.Errorf("chain: invalid txid %q: %w", txid, err)
	}

	// 1. Check locally held verified proof FIRST (reorg-evicting proofCache + embedded engine).
	if mp, h, ok, lErr := p.proofFromLocal(ctx, txid, txHash); ok || lErr != nil {
		return mp, h, ok, lErr
	}

	// 2. Ask BSV Broadcaster, then nodeChain (every proof verified against independent witnessed headers).
	var lastErr error
	if p.broadcaster != nil {
		mp, h, ok, bErr := p.proofFromBroadcaster(ctx, txid, txHash)
		if ok || errors.Is(bErr, ErrTrackerUnavailable) {
			return mp, h, ok, bErr
		}
		if bErr != nil {
			lastErr = bErr
		}
	}
	if p.nodeChain != nil {
		mp, h, ok, nErr, authoritative := p.proofFromNodeChain(ctx, txid, txHash)
		if ok || errors.Is(nErr, ErrTrackerUnavailable) {
			return mp, h, ok, nErr
		}
		if authoritative {
			// Authoritative not-mined answer from fallback Chain.Proof clears any earlier broadcaster outage error.
			lastErr = nil
		} else if nErr != nil {
			lastErr = nErr
		}
	}
	return nil, 0, false, lastErr
}

func computeProofRoot(mp *transaction.MerklePath, txHash *chainhash.Hash) *chainhash.Hash {
	root, err := mp.ComputeRoot(txHash)
	if err != nil {
		return nil
	}
	return root
}

func (p *Port) verifyMerkleProof(ctx context.Context, txHash *chainhash.Hash, mp *transaction.MerklePath, h uint32) (bool, error) {
	if mp == nil {
		return false, nil
	}
	if h == 0 {
		h = mp.BlockHeight
	}
	root := computeProofRoot(mp, txHash)
	if root == nil {
		return false, nil
	}
	valid, vErr := p.tracker.IsValidRootForHeight(ctx, root, h)
	if vErr != nil {
		return false, fmt.Errorf("%w: %w", ErrTrackerUnavailable, vErr)
	}
	return valid, nil
}

func (p *Port) proofFromLocal(ctx context.Context, txid string, txHash *chainhash.Hash) (*transaction.MerklePath, uint32, bool, error) {
	if cached := p.getProofCache(txid); cached != nil {
		valid, vErr := p.verifyMerkleProof(ctx, txHash, cached, cached.BlockHeight)
		if vErr != nil {
			return nil, 0, false, vErr
		}
		if valid {
			return cached, cached.BlockHeight, true, nil
		}
		p.deleteProofCache(txid)
	}
	if p.engine == nil {
		return nil, 0, false, nil
	}
	tx, _ := p.engine.LoadParsedTx(ctx, txid)
	if tx == nil || tx.MerklePath == nil {
		return nil, 0, false, nil
	}
	valid, vErr := p.verifyMerkleProof(ctx, txHash, tx.MerklePath, tx.MerklePath.BlockHeight)
	if vErr != nil {
		return nil, 0, false, vErr
	}
	if valid {
		p.putProofCache(txid, tx.MerklePath)
		return tx.MerklePath, tx.MerklePath.BlockHeight, true, nil
	}
	return nil, 0, false, nil
}

func (p *Port) proofFromBroadcaster(ctx context.Context, txid string, txHash *chainhash.Hash) (*transaction.MerklePath, uint32, bool, error) {
	mp, h, found, aErr := p.broadcaster.Proof(ctx, txid)
	if aErr != nil {
		if errors.Is(aErr, nodeapi.ErrNotMined) {
			return nil, 0, false, nil
		}
		return nil, 0, false, aErr
	}
	if !found || mp == nil {
		return nil, 0, false, nil
	}
	valid, vErr := p.verifyMerkleProof(ctx, txHash, mp, h)
	if vErr != nil {
		return nil, 0, false, vErr
	}
	if !valid {
		return nil, 0, false, nil
	}
	if h == 0 {
		h = mp.BlockHeight
	}
	p.putProofCache(txid, mp)
	return mp, h, true, nil
}

//nolint:revive // internal helper distinguishing authoritative not-mined from transport outage
func (p *Port) proofFromNodeChain(ctx context.Context, txid string, txHash *chainhash.Hash) (*transaction.MerklePath, uint32, bool, error, bool) {
	mp, h, cErr := p.nodeChain.Proof(ctx, txid)
	switch {
	case cErr == nil && mp != nil:
		valid, vErr := p.verifyMerkleProof(ctx, txHash, mp, h)
		if vErr != nil {
			return nil, 0, false, vErr, false
		}
		if valid {
			if h == 0 {
				h = mp.BlockHeight
			}
			p.putProofCache(txid, mp)
			return mp, h, true, nil, true
		}
		return nil, 0, false, nil, false
	case cErr == nil || errors.Is(cErr, nodeapi.ErrNotMined):
		return nil, 0, false, nil, true
	default:
		return nil, 0, false, cErr, false
	}
}

const maxPortProofCacheEntries = 65536

func (p *Port) getProofCache(txid string) *transaction.MerklePath {
	if p == nil || p.proofCache == nil || txid == "" {
		return nil
	}
	mp, _ := p.proofCache.Get(txid)
	return mp
}

func (p *Port) putProofCache(txid string, mp *transaction.MerklePath) {
	if p == nil || p.proofCache == nil || txid == "" || mp == nil {
		return
	}
	p.proofCache.Add(txid, mp)
}

func (p *Port) deleteProofCache(txid string) {
	if p == nil || p.proofCache == nil || txid == "" {
		return
	}
	p.proofCache.Remove(txid)
}

func (p *Port) evictProofCacheFrom(forkHeight uint32) {
	if p == nil || p.proofCache == nil {
		return
	}
	for _, txid := range p.proofCache.Keys() {
		if mp, ok := p.proofCache.Peek(txid); !ok || mp == nil || mp.BlockHeight >= forkHeight {
			p.proofCache.Remove(txid)
		}
	}
}

// Proof returns the header-verified MerklePath + height if txid is mined.
// Callers that must distinguish tracker outages from not-mined MUST call ProofChecked.
func (p *Port) Proof(ctx context.Context, txid string) (*transaction.MerklePath, uint32, bool) {
	mp, h, ok, _ := p.ProofChecked(ctx, txid)
	return mp, h, ok
}

// TxBroadcastStatus returns verified mining proof, durable local wallet status, and any header/proof
// lookup error for txid, ensuring tracker outages are never collapsed to not-mined.
//
//nolint:revive // exported signature preserved for cross-package callers
func (p *Port) TxBroadcastStatus(ctx context.Context, txid string) (mined bool, walletStatus string, mp *transaction.MerklePath, height uint32, err error) {
	mp, height, mined, err = p.ProofChecked(ctx, txid)
	switch {
	case p.engine != nil:
		if st, ok := p.engine.TxStatus(ctx, txid); ok {
			walletStatus = st
		}
	case mined:
		walletStatus = "completed"
	case p.txWithContext(ctx, txid) != nil:
		walletStatus = "unproven"
	}
	return mined, walletStatus, mp, height, err
}

// Tx returns a known transaction by txid (from testchain, bounded SQLite LRU cache, or durable client cache).
func (p *Port) Tx(txid string) *transaction.Transaction {
	return p.txWithContext(context.Background(), txid)
}

func (p *Port) txWithContext(ctx context.Context, txid string) *transaction.Transaction {
	if p.testChain != nil {
		p.tcMu.Lock()
		tx := p.testChain.Tx(txid)
		if tx == nil {
			tx = p.memCovenantTxs[txid]
		}
		p.tcMu.Unlock()
		if tx != nil {
			return tx
		}
	}
	if p.engine != nil {
		if tx, err := p.engine.LoadParsedTx(ctx, txid); err == nil && tx != nil {
			return tx
		}
	}
	return nil
}

// SignDigest signs a 32-byte digest under Nektar's BRC-43 identity key using wallet.Interface.
func (p *Port) SignDigest(ctx context.Context, digest []byte) ([]byte, error) {
	res, err := p.signer.CreateSignature(ctx, sdkwallet.CreateSignatureArgs{
		ProtocolID: sdkwallet.Protocol{SecurityLevel: sdkwallet.SecurityLevelEveryApp, Protocol: "nektar provenance"},
		KeyID:      "default",
		Counterparty: sdkwallet.Counterparty{
			Type: sdkwallet.CounterpartyTypeSelf,
		},
		HashToDirectlySign: digest,
	}, Originator)
	if err != nil {
		return nil, err
	}
	return res.Signature.Serialize(), nil
}

// SigningPubKey returns the public key corresponding to SignDigest.
func (p *Port) SigningPubKey(ctx context.Context) (*ec.PublicKey, error) {
	res, err := p.signer.GetPublicKey(ctx, sdkwallet.GetPublicKeyArgs{
		ProtocolID: sdkwallet.Protocol{SecurityLevel: sdkwallet.SecurityLevelEveryApp, Protocol: "nektar provenance"},
		KeyID:      "default",
		Counterparty: sdkwallet.Counterparty{
			Type: sdkwallet.CounterpartyTypeSelf,
		},
	}, Originator)
	if err != nil {
		return nil, err
	}
	return res.PublicKey, nil
}

// SigningPubKeyHex returns the lowercase 66-hex compressed secp256k1 public key corresponding to SignDigest.
func (p *Port) SigningPubKeyHex(ctx context.Context) (string, error) {
	if p == nil || p.signer == nil {
		return "", errors.New("chain: signer unavailable for SigningPubKeyHex")
	}
	pub, err := p.SigningPubKey(ctx)
	if err != nil || pub == nil {
		if err == nil {
			err = errors.New("nil signing public key")
		}
		return "", err
	}
	return strings.ToLower(hex.EncodeToString(pub.Compressed())), nil
}

func spaceProvenanceKeyID(space string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(space))
	if s == "" {
		return "", errors.New("chain: non-empty space required for isolated space provenance key")
	}
	return "space:" + core.ToHex(core.SHA256([]byte("nektar-space-prov-v1:" + s)))[:24], nil
}

// SigningPubKeyForSpace derives an isolated BRC-43 public key scoped to a single Space so exporting
// one Public Space or MemoryPacket never correlates across unrelated Spaces (Paper §7.1).
func (p *Port) SigningPubKeyForSpace(ctx context.Context, space string) (string, error) {
	if p == nil || p.signer == nil {
		return "", errors.New("chain: signer unavailable for SigningPubKeyForSpace")
	}
	keyID, err := spaceProvenanceKeyID(space)
	if err != nil {
		return "", err
	}
	res, err := p.signer.GetPublicKey(ctx, sdkwallet.GetPublicKeyArgs{
		ProtocolID: sdkwallet.Protocol{SecurityLevel: sdkwallet.SecurityLevelEveryApp, Protocol: "nektar provenance"},
		KeyID:      keyID,
		Counterparty: sdkwallet.Counterparty{
			Type: sdkwallet.CounterpartyTypeSelf,
		},
	}, Originator)
	if err != nil || res == nil || res.PublicKey == nil {
		if err == nil {
			err = errors.New("nil space signing public key")
		}
		return "", err
	}
	return strings.ToLower(hex.EncodeToString(res.PublicKey.Compressed())), nil
}

// SignDigestForSpace signs digest with the isolated BRC-43 provenance key derived for space.
func (p *Port) SignDigestForSpace(ctx context.Context, space string, digest []byte) ([]byte, error) {
	if p == nil || p.signer == nil {
		return nil, errors.New("chain: signer unavailable for SignDigestForSpace")
	}
	keyID, err := spaceProvenanceKeyID(space)
	if err != nil {
		return nil, err
	}
	res, err := p.signer.CreateSignature(ctx, sdkwallet.CreateSignatureArgs{
		ProtocolID: sdkwallet.Protocol{SecurityLevel: sdkwallet.SecurityLevelEveryApp, Protocol: "nektar provenance"},
		KeyID:      keyID,
		Counterparty: sdkwallet.Counterparty{
			Type: sdkwallet.CounterpartyTypeSelf,
		},
		HashToDirectlySign: digest,
	}, Originator)
	if err != nil || res == nil || res.Signature == nil {
		if err == nil {
			err = errors.New("chain: empty space signature response")
		}
		return nil, err
	}
	return res.Signature.Serialize(), nil
}

// SignProvenanceBlock signs a Mem-Forever / iLang declaration block (`::PROGRESS`, `::BOUNDARY`, `::DECIDE`, etc.)
// with this Port's BRC-100 provenance key (`Protocol: "nektar provenance"`), returning `(signedLine, signingPubHex, error)`.
func (p *Port) SignProvenanceBlock(ctx context.Context, space, rawBlockLine string, kvOverrides map[string]string) (string, string, error) {
	if p == nil || p.signer == nil {
		return "", "", errors.New("chain: signer unavailable for SignProvenanceBlock")
	}
	pubHex, err := p.SigningPubKeyHex(ctx)
	if err != nil {
		return "", "", err
	}
	blk, digest, err := core.PrepareBlockForOwnerSigning(space, rawBlockLine, kvOverrides)
	if err != nil {
		return "", "", err
	}
	sigDER, err := p.SignDigest(ctx, digest[:])
	if err != nil {
		return "", "", err
	}
	blk.SigHex = strings.ToLower(hex.EncodeToString(sigDER))
	return core.FormatProvenanceBlock(blk), pubHex, nil
}

// DeriveRepoGenesisPubKey derives a deterministic, repository-and-branch-scoped BRC-43 compressed
// public key used as the immutable GenesisOwner identity of that repo's on-chain NektarAnchor UTXO chain.
// This ensures every Memory Repo (e.g. "bsv", "ops", "welcome") has its own distinct on-chain ShardID
// without exposing raw private keys outside the BRC-100 wallet engine.
func (p *Port) DeriveRepoGenesisPubKey(ctx context.Context, repo, branch string) (*ec.PublicKey, error) {
	if p == nil || p.signer == nil {
		return nil, errors.New("chain: signer unavailable for DeriveRepoGenesisPubKey")
	}
	if repo == "" {
		repo = "default"
	}
	if branch == "" {
		branch = "main"
	}
	res, err := p.signer.GetPublicKey(ctx, sdkwallet.GetPublicKeyArgs{
		ProtocolID: sdkwallet.Protocol{SecurityLevel: sdkwallet.SecurityLevelEveryApp, Protocol: "nektar repo"},
		KeyID:      repo + ":" + branch,
		Counterparty: sdkwallet.Counterparty{
			Type: sdkwallet.CounterpartyTypeSelf,
		},
	}, Originator)
	if err != nil {
		return nil, fmt.Errorf("chain: derive repo genesis pubkey (%s:%s): %w", repo, branch, err)
	}
	return res.PublicKey, nil
}

// EncryptAtRest wraps sensitive local secrets (e.g. Borg epoch keys, market signing key)
// using the node's BRC-43 wallet key (CounterpartyTypeSelf) so raw secrets are never stored in plaintext SQLite.
func (p *Port) EncryptAtRest(ctx context.Context, keyID string, plaintext []byte) ([]byte, error) {
	if p == nil || p.wallet == nil {
		return nil, errors.New("chain: wallet unavailable for EncryptAtRest")
	}
	res, err := p.wallet.Encrypt(ctx, sdkwallet.EncryptArgs{
		ProtocolID: sdkwallet.Protocol{SecurityLevel: sdkwallet.SecurityLevelEveryApp, Protocol: "nektar storage"},
		KeyID:      keyID,
		Counterparty: sdkwallet.Counterparty{
			Type: sdkwallet.CounterpartyTypeSelf,
		},
		Plaintext: plaintext,
	}, Originator)
	if err != nil {
		return nil, err
	}
	return res.Ciphertext, nil
}

// DecryptAtRest unwraps a ciphertext created by EncryptAtRest.
func (p *Port) DecryptAtRest(ctx context.Context, keyID string, ciphertext []byte) ([]byte, error) {
	if p == nil || p.wallet == nil {
		return nil, errors.New("chain: wallet unavailable for DecryptAtRest")
	}
	res, err := p.wallet.Decrypt(ctx, sdkwallet.DecryptArgs{
		ProtocolID: sdkwallet.Protocol{SecurityLevel: sdkwallet.SecurityLevelEveryApp, Protocol: "nektar storage"},
		KeyID:      keyID,
		Counterparty: sdkwallet.Counterparty{
			Type: sdkwallet.CounterpartyTypeSelf,
		},
		Ciphertext: ciphertext,
	}, Originator)
	if err != nil {
		return nil, err
	}
	return res.Plaintext, nil
}

// DeriveLatticeRoot derives a deterministic 32-byte Cryptographic Lattice Key Assignment (CLKA)
// root seed for (shard, epoch) strictly inside BRC-100 wallet custody via CreateHMAC so raw
// private keys never leave internal/wallet.
func (p *Port) DeriveLatticeRoot(ctx context.Context, shard string, epoch uint64) ([32]byte, error) {
	return p.DeriveLatticeRootWithCounterparty(ctx, shard, epoch, "")
}

// DeriveLatticeRootWithCounterparty derives a 32-byte CLKA root seed using BRC-42 Two-Party ECDH
// K_{U,A} = ECDH(sk_wallet, P_counterparty) inside BRC-100 wallet custody whenever counterpartyPubHex
// is provided (arXiv:2506.13246 §6 & App A), falling back to CounterpartyTypeSelf for legacy v1/v2 envelopes.
func (p *Port) DeriveLatticeRootWithCounterparty(ctx context.Context, shard string, epoch uint64, counterpartyPubHex string) ([32]byte, error) {
	var out [32]byte
	if p == nil || p.wallet == nil {
		return out, errors.New("chain: wallet unavailable for DeriveLatticeRoot")
	}
	if strings.TrimSpace(shard) == "" {
		shard = "default"
	}
	if epoch == 0 {
		epoch = 1
	}
	tag := []byte("nektar:lattice:root")
	if strings.TrimSpace(counterpartyPubHex) != "" {
		tag = []byte("nektar:lattice:ecdh-root")
	}
	return p.deriveLatticeHMAC(ctx, shard, epoch, counterpartyPubHex, fmt.Sprintf("%s:%d", shard, epoch), tag)
}

// DeriveLatticeGGMMasterWithCounterparty derives a disjoint 32-byte GGM shard master root
// using KeyID "<shard>:ggm-master" and tag "nektar:ggm:shard-master", guaranteeing zero collision
// with non-GGM epoch=1 roots.
func (p *Port) DeriveLatticeGGMMasterWithCounterparty(ctx context.Context, shard, counterpartyPubHex string) ([32]byte, error) {
	if strings.TrimSpace(shard) == "" {
		shard = "default"
	}
	return p.deriveLatticeHMAC(ctx, shard, 0, counterpartyPubHex, shard+":ggm-master", []byte("nektar:ggm:shard-master"))
}

func (p *Port) deriveLatticeHMAC(ctx context.Context, shard string, epoch uint64, counterpartyPubHex, keyID string, tag []byte) ([32]byte, error) {
	var out [32]byte
	cp := sdkwallet.Counterparty{Type: sdkwallet.CounterpartyTypeSelf}
	cleanPub := strings.ToLower(strings.TrimSpace(counterpartyPubHex))
	if cleanPub != "" {
		parsedPub, _, err := core.ParseStrictCompressedPubKey(cleanPub)
		if err != nil {
			return out, fmt.Errorf("chain: invalid lattice counterparty pubkey: %w", err)
		}
		cp = sdkwallet.Counterparty{Type: sdkwallet.CounterpartyTypeOther, Counterparty: parsedPub}
	}
	data := core.Concat(tag, core.Field([]byte(shard)), core.U64LE(epoch))
	res, err := p.wallet.CreateHMAC(ctx, sdkwallet.CreateHMACArgs{
		ProtocolID:   sdkwallet.Protocol{SecurityLevel: sdkwallet.SecurityLevelEveryApp, Protocol: "nektar lattice"},
		KeyID:        keyID,
		Counterparty: cp,
		Data:         data,
	}, Originator)
	if err != nil {
		return out, fmt.Errorf("chain: derive lattice root (%s epoch %d): %w", shard, epoch, err)
	}
	if len(res.HMAC) != 32 {
		return out, fmt.Errorf("chain: unexpected lattice HMAC length %d", len(res.HMAC))
	}
	copy(out[:], res.HMAC[:])
	return out, nil
}

// DefaultLatticeCounterpartyPub returns the shard's distinct BRC-43 agent/repository compressed public key hex P_A
// so standalone nodes also derive CLKA roots via genuine two-party secp256k1 ECDH(sk_identity, P_A).
func (p *Port) DefaultLatticeCounterpartyPub(ctx context.Context, shard string) (string, error) {
	if p == nil {
		return "", errors.New("chain: nil port")
	}
	if strings.TrimSpace(shard) == "" {
		shard = "default"
	}
	pub, err := p.DeriveRepoGenesisPubKey(ctx, shard, "main")
	if err != nil || pub == nil {
		return "", fmt.Errorf("chain: derive default lattice counterparty for %q: %w", shard, err)
	}
	return hex.EncodeToString(pub.Compressed()), nil
}
