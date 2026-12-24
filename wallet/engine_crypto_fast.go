package wallet

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"sync"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	sdkhash "github.com/bsv-blockchain/go-sdk/primitives/hash"
	"github.com/bsv-blockchain/go-sdk/util"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	dsecp "github.com/decred/dcrd/dcrec/secp256k1/v4"
	decdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/lightwebinc/overlay-bridge/pkg/secpverify"

	"github.com/kryptokrates/nektar-core/core"
)

var installSecpVerifyOnce sync.Once

// InstallFastSecpVerify installs LightBSV's decred/secp256k1/v4 verifier into go-sdk's
// primitives/ec and script/interpreter hooks once per process.
func InstallFastSecpVerify() {
	installSecpVerifyOnce.Do(secpverify.Install)
}

type fastCryptoState struct {
	mu             sync.RWMutex
	zeroed         bool
	rootPriv       *dsecp.PrivateKey
	fundPriv       *dsecp.PrivateKey
	anyonePub      *dsecp.PublicKey
	selfShared33   [33]byte
	anyoneShared33 [33]byte
}

func newFastCryptoState(rootSDK, fundSDK *ec.PrivateKey) (*fastCryptoState, error) {
	if rootSDK == nil || fundSDK == nil {
		return nil, errors.New("wallet: nil root or fund private key")
	}
	var rootRaw, fundRaw [32]byte
	rb := rootSDK.Serialize()
	copy(rootRaw[32-len(rb):], rb)
	fb := fundSDK.Serialize()
	copy(fundRaw[32-len(fb):], fb)
	defer core.Zero32Array(&rootRaw)
	defer core.Zero32Array(&fundRaw)

	rootPriv := dsecp.PrivKeyFromBytes(rootRaw[:])
	fundPriv := dsecp.PrivKeyFromBytes(fundRaw[:])

	_, anyoneSDKPub := sdkwallet.AnyoneKey()
	anyonePub, err := dsecp.ParsePubKey(anyoneSDKPub.Compressed())
	if err != nil {
		rootPriv.Zero()
		fundPriv.Zero()
		return nil, fmt.Errorf("wallet: parse BRC-42 anyone pubkey: %w", err)
	}

	selfShared, err := core.FastECDHSharedFromPub(rootPriv, rootPriv.PubKey())
	if err != nil {
		rootPriv.Zero()
		fundPriv.Zero()
		return nil, fmt.Errorf("wallet: precompute self ECDH: %w", err)
	}
	anyoneShared, err := core.FastECDHSharedFromPub(rootPriv, anyonePub)
	if err != nil {
		rootPriv.Zero()
		fundPriv.Zero()
		core.ZeroBytes(selfShared[:])
		return nil, fmt.Errorf("wallet: precompute anyone ECDH: %w", err)
	}

	return &fastCryptoState{
		rootPriv:       rootPriv,
		fundPriv:       fundPriv,
		anyonePub:      anyonePub,
		selfShared33:   selfShared,
		anyoneShared33: anyoneShared,
	}, nil
}

func (fc *fastCryptoState) zero() {
	if fc == nil {
		return
	}
	fc.mu.Lock()
	defer fc.mu.Unlock()
	if fc.zeroed {
		return
	}
	fc.zeroed = true
	if fc.rootPriv != nil {
		fc.rootPriv.Zero()
	}
	if fc.fundPriv != nil {
		fc.fundPriv.Zero()
	}
	core.ZeroBytes(fc.selfShared33[:])
	core.ZeroBytes(fc.anyoneShared33[:])
}

func (e *Engine) isCachedFundDerivation(proto sdkwallet.Protocol, keyID string, cp sdkwallet.Counterparty) bool {
	return proto.SecurityLevel == e.cfg.Profile.FundProtocol.SecurityLevel &&
		strings.EqualFold(strings.TrimSpace(proto.Protocol), strings.TrimSpace(e.cfg.Profile.FundProtocol.Protocol)) &&
		keyID == e.cfg.Profile.FundKeyID &&
		(cp.Type == sdkwallet.CounterpartyTypeSelf || cp.Type == sdkwallet.CounterpartyUninitialized)
}

func validateBRC42InvoiceNumber(protocol sdkwallet.Protocol, keyID string) (string, error) {
	if protocol.SecurityLevel < 0 || protocol.SecurityLevel > 2 {
		return "", errors.New("protocol security level must be 0, 1, or 2")
	}
	if len(keyID) < 1 || len(keyID) > 800 {
		return "", errors.New("key IDs must be between 1 and 800 characters")
	}
	protocolName := strings.ToLower(strings.TrimSpace(protocol.Protocol))
	if strings.HasPrefix(protocolName, "specific linkage revelation ") {
		if len(protocolName) > 430 {
			return "", errors.New("specific linkage revelation protocol names must be 430 characters or less")
		}
	} else if len(protocolName) > 400 {
		return "", errors.New("protocol names must be 400 characters or less")
	}
	if len(protocolName) < 5 {
		return "", errors.New("protocol names must be 5 characters or more")
	}
	if strings.Contains(protocolName, "  ") {
		return "", errors.New(`protocol names cannot contain multiple consecutive spaces ("  ")`)
	}
	for i := 0; i < len(protocolName); i++ {
		c := protocolName[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != ' ' {
			return "", errors.New("protocol names can only contain letters, numbers and spaces")
		}
	}
	if strings.HasSuffix(protocolName, " protocol") {
		return "", errors.New(`no need to end your protocol name with " protocol"`)
	}
	return fmt.Sprintf("%d-%s-%s", protocol.SecurityLevel, protocolName, keyID), nil
}

func (fc *fastCryptoState) sharedAndPeerPub(cp sdkwallet.Counterparty) ([33]byte, *dsecp.PublicKey, error) {
	switch cp.Type {
	case sdkwallet.CounterpartyTypeSelf:
		return fc.selfShared33, fc.rootPriv.PubKey(), nil
	case sdkwallet.CounterpartyTypeAnyone:
		return fc.anyoneShared33, fc.anyonePub, nil
	case sdkwallet.CounterpartyTypeOther:
		if cp.Counterparty == nil {
			return [33]byte{}, nil, errors.New("counterparty public key required for other")
		}
		peerPub, err := dsecp.ParsePubKey(cp.Counterparty.Compressed())
		if err != nil {
			return [33]byte{}, nil, err
		}
		sh, err := core.FastECDHSharedFromPub(fc.rootPriv, peerPub)
		if err != nil {
			return [33]byte{}, nil, err
		}
		return sh, peerPub, nil
	default:
		return [33]byte{}, nil, errors.New("invalid counterparty, must be self, other, or anyone")
	}
}

func brc42Tweak(shared33 *[33]byte, invoice string) [32]byte {
	var out [32]byte
	mac := hmac.New(sha256.New, shared33[:])
	mac.Write([]byte(invoice))
	mac.Sum(out[:0])
	return out
}

func dsecpDERToSDKSignature(der []byte) (*ec.Signature, error) {
	return ec.ParseDERSignature(der)
}

func dsecpCompressedToSDKPub(comp []byte) (*ec.PublicKey, error) {
	return ec.PublicKeyFromBytes(comp)
}

// GetPublicKey accelerates BRC-42 / BRC-43 / BRC-29 public key derivation using cached keys
// and decred/secp256k1/v4 fixed-base point arithmetic, matching sdkwallet.ProtoWallet bit-for-bit.
func (e *Engine) GetPublicKey(ctx context.Context, args sdkwallet.GetPublicKeyArgs, originator string) (*sdkwallet.GetPublicKeyResult, error) {
	if args.IdentityKey {
		return &sdkwallet.GetPublicKeyResult{PublicKey: e.rootKey.PubKey()}, nil
	}
	if e.fastCrypto == nil {
		return e.ProtoWallet.GetPublicKey(ctx, args, originator)
	}
	e.fastCrypto.mu.RLock()
	defer e.fastCrypto.mu.RUnlock()
	if e.fastCrypto.zeroed {
		return nil, errors.New("wallet: engine closed")
	}
	if args.ProtocolID.Protocol == "" || args.KeyID == "" {
		return nil, errors.New("protocolID and keyID are required if identityKey is false")
	}
	cp := args.Counterparty
	if cp.Type == sdkwallet.CounterpartyUninitialized {
		cp = sdkwallet.Counterparty{Type: sdkwallet.CounterpartyTypeSelf}
	}
	forSelf := util.PtrToBool(args.ForSelf)
	if forSelf && e.isCachedFundDerivation(args.ProtocolID, args.KeyID, cp) {
		return &sdkwallet.GetPublicKeyResult{PublicKey: e.fundKey.PubKey()}, nil
	}
	invoice, err := validateBRC42InvoiceNumber(args.ProtocolID, args.KeyID)
	if err != nil {
		return e.ProtoWallet.GetPublicKey(ctx, args, originator)
	}
	shared33, peerPub, err := e.fastCrypto.sharedAndPeerPub(cp)
	if err != nil {
		return e.ProtoWallet.GetPublicKey(ctx, args, originator)
	}
	tweakBytes := brc42Tweak(&shared33, invoice)
	if cp.Type == sdkwallet.CounterpartyTypeOther {
		core.ZeroBytes(shared33[:])
	}
	defer core.Zero32Array(&tweakBytes)

	var tweak dsecp.ModNScalar
	if overflow := tweak.SetBytes(&tweakBytes); overflow != 0 {
		return e.ProtoWallet.GetPublicKey(ctx, args, originator)
	}
	defer tweak.Zero()

	var comp [33]byte
	if forSelf {
		var derived dsecp.ModNScalar
		derived.Set(&e.fastCrypto.rootPriv.Key).Add(&tweak)
		defer derived.Zero()
		if derived.IsZero() {
			return e.ProtoWallet.GetPublicKey(ctx, args, originator)
		}
		var pubJac dsecp.JacobianPoint
		core.ScalarBaseMultConstTime(&derived, &pubJac)
		pubJac.ToAffine()
		if pubJac.Y.IsOdd() {
			comp[0] = 0x03
		} else {
			comp[0] = 0x02
		}
		pubJac.X.PutBytesUnchecked(comp[1:])
	} else {
		var tweakJac, peerJac, sumJac dsecp.JacobianPoint
		core.ScalarBaseMultConstTime(&tweak, &tweakJac)
		peerPub.AsJacobian(&peerJac)
		dsecp.AddNonConst(&tweakJac, &peerJac, &sumJac)
		sumJac.ToAffine()
		if (sumJac.X.IsZero() && sumJac.Y.IsZero()) || sumJac.Z.IsZero() {
			return e.ProtoWallet.GetPublicKey(ctx, args, originator)
		}
		if sumJac.Y.IsOdd() {
			comp[0] = 0x03
		} else {
			comp[0] = 0x02
		}
		sumJac.X.PutBytesUnchecked(comp[1:])
	}

	pub, err := dsecpCompressedToSDKPub(comp[:])
	if err != nil {
		return e.ProtoWallet.GetPublicKey(ctx, args, originator)
	}
	return &sdkwallet.GetPublicKeyResult{PublicKey: pub}, nil
}

// CreateSignature accelerates BRC-42 / BRC-43 / BRC-29 ECDSA signing via decred/secp256k1/v4
// RFC 6979 low-S deterministic signatures and cached fundKey fast-paths.
func (e *Engine) CreateSignature(ctx context.Context, args sdkwallet.CreateSignatureArgs, originator string) (*sdkwallet.CreateSignatureResult, error) {
	if e.fastCrypto == nil {
		return e.ProtoWallet.CreateSignature(ctx, args, originator)
	}
	e.fastCrypto.mu.RLock()
	defer e.fastCrypto.mu.RUnlock()
	if e.fastCrypto.zeroed {
		return nil, errors.New("wallet: engine closed")
	}
	var dataHash []byte
	if len(args.HashToDirectlySign) > 0 {
		dataHash = args.HashToDirectlySign
	} else {
		dataHash = sdkhash.Sha256(args.Data)
	}
	if len(dataHash) != 32 {
		return e.ProtoWallet.CreateSignature(ctx, args, originator)
	}

	cp := args.Counterparty
	if cp.Type == sdkwallet.CounterpartyUninitialized {
		cp = sdkwallet.Counterparty{Type: sdkwallet.CounterpartyTypeAnyone}
	}

	if cp.Type == sdkwallet.CounterpartyTypeSelf && e.isCachedFundDerivation(args.ProtocolID, args.KeyID, cp) {
		der := decdsa.Sign(e.fastCrypto.fundPriv, dataHash).Serialize()
		sig, err := dsecpDERToSDKSignature(der)
		if err != nil {
			return nil, err
		}
		return &sdkwallet.CreateSignatureResult{Signature: sig}, nil
	}

	invoice, err := validateBRC42InvoiceNumber(args.ProtocolID, args.KeyID)
	if err != nil {
		return e.ProtoWallet.CreateSignature(ctx, args, originator)
	}
	shared33, _, err := e.fastCrypto.sharedAndPeerPub(cp)
	if err != nil {
		return e.ProtoWallet.CreateSignature(ctx, args, originator)
	}
	tweakBytes := brc42Tweak(&shared33, invoice)
	if cp.Type == sdkwallet.CounterpartyTypeOther {
		core.ZeroBytes(shared33[:])
	}
	defer core.Zero32Array(&tweakBytes)

	var tweak, derived dsecp.ModNScalar
	if overflow := tweak.SetBytes(&tweakBytes); overflow != 0 {
		return e.ProtoWallet.CreateSignature(ctx, args, originator)
	}
	defer tweak.Zero()
	derived.Set(&e.fastCrypto.rootPriv.Key).Add(&tweak)
	defer derived.Zero()
	if derived.IsZero() {
		return e.ProtoWallet.CreateSignature(ctx, args, originator)
	}

	childPriv := dsecp.NewPrivateKey(&derived)
	defer childPriv.Zero()
	der := decdsa.Sign(childPriv, dataHash).Serialize()
	sig, err := dsecpDERToSDKSignature(der)
	if err != nil {
		return nil, err
	}
	return &sdkwallet.CreateSignatureResult{Signature: sig}, nil
}

func (e *Engine) fastDeriveSymmetricKey(protocol sdkwallet.Protocol, keyID string, cp sdkwallet.Counterparty) (*ec.SymmetricKey, error) {
	e.fastCrypto.mu.RLock()
	defer e.fastCrypto.mu.RUnlock()
	if e.fastCrypto.zeroed {
		return nil, errors.New("wallet: engine closed")
	}
	if cp.Type == sdkwallet.CounterpartyUninitialized {
		cp = sdkwallet.Counterparty{Type: sdkwallet.CounterpartyTypeSelf}
	}
	if cp.Type == sdkwallet.CounterpartyTypeAnyone {
		_, anyonePub := sdkwallet.AnyoneKey()
		cp = sdkwallet.Counterparty{
			Type:         sdkwallet.CounterpartyTypeOther,
			Counterparty: anyonePub,
		}
	}
	invoice, err := validateBRC42InvoiceNumber(protocol, keyID)
	if err != nil {
		return nil, err
	}
	var shared33 [33]byte
	var peerPub *dsecp.PublicKey
	if cp.Type == sdkwallet.CounterpartyTypeOther && cp.Counterparty != nil && e.fastCrypto.anyonePub != nil &&
		string(cp.Counterparty.Compressed()) == string(e.fastCrypto.anyonePub.SerializeCompressed()) {
		shared33 = e.fastCrypto.anyoneShared33
		peerPub = e.fastCrypto.anyonePub
	} else {
		shared33, peerPub, err = e.fastCrypto.sharedAndPeerPub(cp)
		if err != nil {
			return nil, err
		}
		if cp.Type == sdkwallet.CounterpartyTypeOther {
			defer core.ZeroBytes(shared33[:])
		}
	}
	tweakBytes := brc42Tweak(&shared33, invoice)
	defer core.Zero32Array(&tweakBytes)

	var tweak, derivedPriv dsecp.ModNScalar
	if overflow := tweak.SetBytes(&tweakBytes); overflow != 0 {
		return nil, errors.New("tweak scalar overflow")
	}
	defer tweak.Zero()
	derivedPriv.Set(&e.fastCrypto.rootPriv.Key).Add(&tweak)
	defer derivedPriv.Zero()
	if derivedPriv.IsZero() {
		return nil, errors.New("zero derived private scalar")
	}

	var tweakJac, peerJac, derivedPubJac, sharedJac dsecp.JacobianPoint
	core.ScalarBaseMultConstTime(&tweak, &tweakJac)
	peerPub.AsJacobian(&peerJac)
	dsecp.AddNonConst(&tweakJac, &peerJac, &derivedPubJac)
	derivedPubJac.ToAffine()
	if (derivedPubJac.X.IsZero() && derivedPubJac.Y.IsZero()) || derivedPubJac.Z.IsZero() {
		return nil, errors.New("invalid derived public point")
	}

	core.ScalarMultConstTime(&derivedPriv, &derivedPubJac, &sharedJac)
	sharedJac.ToAffine()
	if (sharedJac.X.IsZero() && sharedJac.Y.IsZero()) || sharedJac.Z.IsZero() {
		return nil, errors.New("invalid derived shared secret")
	}

	xBytes := make([]byte, 32)
	sharedJac.X.PutBytesUnchecked(xBytes)
	return ec.NewSymmetricKey(xBytes), nil
}

// Encrypt accelerates BRC-2 / BRC-369 wallet AES-GCM encryption using decred/secp256k1/v4 key derivation.
func (e *Engine) Encrypt(ctx context.Context, args sdkwallet.EncryptArgs, originator string) (*sdkwallet.EncryptResult, error) {
	if e.fastCrypto == nil {
		return e.ProtoWallet.Encrypt(ctx, args, originator)
	}
	symKey, err := e.fastDeriveSymmetricKey(args.ProtocolID, args.KeyID, args.Counterparty)
	if err != nil {
		return e.ProtoWallet.Encrypt(ctx, args, originator)
	}
	ct, err := symKey.Encrypt(args.Plaintext)
	if err != nil {
		return nil, fmt.Errorf("failed to encrypt: %w", err)
	}
	return &sdkwallet.EncryptResult{Ciphertext: ct}, nil
}

// Decrypt accelerates BRC-2 / BRC-369 wallet AES-GCM decryption using decred/secp256k1/v4 key derivation.
func (e *Engine) Decrypt(ctx context.Context, args sdkwallet.DecryptArgs, originator string) (*sdkwallet.DecryptResult, error) {
	if e.fastCrypto == nil {
		return e.ProtoWallet.Decrypt(ctx, args, originator)
	}
	symKey, err := e.fastDeriveSymmetricKey(args.ProtocolID, args.KeyID, args.Counterparty)
	if err != nil {
		return e.ProtoWallet.Decrypt(ctx, args, originator)
	}
	pt, err := symKey.Decrypt(args.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt: %w", err)
	}
	return &sdkwallet.DecryptResult{Plaintext: pt}, nil
}
