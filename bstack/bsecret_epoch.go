package bstack

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/borg/borgrec"

	"github.com/kryptokrates/nektar-core/core"
)

// PutBsecretEpochInput configures epoch-scoped sealing of a `bsecret://` vault secret.
type PutBsecretEpochInput struct {
	KV                   BsecretKVStore
	OwnerWallet          sdkwallet.Interface
	OrgPub               []byte
	Hall                 string
	Origin               [borgrec.OriginLen]byte
	GroupID              [16]byte
	VaultName            string
	SecretName           string
	Epoch                uint64
	ExplicitEpochKey     *[32]byte
	SelfWrapDevicePubHex string
	Value                []byte
}

func deriveBsecretLocalEpochKey(ctx context.Context, ownerWallet sdkwallet.Interface, vaultID [32]byte, epoch uint64) ([32]byte, [32]byte, error) {
	keyID := "local-epoch:" + hex.EncodeToString(vaultID[:])
	epochID := vaultID
	if epoch > 1 {
		suffix := ":" + strconv.FormatUint(epoch, 10)
		keyID += suffix
		epochID = sha256.Sum256([]byte(keyID))
	}
	hmacRes, err := ownerWallet.CreateHMAC(ctx, sdkwallet.CreateHMACArgs{
		ProtocolID:   BsecretSelfProtocol,
		KeyID:        keyID,
		Counterparty: sdkwallet.Counterparty{Type: sdkwallet.CounterpartyTypeSelf},
		Data:         epochID[:],
	}, Originator)
	if err != nil {
		return [32]byte{}, [32]byte{}, fmt.Errorf("bsecret: derive owner-keyed local epoch secret: %w", err)
	}
	return hmacRes.HMAC, epochID, nil
}

func computeBsecretEpochID(vaultID [32]byte, origin [borgrec.OriginLen]byte, group [16]byte, epoch uint64) [32]byte {
	if epoch <= 1 && origin == ([borgrec.OriginLen]byte{}) && group == ([16]byte{}) {
		return vaultID
	}
	h := sha256.New()
	h.Write([]byte("nektar:bsecret:epoch-id:v2:"))
	h.Write(vaultID[:])
	h.Write(origin[:])
	h.Write(group[:])
	h.Write([]byte(strconv.FormatUint(epoch, 10)))
	return [32]byte(h.Sum(nil))
}

// PutBsecretVaultSecretAtEpoch seals a secret into a `ses\x01` record under a specific hall `epoch`
// and persists ONLY ciphertext in kv (`bsecret_rec:<vault>:<name>`). When `ExplicitEpochKey` and
// `SelfWrapDevicePubHex` are provided, zero `ownerWallet` self-HMAC or self-wrap keys are attached,
// enforcing true cryptographic post-revocation secrecy against revoked devices sharing a wallet seed.
func PutBsecretVaultSecretAtEpoch(ctx context.Context, in PutBsecretEpochInput) (*BsecretRecord, error) {
	if in.KV == nil || in.OwnerWallet == nil {
		return nil, errors.New("bsecret: kv store and wallet required")
	}
	vClean := strings.ToLower(strings.TrimSpace(in.VaultName))
	sClean := strings.TrimSpace(in.SecretName)
	if vClean == "" || sClean == "" {
		return nil, errors.New("bsecret: vault and secret name required")
	}
	epoch := max(in.Epoch, 1)
	vaultID := sha256.Sum256([]byte(DomainBsecretVaultID + ":" + vClean))

	var (
		epochSym [32]byte
		epochID  [32]byte
		err      error
	)
	if in.ExplicitEpochKey != nil {
		epochSym = *in.ExplicitEpochKey
		epochID = computeBsecretEpochID(vaultID, in.Origin, in.GroupID, epoch)
	} else {
		epochSym, epochID, err = deriveBsecretLocalEpochKey(ctx, in.OwnerWallet, vaultID, epoch)
		if err != nil {
			return nil, err
		}
	}
	defer core.Zero32Array(&epochSym)

	kvKey := "bsecret_rec:" + vClean + ":" + sClean
	ver, prevCID := nextBsecretVersionAndPrevCID(in.KV, kvKey)

	var customSelfFn func(cid, ck [32]byte) ([]byte, error)
	if devPub := strings.TrimSpace(in.SelfWrapDevicePubHex); devPub != "" {
		hall := in.Hall
		if strings.TrimSpace(hall) == "" {
			hall = "doors_" + vClean
		}
		gctx := buildGroupSealContext(hall, in.Origin, in.GroupID, epoch)
		customSelfFn = func(cid, ck [32]byte) ([]byte, error) {
			return SealSelfWrapToDevice(gctx, devPub, cid, ck)
		}
	}

	rec, _, err := SealBsecretRecord(ctx, in.OwnerWallet, SealBsecretInput{
		Crypt:            NormalizeBsecretCrypt("nektar"),
		OrgPub:           in.OrgPub,
		Origin:           in.Origin,
		VaultID:          vaultID,
		GroupID:          in.GroupID,
		Epoch:            epoch,
		EpochID:          epochID,
		EpochSymKey:      epochSym,
		Version:          ver,
		PrevContentID:    prevCID,
		Label:            "agent",
		Name:             sClean,
		Value:            in.Value,
		CustomSelfWrapFn: customSelfFn,
	})
	if err != nil {
		return nil, err
	}
	encoded, err := rec.Encode()
	if err != nil {
		return nil, err
	}
	if err := in.KV.SetKV(kvKey, base64.StdEncoding.EncodeToString(encoded)); err != nil {
		return nil, err
	}
	return rec, nil
}

func nextBsecretVersionAndPrevCID(kv BsecretKVStore, kvKey string) (uint64, [32]byte) {
	existingB64, ok, _ := kv.GetKV(kvKey)
	if !ok || existingB64 == "" {
		return 1, [32]byte{}
	}
	rawPrev, err := base64.StdEncoding.DecodeString(existingB64)
	if err != nil {
		return 1, [32]byte{}
	}
	prevRec, err := DecodeBsecretRecord(rawPrev)
	if err != nil {
		return 1, [32]byte{}
	}
	prevCID, _ := prevRec.ContentID()
	return prevRec.Version + 1, prevCID
}

// ResolveBsecretEpochInput parameterizes epoch- and device-key-scoped `bsecret://` resolution.
type ResolveBsecretEpochInput struct {
	KV               BsecretKVStore
	OwnerWallet      sdkwallet.Interface
	HTTPClient       *http.Client
	URI              string
	MinEpoch         uint64
	ExplicitEpochKey *[32]byte
}

// ResolveBsecretURIWithEpochKey resolves `bsecret://<vault>/<name>` in RAM using an unwrapped
// per-device `groupseal` epoch key (`ExplicitEpochKey`), falling back to legacy epoch-1 resolution
// only when `ExplicitEpochKey == nil` or for unrotated pre-upgrade records.
func ResolveBsecretURIWithEpochKey(ctx context.Context, in ResolveBsecretEpochInput) ([]byte, error) {
	if _, _, ok := ParseBsecretURI(in.URI); !ok {
		return nil, fmt.Errorf("bsecret: invalid URI %q (expected bsecret://<vault>/<name>)", in.URI)
	}
	if val, found, err := openLocalBsecretWithKey(ctx, in.KV, in.OwnerWallet, in.URI, in.MinEpoch, in.ExplicitEpochKey); found || err != nil {
		return val, err
	}
	return ResolveBsecretURI(ctx, nil, nil, in.HTTPClient, in.URI)
}

// ResolveBsecretURIAtEpoch resolves `bsecret://<vault>/<name>` in RAM while verifying `rec.Epoch >= minEpoch`.
func ResolveBsecretURIAtEpoch(
	ctx context.Context,
	kv BsecretKVStore,
	ownerWallet sdkwallet.Interface,
	httpClient *http.Client,
	uri string,
	minEpoch uint64,
) ([]byte, error) {
	return ResolveBsecretURIWithEpochKey(ctx, ResolveBsecretEpochInput{
		KV: kv, OwnerWallet: ownerWallet, HTTPClient: httpClient, URI: uri, MinEpoch: minEpoch,
	})
}

func openLocalBsecretWithKey(
	ctx context.Context,
	kv BsecretKVStore,
	ownerWallet sdkwallet.Interface,
	uri string,
	minEpoch uint64,
	explicitEpochKey *[32]byte,
) ([]byte, bool, error) {
	if kv == nil {
		return nil, false, nil
	}
	vaultName, secretName, _ := ParseBsecretURI(uri)
	rawB64, exists, err := kv.GetKV("bsecret_rec:" + vaultName + ":" + secretName)
	if err != nil {
		return nil, true, err
	}
	if !exists || rawB64 == "" {
		return nil, false, nil
	}
	rawBytes, err := base64.StdEncoding.DecodeString(rawB64)
	if err != nil {
		return nil, true, err
	}
	rec, err := DecodeBsecretRecord(rawBytes)
	if err != nil {
		return nil, true, err
	}
	if minEpoch > 1 && rec.Epoch < minEpoch {
		return nil, true, fmt.Errorf("bsecret: record %s sealed at stale epoch %d (hall requires >= %d)", uri, rec.Epoch, minEpoch)
	}
	if explicitEpochKey != nil {
		pl, mErr := OpenBsecretAsMember(rec, rec.Inline, *explicitEpochKey)
		if mErr == nil {
			return pl.Value, true, nil
		}
		if minEpoch > 1 || rec.Epoch > 1 {
			return nil, true, mErr
		}
	}
	if ownerWallet == nil {
		return nil, true, errors.New("bsecret: wallet or explicit epoch key required")
	}
	vaultID := sha256.Sum256([]byte(DomainBsecretVaultID + ":" + vaultName))
	if epochSym, _, kErr := deriveBsecretLocalEpochKey(ctx, ownerWallet, vaultID, max(rec.Epoch, 1)); kErr == nil {
		pl, mErr := OpenBsecretAsMember(rec, rec.Inline, epochSym)
		core.Zero32Array(&epochSym)
		if mErr == nil {
			return pl.Value, true, nil
		}
	}
	pl, err := OpenBsecretAsOwner(ctx, ownerWallet, rec, rec.Inline)
	if err != nil {
		return nil, true, err
	}
	return pl.Value, true, nil
}
