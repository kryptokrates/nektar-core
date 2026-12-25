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
	"github.com/kryptokrates/nektar-core/core"
)

// PutBsecretEpochInput configures epoch-scoped sealing of a `bsecret://` vault secret.
type PutBsecretEpochInput struct {
	KV          BsecretKVStore
	OwnerWallet sdkwallet.Interface
	OrgPub      []byte
	VaultName   string
	SecretName  string
	Epoch       uint64
	Value       []byte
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

// PutBsecretVaultSecretAtEpoch seals a secret into a `ses\x01` record under a specific hall `epoch`
// (deriving a fresh epoch-bound symmetric wrap key and content key so revoked prior-epoch devices
// cannot unwrap rotated records) and persists ONLY ciphertext in kv (`bsecret_rec:<vault>:<name>`).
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
	epochSym, epochID, err := deriveBsecretLocalEpochKey(ctx, in.OwnerWallet, vaultID, epoch)
	if err != nil {
		return nil, err
	}
	defer core.Zero32Array(&epochSym)

	kvKey := "bsecret_rec:" + vClean + ":" + sClean
	ver, prevCID := nextBsecretVersionAndPrevCID(in.KV, kvKey)

	rec, _, err := SealBsecretRecord(ctx, in.OwnerWallet, SealBsecretInput{
		Crypt:         NormalizeBsecretCrypt("nektar"),
		OrgPub:        in.OrgPub,
		VaultID:       vaultID,
		Epoch:         epoch,
		EpochID:       epochID,
		EpochSymKey:   epochSym,
		Version:       ver,
		PrevContentID: prevCID,
		Label:         "agent",
		Name:          sClean,
		Value:         in.Value,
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

// ResolveBsecretURIAtEpoch resolves `bsecret://<vault>/<name>` in RAM while verifying that any local
// `ses\x01` record is sealed at `>= minEpoch` (allowing epoch-1 legacy records when `minEpoch <= 1`)
// and opening via the hall's epoch-scoped key (falling back to owner self-wrap only for legacy epoch-1 records).
func ResolveBsecretURIAtEpoch(
	ctx context.Context,
	kv BsecretKVStore,
	ownerWallet sdkwallet.Interface,
	httpClient *http.Client,
	uri string,
	minEpoch uint64,
) ([]byte, error) {
	if _, _, ok := ParseBsecretURI(uri); !ok {
		return nil, fmt.Errorf("bsecret: invalid URI %q (expected bsecret://<vault>/<name>)", uri)
	}
	if val, found, err := openLocalBsecretAtEpoch(ctx, kv, ownerWallet, uri, minEpoch); found || err != nil {
		return val, err
	}
	return ResolveBsecretURI(ctx, nil, nil, httpClient, uri)
}

func openLocalBsecretAtEpoch(
	ctx context.Context,
	kv BsecretKVStore,
	ownerWallet sdkwallet.Interface,
	uri string,
	minEpoch uint64,
) ([]byte, bool, error) {
	if kv == nil || ownerWallet == nil {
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
