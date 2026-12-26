package bstack

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/lightwebinc/bcommon/groupseal"
	"github.com/lightwebinc/bcommon/guard"
	"github.com/lightwebinc/bcommon/keyed"
	"github.com/lightwebinc/borg/borgrec"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/sysutil"
)

const localDeviceKeyFilename = "device_vault.key"

// LocalDeviceVaultKey holds a physical machine's non-seed-derivable secp256k1 device keypair
// (`bcommon/principal` / Borg v2 device custody model). Because it is never derived from the
// workspace wallet seed, revoking a device and rotating to Epoch+1 via `bcommon/groupseal`
// cryptographically excludes the revoked machine even if the workspace seed was synced.
type LocalDeviceVaultKey struct {
	priv   *ec.PrivateKey
	pubHex string
}

// NewEphemeralDeviceVaultKey generates a fresh in-memory non-seed secp256k1 device keypair.
func NewEphemeralDeviceVaultKey() (*LocalDeviceVaultKey, error) {
	priv, err := ec.NewPrivateKey()
	if err != nil || priv == nil {
		return nil, fmt.Errorf("bstack: generate device vault key: %w", err)
	}
	return &LocalDeviceVaultKey{
		priv:   priv,
		pubHex: strings.ToLower(hex.EncodeToString(priv.PubKey().Compressed())),
	}, nil
}

// LoadOrCreateLocalDeviceKey loads `<dataDir>/device_vault.key` (0600 ACL-hardened) or generates
// and persists a fresh non-seed-derivable device keypair. An empty dataDir returns an ephemeral key.
func LoadOrCreateLocalDeviceKey(dataDir string) (*LocalDeviceVaultKey, error) {
	dir := strings.TrimSpace(dataDir)
	if dir == "" || dir == ":memory:" {
		return NewEphemeralDeviceVaultKey()
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("bstack: mkdir device key dir: %w", err)
	}
	p := filepath.Join(dir, localDeviceKeyFilename)
	if raw, err := os.ReadFile(p); err == nil { // #nosec G304 -- operator node dataDir
		defer core.ZeroBytes(raw)
		if k, pErr := parseDeviceKeyBytes(raw); pErr == nil {
			return k, nil
		}
	}
	k, err := NewEphemeralDeviceVaultKey()
	if err != nil {
		return nil, err
	}
	var rawScalar [32]byte
	k.priv.D.FillBytes(rawScalar[:])
	defer core.Zero32Array(&rawScalar)
	hexLine := []byte(hex.EncodeToString(rawScalar[:]) + "\n")
	defer core.ZeroBytes(hexLine)

	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, hexLine, 0o600); err != nil {
		return nil, fmt.Errorf("bstack: write device vault key: %w", err)
	}
	_ = sysutil.HardenSecretFileACL(tmp)
	if err := os.Rename(tmp, p); err != nil {
		_ = os.Remove(tmp)
		return nil, fmt.Errorf("bstack: commit device vault key: %w", err)
	}
	_ = sysutil.HardenSecretFileACL(p)
	return k, nil
}

func parseDeviceKeyBytes(raw []byte) (*LocalDeviceVaultKey, error) {
	trimmed := strings.TrimSpace(string(raw))
	var scalar []byte
	switch {
	case len(trimmed) == 64:
		b, err := hex.DecodeString(trimmed)
		if err != nil {
			return nil, err
		}
		scalar = b
	case len(raw) == 32:
		scalar = append([]byte(nil), raw...)
	default:
		return nil, errors.New("bstack: invalid device key length")
	}
	defer core.ZeroBytes(scalar)
	priv, pub := ec.PrivateKeyFromBytes(scalar)
	if priv == nil || priv.D == nil || priv.D.Sign() <= 0 || priv.D.Cmp(ec.S256().N) >= 0 || pub == nil {
		return nil, errors.New("bstack: device scalar outside secp256k1 order")
	}
	return &LocalDeviceVaultKey{
		priv:   priv,
		pubHex: strings.ToLower(hex.EncodeToString(pub.Compressed())),
	}, nil
}

// PubHex returns the lowercase 66-hex compressed secp256k1 public key of this device.
func (k *LocalDeviceVaultKey) PubHex() string {
	if k == nil {
		return ""
	}
	return k.pubHex
}

// SampleBorgV2OriginAndGroup generates a fresh 36-byte Frozen Borg v2 Origin and 16-byte Group ID.
func SampleBorgV2OriginAndGroup() (origin [borgrec.OriginLen]byte, group [16]byte, err error) {
	if _, err = rand.Read(origin[:]); err != nil {
		return origin, group, err
	}
	if origin == ([borgrec.OriginLen]byte{}) {
		origin[0] = 1
	}
	if _, err = rand.Read(group[:]); err != nil {
		return origin, group, err
	}
	if group == ([16]byte{}) {
		group[0] = 1
	}
	return origin, group, nil
}

// SampleRandomEpochKey draws a fresh BRC-369 valid 32-byte epoch symmetric key (`1 <= k < N`)
// and returns both the key and its 32-byte commitment (`keyed.Commitment(k)`).
func SampleRandomEpochKey() (key [32]byte, commitment [32]byte, err error) {
	key, err = keyed.SampleKey(nil)
	if err != nil {
		return [32]byte{}, [32]byte{}, err
	}
	return key, keyed.Commitment(key), nil
}

func buildGroupSealContext(hall string, origin [borgrec.OriginLen]byte, group [16]byte, epoch uint64) groupseal.Context {
	h := NormalizeBorgHall(hall)
	ep32 := uint32(min(epoch, uint64(^uint32(0))))
	return groupseal.Context{
		Hall:   h,
		Origin: origin,
		Group:  group,
		Epoch:  ep32,
	}
}

// WrapEpochKeyForDevices seals `epochKey` into 80-byte `bcommon/groupseal` envelopes addressed
// ONLY to the provided active device compressed public keys, returning `pubHex -> base64(envelope)`.
func WrapEpochKeyForDevices(
	hall string,
	origin [borgrec.OriginLen]byte,
	group [16]byte,
	epoch uint64,
	epochKey [32]byte,
	activeDevicePubs []string,
) (map[string]string, error) {
	if err := keyed.CheckScalar(epochKey); err != nil {
		return nil, err
	}
	gctx := buildGroupSealContext(hall, origin, group, epoch)
	commit := keyed.Commitment(epochKey)
	out := make(map[string]string, len(activeDevicePubs))
	for _, rawPub := range activeDevicePubs {
		norm := strings.ToLower(strings.TrimSpace(rawPub))
		if norm == "" {
			continue
		}
		if _, dup := out[norm]; dup {
			continue
		}
		pub, err := guard.ParsePubKeyHex(norm)
		if err != nil {
			return nil, fmt.Errorf("bstack: invalid active device pubkey %q: %w", norm, err)
		}
		env, err := groupseal.Seal(nil, pub, gctx, commit[:], epochKey[:])
		if err != nil {
			return nil, fmt.Errorf("bstack: groupseal to %s: %w", norm, err)
		}
		out[norm] = base64.StdEncoding.EncodeToString(env)
	}
	if len(out) == 0 {
		return nil, errors.New("bstack: at least one active device pubkey is required for epoch wrap")
	}
	return out, nil
}

// UnwrapEpochKey opens this device's 80-byte `bcommon/groupseal` envelope for `(hall, origin, group, epoch)`
// and verifies the opened scalar against `expectedCommitment` (BRC-369 §2.2 key-commitment check).
func (k *LocalDeviceVaultKey) UnwrapEpochKey(
	hall string,
	origin [borgrec.OriginLen]byte,
	group [16]byte,
	epoch uint64,
	expectedCommitment [32]byte,
	wraps map[string]string,
) ([32]byte, error) {
	if k == nil || k.priv == nil {
		return [32]byte{}, errors.New("bstack: nil local device vault key")
	}
	b64, ok := wraps[k.pubHex]
	if !ok || strings.TrimSpace(b64) == "" {
		return [32]byte{}, groupseal.ErrNotForYou
	}
	env, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return [32]byte{}, groupseal.ErrNotForYou
	}
	gctx := buildGroupSealContext(hall, origin, group, epoch)
	pt, err := groupseal.Open(k.priv, gctx, expectedCommitment[:], env)
	if err != nil {
		return [32]byte{}, err
	}
	defer core.ZeroBytes(pt)
	return keyed.CheckOpened(pt, expectedCommitment)
}

// SealSelfWrapToDevice seals a 32-byte `bsecret` content key into an 80-byte `bcommon/groupseal`
// envelope (`groupseal.KeyWrapLen == keyed.WrappedKeyLen == 80`) bound to `devicePubHex` instead of
// the shared workspace `ownerWallet`, preventing a compromised wallet seed from unwrapping `rec.Self`.
func SealSelfWrapToDevice(
	gctx groupseal.Context,
	devicePubHex string,
	contentID, contentKey [32]byte,
) ([]byte, error) {
	pub, err := guard.ParsePubKeyHex(strings.ToLower(strings.TrimSpace(devicePubHex)))
	if err != nil {
		return nil, fmt.Errorf("bstack: invalid self-wrap device pubkey: %w", err)
	}
	env, err := groupseal.Seal(nil, pub, gctx, contentID[:], contentKey[:])
	if err != nil {
		return nil, err
	}
	if len(env) != keyed.WrappedKeyLen {
		return nil, fmt.Errorf("bstack: unexpected groupseal self-wrap length %d", len(env))
	}
	return env, nil
}
