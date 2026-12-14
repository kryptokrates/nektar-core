package bstack

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/lightwebinc/bbox/boxrec"

	"github.com/kryptokrates/nektar-core/core"
)

const (
	// BboxDeviceSyncBox is the LightBSV `bbox` box name carrying same-owner cross-device delta sync notices.
	BboxDeviceSyncBox = "device_sync"

	// BboxDeviceSyncExt is the application extension member (`boxrec.Plaintext.Extension("nektarDeviceSync")`).
	BboxDeviceSyncExt = "nektarDeviceSync"

	// MaxInlineDeviceSyncVaultBytes bounds raw CapsuleModeAEAD bytes embedded as base64 inside a 16 KiB bbox envelope.
	MaxInlineDeviceSyncVaultBytes = 8192
)

// ErrUnauthorizedDeviceSyncSender indicates an incoming device_sync envelope was NOT signed by
// the local node's own BRC-100 identity key (`env.From != selfPub`).
var ErrUnauthorizedDeviceSyncSender = errors.New("bbox device_sync: unauthorized sender (must match self identity key)")

// BboxDeviceSyncSpec carries a zero-plaintext cross-device personal sync delta sealed inside a
// self-signed (`from == selfPub`), self-encrypted (`to == selfPub`) LightBSV `bbe\x01` envelope.
type BboxDeviceSyncSpec struct {
	DeviceID        string   `json:"deviceId"`
	ProducerPub     string   `json:"producerPub,omitempty"`
	BlogsStream     string   `json:"blogsStream,omitempty"`
	Repo            string   `json:"repo,omitempty"`
	GenesisShardID  string   `json:"genesisShardId,omitempty"`
	Branch          string   `json:"branch,omitempty"`
	BaseCommit      string   `json:"baseCommit,omitempty"`
	HeadCommit      string   `json:"headCommit,omitempty"`
	CapsuleSHA256   string   `json:"capsuleSha256,omitempty"`
	CapsuleChirpURL string   `json:"capsuleChirpUrl,omitempty"`
	InlineVaultB64  string   `json:"inlineVaultB64,omitempty"`
	RelayHosts      []string `json:"relayHosts,omitempty"`
	SeqCount        int      `json:"seqCount,omitempty"`
	RelaySecretHex  string   `json:"relaySecretHex,omitempty"`
}

// IsRosterBeacon reports whether spec is a per-device `blogs` producer stream roster announcement
// (carrying no capsule payload of its own).
func (s BboxDeviceSyncSpec) IsRosterBeacon() bool {
	return strings.TrimSpace(s.ProducerPub) != "" &&
		strings.TrimSpace(s.BlogsStream) != "" &&
		strings.TrimSpace(s.InlineVaultB64) == "" &&
		strings.TrimSpace(s.CapsuleChirpURL) == ""
}

func validateDeviceSyncSpec(spec BboxDeviceSyncSpec) error {
	if strings.TrimSpace(spec.DeviceID) == "" {
		return errors.New("bbox device_sync: deviceId required")
	}
	if spec.ProducerPub != "" {
		if _, _, err := core.ParseStrictCompressedPubKey(spec.ProducerPub); err != nil {
			return fmt.Errorf("bbox device_sync: invalid producerPub: %w", err)
		}
	}
	if spec.IsRosterBeacon() {
		return CheckBlogsStream(NormalizeBlogsStream(spec.BlogsStream))
	}
	if strings.TrimSpace(spec.Repo) == "" {
		return errors.New("bbox device_sync: repo required")
	}
	if strings.TrimSpace(spec.HeadCommit) == "" {
		return errors.New("bbox device_sync: headCommit required")
	}
	if len(strings.TrimSpace(spec.CapsuleSHA256)) != 64 {
		return errors.New("bbox device_sync: 64-hex capsuleSha256 required")
	}
	if strings.TrimSpace(spec.InlineVaultB64) == "" && strings.TrimSpace(spec.CapsuleChirpURL) == "" {
		return errors.New("bbox device_sync: either inlineVaultB64 or capsuleChirpUrl required")
	}
	return nil
}

// SealNativeBboxDeviceSync seals a same-owner personal sync delta into a canonical LightBSV `bbe\x01`
// `boxrec.Envelope` with `from == selfPubHex` and `to == selfPubHex` (BRC-169 signed + BRC-78 self-encrypted).
//
//nolint:revive // matches SealNativeBboxCascadeNotice exported API signature
func SealNativeBboxDeviceSync(
	ctx context.Context,
	w boxrec.Sealer,
	office, selfPubHex string,
	spec BboxDeviceSyncSpec,
	created, expires uint64,
) (*boxrec.Envelope, []byte, [32]byte, error) {
	var zero [32]byte
	if w == nil {
		return nil, nil, zero, errors.New("bbox device_sync: sealer wallet required")
	}
	if err := validateDeviceSyncSpec(spec); err != nil {
		return nil, nil, zero, err
	}
	_, selfBytes, err := core.ParseStrictCompressedPubKey(selfPubHex)
	if err != nil {
		return nil, nil, zero, fmt.Errorf("bbox device_sync: invalid self pubkey: %w", err)
	}
	if created == 0 {
		created = 1
	}
	if expires != 0 && expires <= created {
		expires = created + 14*24*3600
	}
	if strings.TrimSpace(office) == "" {
		office = DefaultBboxCascadeOffice
	}
	branch := strings.TrimSpace(spec.Branch)
	if branch == "" {
		branch = "main"
	}

	ext := &boxrec.Object{}
	ext.Set("deviceId", strings.TrimSpace(spec.DeviceID))
	if spec.ProducerPub != "" {
		ext.Set("producerPub", strings.ToLower(strings.TrimSpace(spec.ProducerPub)))
	}
	if spec.BlogsStream != "" {
		ext.Set("blogsStream", NormalizeBlogsStream(spec.BlogsStream))
	}
	if spec.Repo != "" {
		ext.Set("repo", strings.TrimSpace(spec.Repo))
	}
	ext.Set("branch", branch)
	if spec.HeadCommit != "" {
		ext.Set("headCommit", strings.TrimSpace(spec.HeadCommit))
	}
	if spec.CapsuleSHA256 != "" {
		ext.Set("capsuleSha256", strings.ToLower(strings.TrimSpace(spec.CapsuleSHA256)))
	}
	if spec.GenesisShardID != "" {
		ext.Set("genesisShardId", strings.TrimSpace(spec.GenesisShardID))
	}
	if spec.BaseCommit != "" {
		ext.Set("baseCommit", strings.TrimSpace(spec.BaseCommit))
	}
	if spec.CapsuleChirpURL != "" {
		ext.Set("capsuleChirpUrl", strings.TrimSpace(spec.CapsuleChirpURL))
	}
	if spec.InlineVaultB64 != "" {
		ext.Set("inlineVaultB64", strings.TrimSpace(spec.InlineVaultB64))
	}
	if spec.SeqCount > 0 {
		ext.Set("seqCount", boxrec.Int(spec.SeqCount))
	}
	if len(spec.RelayHosts) > 0 {
		ext.Set("relayHosts", strings.Join(spec.RelayHosts, ","))
	}

	doc := &boxrec.Object{}
	doc.Set(boxrec.PlainBody, fmt.Sprintf("nektar device sync: %s (%s)", spec.Repo, shortHexPrefix(spec.HeadCommit, 12)))
	doc.Set(BboxDeviceSyncExt, ext)
	SetPlaintextRelaySecret(doc, spec.RelaySecretHex)
	canonPlain, err := boxrec.EncodePlaintext(doc)
	if err != nil {
		return nil, nil, zero, fmt.Errorf("bbox device_sync: encode plaintext: %w", err)
	}
	env, envCBOR, err := sealCanonicalBboxDoc(ctx, w, office, BboxDeviceSyncBox, selfBytes, selfBytes, canonPlain, created, expires)
	if err != nil {
		return nil, nil, zero, err
	}
	return env, envCBOR, sha256.Sum256(envCBOR), nil
}

// OpenNativeBboxDeviceSyncEnvelope strictly enforces `env.From == expectedSelfPubHex && env.To == expectedSelfPubHex`,
// verifies the BRC-169 signature, decrypts BRC-78 ciphertext, and parses `nektarDeviceSync`.
func OpenNativeBboxDeviceSyncEnvelope(
	ctx context.Context,
	w boxrec.Decrypter,
	expectedSelfPubHex string,
	env *boxrec.Envelope,
) (BboxDeviceSyncSpec, [32]byte, error) {
	var zero [32]byte
	if w == nil || env == nil {
		return BboxDeviceSyncSpec{}, zero, errors.New("bbox device_sync: decrypter wallet and envelope required")
	}
	_, selfBytes, err := core.ParseStrictCompressedPubKey(expectedSelfPubHex)
	if err != nil {
		return BboxDeviceSyncSpec{}, zero, fmt.Errorf("bbox device_sync: invalid self pubkey: %w", err)
	}
	if env.Box != BboxDeviceSyncBox {
		return BboxDeviceSyncSpec{}, zero, fmt.Errorf("bbox device_sync: unexpected box %q", env.Box)
	}
	if !bytes.Equal(env.To, selfBytes) {
		return BboxDeviceSyncSpec{}, zero, errors.New("bbox device_sync: recipient pubkey mismatch")
	}
	if !bytes.Equal(env.From, selfBytes) {
		return BboxDeviceSyncSpec{}, zero, ErrUnauthorizedDeviceSyncSender
	}
	envCBOR, err := env.Encode()
	if err != nil {
		return BboxDeviceSyncSpec{}, zero, fmt.Errorf("bbox device_sync: encode envelope: %w", err)
	}
	checked, err := boxrec.CheckContent(env)
	if err != nil {
		return BboxDeviceSyncSpec{}, zero, fmt.Errorf("bbox device_sync: check content: %w", err)
	}
	canonPlain, err := boxrec.Open(ctx, w, Originator, checked, env.From)
	if err != nil {
		return BboxDeviceSyncSpec{}, zero, fmt.Errorf("bbox device_sync: decrypt envelope: %w", err)
	}
	pt, err := boxrec.ParsePlaintext(canonPlain)
	if err != nil {
		return BboxDeviceSyncSpec{}, zero, fmt.Errorf("bbox device_sync: parse plaintext: %w", err)
	}
	spec, err := parseBboxDeviceSyncExtension(pt)
	if err != nil {
		return BboxDeviceSyncSpec{}, zero, err
	}
	return spec, sha256.Sum256(envCBOR), nil
}

func parseBboxDeviceSyncExtension(pt *boxrec.Plaintext) (BboxDeviceSyncSpec, error) {
	ext, ok := pt.Extension(BboxDeviceSyncExt)
	if !ok || ext == nil {
		return BboxDeviceSyncSpec{}, errors.New("bbox device_sync: missing nektarDeviceSync extension")
	}
	strField := func(k string) string {
		if v, exists := ext.Get(k); exists {
			if s, sOK := v.(string); sOK {
				return strings.TrimSpace(s)
			}
		}
		return ""
	}
	intField := func(k string) int {
		if v, exists := ext.Get(k); exists {
			if n, nOK := v.(boxrec.Int); nOK {
				return int(n)
			}
		}
		return 0
	}
	var relayHosts []string
	if rh := strField("relayHosts"); rh != "" {
		for _, h := range strings.Split(rh, ",") {
			if clean := strings.TrimSpace(h); clean != "" {
				relayHosts = append(relayHosts, clean)
			}
		}
	}
	spec := BboxDeviceSyncSpec{
		DeviceID:        strField("deviceId"),
		ProducerPub:     strings.ToLower(strField("producerPub")),
		BlogsStream:     strField("blogsStream"),
		Repo:            strField("repo"),
		GenesisShardID:  strField("genesisShardId"),
		Branch:          strField("branch"),
		BaseCommit:      strField("baseCommit"),
		HeadCommit:      strField("headCommit"),
		CapsuleSHA256:   strings.ToLower(strField("capsuleSha256")),
		CapsuleChirpURL: strField("capsuleChirpUrl"),
		InlineVaultB64:  strField("inlineVaultB64"),
		RelayHosts:      relayHosts,
		SeqCount:        intField("seqCount"),
	}
	if spec.Branch == "" {
		spec.Branch = "main"
	}
	if err := validateDeviceSyncSpec(spec); err != nil {
		return BboxDeviceSyncSpec{}, err
	}
	if sec, ok := ExtractPlaintextRelaySecret(pt); ok {
		spec.RelaySecretHex = hex.EncodeToString(sec[:])
	}
	return spec, nil
}

// OpenNativeBboxDeviceSync parses raw CBOR bytes and opens a same-owner `device_sync` envelope.
func OpenNativeBboxDeviceSync(
	ctx context.Context,
	w boxrec.Decrypter,
	expectedSelfPubHex string,
	envCBOR []byte,
) (BboxDeviceSyncSpec, *boxrec.Envelope, [32]byte, error) {
	var zero [32]byte
	env, err := boxrec.DecodeEnvelope(envCBOR)
	if err != nil {
		return BboxDeviceSyncSpec{}, nil, zero, fmt.Errorf("bbox device_sync: parse envelope: %w", err)
	}
	spec, commit, err := OpenNativeBboxDeviceSyncEnvelope(ctx, w, expectedSelfPubHex, env)
	if err != nil {
		return BboxDeviceSyncSpec{}, nil, zero, err
	}
	return spec, env, commit, nil
}

func shortHexPrefix(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return s[:n]
	}
	return s
}
