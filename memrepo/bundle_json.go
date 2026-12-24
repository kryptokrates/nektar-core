package memrepo

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	crand "crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/core"
)

var tagBundleJSONV2 = []byte("nektar:bundle-json:v2")

type encryptedJSONBundle struct {
	Format       string `json:"format"`
	KDF          string `json:"kdf"`
	Cipher       string `json:"cipher"`
	Salt         []byte `json:"salt"`
	WrappedDEK   []byte `json:"wrappedDek"`
	RecipientPub string `json:"recipientPub,omitempty"`
	Ciphertext   []byte `json:"ciphertext"`
}

func isJSONBundleBytes(raw []byte) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) < 2 || trimmed[0] != '{' {
		return false
	}
	var peek struct {
		Format string `json:"format"`
	}
	if json.Unmarshal(trimmed, &peek) != nil {
		return false
	}
	return peek.Format == CapsuleFormatVersion || peek.Format == CapsuleEncryptedFormat
}

// WriteMemoryPacket writes cap as a canonical "nektar-memory-packet" (or encrypted envelope).
func WriteMemoryPacket(w io.Writer, cap *MemoryCapsule, opts CapsuleEncodeOpts) error {
	return WriteSpaceArchive(w, cap, opts)
}

// WriteSpaceArchive writes cap as the canonical transaction-style "nektar-memory-packet" JSON document
// (or AES-256-GCM BRC-42/ECDH envelope "nektar-memory-packet-encrypted" when WrapDEK is set).
func WriteSpaceArchive(w io.Writer, cap *MemoryCapsule, opts CapsuleEncodeOpts) error {
	if cap == nil {
		return errors.New("memrepo: nil memory packet")
	}
	cp := *cap
	cp.Format = MemoryPacketFormat
	if cp.Branch == "" {
		cp.Branch = DefaultBranch
	}
	cp.SelfContained = opts.SelfContained || cp.SelfContained
	if opts.SelfContained && opts.Objects != nil && len(cp.Blobs) > 0 {
		blobs := make(map[string]BlobObject, len(cp.Blobs))
		for k, b := range cp.Blobs {
			if !b.Redacted && len(b.Inline) == 0 && b.ChirpURL != "" {
				if resolved, rErr := bstack.ResolveChirp(opts.Objects, b.ChirpURL); rErr == nil {
					b.Inline = resolved
				}
			}
			blobs[k] = b
		}
		cp.Blobs = blobs
	}
	wire := wireFromCapsule(&cp)
	digest, err := ComputePacketID(&wire)
	if err != nil {
		return fmt.Errorf("memrepo: memory packet id: %w", err)
	}
	wire.Header.PacketID = hex.EncodeToString(digest)
	cp.PacketID = wire.Header.PacketID
	cap.PacketID = wire.Header.PacketID
	if opts.SignDigest != nil && strings.TrimSpace(opts.SignerPub) != "" {
		sig, sErr := opts.SignDigest(digest)
		if sErr != nil {
			return fmt.Errorf("memrepo: sign memory packet: %w", sErr)
		}
		wire.Trailer = &CapsuleTrailer{
			StreamDigest: digest,
			SignerPub:    strings.TrimSpace(opts.SignerPub),
			Signature:    sig,
		}
		cap.Trailer = wire.Trailer
	} else {
		wire.Trailer = &CapsuleTrailer{StreamDigest: digest}
		cap.Trailer = wire.Trailer
	}
	plainJSON, err := json.Marshal(wire)
	if err != nil {
		return fmt.Errorf("memrepo: marshal memory packet JSON: %w", err)
	}
	if opts.WrapDEK == nil {
		_, err = w.Write(plainJSON)
		return err
	}
	dek := make([]byte, 32)
	if _, err := io.ReadFull(crand.Reader, dek); err != nil {
		return fmt.Errorf("memrepo: generate DEK: %w", err)
	}
	defer clear(dek)
	var nonce [12]byte
	if _, err := io.ReadFull(crand.Reader, nonce[:]); err != nil {
		return fmt.Errorf("memrepo: generate nonce: %w", err)
	}
	wrapped, recipPub, err := opts.WrapDEK(dek)
	if err != nil {
		return fmt.Errorf("memrepo: wrap DEK: %w", err)
	}
	if recipPub == "" {
		recipPub = opts.RecipientPub
	}
	blk, err := aes.NewCipher(dek)
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return err
	}
	ct := gcm.Seal(nil, nonce[:], plainJSON, []byte(CapsuleEncryptedFormat))
	env := encryptedJSONBundle{
		Format:       CapsuleEncryptedFormat,
		KDF:          "BRC-42-ECDH",
		Cipher:       "AES-256-GCM",
		Salt:         nonce[:],
		WrappedDEK:   wrapped,
		RecipientPub: recipPub,
		Ciphertext:   ct,
	}
	envJSON, err := json.Marshal(env)
	if err != nil {
		return err
	}
	_, err = w.Write(envJSON)
	return err
}

// WriteCapsuleStream writes cap as a canonical "nektar-memory-packet" (RFC 8259 JSON).
func WriteCapsuleStream(w io.Writer, cap *MemoryCapsule, opts CapsuleEncodeOpts) error {
	return WriteSpaceArchive(w, cap, opts)
}

func decodeEncryptedJSONBundle(trimmed []byte, opts CapsuleVerifyOpts) (*MemoryCapsule, bool, error) {
	if opts.UnwrapDEK == nil {
		return nil, true, errors.New("memrepo: encrypted bundle requires UnwrapDEK")
	}
	var env encryptedJSONBundle
	if err := json.Unmarshal(trimmed, &env); err != nil {
		return nil, true, fmt.Errorf("memrepo: parse encrypted JSON bundle: %w", err)
	}
	if len(env.Salt) != 12 {
		return nil, true, errors.New("memrepo: invalid AES-GCM nonce length")
	}
	dek, err := opts.UnwrapDEK(CapsuleEnvelopeHeader{
		Version:      2,
		KDF:          env.KDF,
		Cipher:       env.Cipher,
		Compression:  "none",
		Salt:         env.Salt,
		WrappedDEK:   env.WrappedDEK,
		RecipientPub: env.RecipientPub,
	})
	if err != nil || len(dek) != 32 {
		return nil, true, fmt.Errorf("memrepo: unwrap DEK failed: %w", err)
	}
	defer clear(dek)
	blk, err := aes.NewCipher(dek)
	if err != nil {
		return nil, true, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, true, err
	}
	plain, err := gcm.Open(nil, env.Salt, env.Ciphertext, []byte(CapsuleEncryptedFormat))
	if err != nil {
		return nil, true, fmt.Errorf("memrepo: decrypt JSON bundle failed: %w", err)
	}
	return decodeJSONBundleBytes(plain, opts, true)
}

func decodeJSONBundleBytes(raw []byte, opts CapsuleVerifyOpts, encrypted bool) (*MemoryCapsule, bool, error) {
	trimmed := bytes.TrimSpace(raw)
	var peek struct {
		Format string `json:"format"`
	}
	if err := json.Unmarshal(trimmed, &peek); err != nil {
		return nil, encrypted, fmt.Errorf("memrepo: invalid JSON bundle: %w", err)
	}
	if peek.Format == MemoryPacketEncryptedFormat {
		return decodeEncryptedJSONBundle(trimmed, opts)
	}
	if peek.Format != MemoryPacketFormat {
		return nil, encrypted, fmt.Errorf("memrepo: unsupported transfer format %q (expected %q)", peek.Format, MemoryPacketFormat)
	}
	var wire MemoryPacketWire
	if err := json.Unmarshal(trimmed, &wire); err != nil {
		return nil, encrypted, fmt.Errorf("memrepo: decode memory packet JSON: %w", err)
	}
	gotDigest, err := ComputePacketID(&wire)
	if err != nil {
		return nil, encrypted, err
	}
	gotHex := hex.EncodeToString(gotDigest)
	if wire.Header.PacketID != "" && !strings.EqualFold(wire.Header.PacketID, gotHex) {
		return nil, encrypted, errors.New("memrepo: memory packet id mismatch (tampered packet)")
	}
	wire.Header.PacketID = gotHex
	capObj := capsuleFromWire(wire)
	if capObj.Trailer == nil {
		capObj.Trailer = &CapsuleTrailer{StreamDigest: gotDigest}
	} else if len(capObj.Trailer.StreamDigest) == 32 && !bytes.Equal(capObj.Trailer.StreamDigest, gotDigest) {
		return nil, encrypted, errors.New("memrepo: memory packet digest mismatch (tampered JSON)")
	}
	if err := verifyTrailerSignature(capObj.Trailer, opts.RequireSignedTrailer); err != nil {
		return nil, encrypted, err
	}
	return capObj, encrypted, nil
}

func readCapsuleStreamInternal(r io.Reader, opts CapsuleVerifyOpts) (*MemoryCapsule, bool, error) {
	raw, err := io.ReadAll(io.LimitReader(r, MaxCapsuleDecodedBytes+1))
	if err != nil {
		return nil, false, err
	}
	if len(raw) > MaxCapsuleDecodedBytes {
		return nil, false, errors.New("memrepo: JSON bundle exceeds size cap")
	}
	return decodeJSONBundleBytes(raw, opts, false)
}

// ReadSpaceArchive decodes a standard JSON shard bundle (or encrypted JSON envelope) from r.
func ReadSpaceArchive(r io.Reader, opts CapsuleVerifyOpts) (*MemoryCapsule, error) {
	capObj, _, err := readCapsuleStreamInternal(r, opts)
	return capObj, err
}

// ReadCapsuleStream decodes a standard JSON shard bundle from r.
func ReadCapsuleStream(r io.Reader, opts CapsuleVerifyOpts) (*MemoryCapsule, error) {
	return ReadSpaceArchive(r, opts)
}

func verifyTrailerSignature(tr *CapsuleTrailer, required bool) error {
	if tr == nil || len(tr.StreamDigest) != 32 {
		return errors.New("memrepo: bundle missing verified digest")
	}
	if len(tr.Signature) == 0 {
		if required {
			return errors.New("memrepo: bundle missing required exporter signature")
		}
		return nil
	}
	if strings.TrimSpace(tr.SignerPub) == "" {
		return errors.New("memrepo: bundle signature missing signerPub")
	}
	if err := core.FastVerifyStrictHex(strings.ToLower(strings.TrimSpace(tr.SignerPub)), hex.EncodeToString(tr.Signature), tr.StreamDigest); err != nil {
		return fmt.Errorf("memrepo: invalid bundle signature: %w", err)
	}
	return nil
}
