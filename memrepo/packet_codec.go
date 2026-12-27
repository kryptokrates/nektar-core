package memrepo

import (
	"bytes"
	"context"
	"errors"
	"io"

	"github.com/bsv-blockchain/go-sdk/transaction/chaintracker"
	"github.com/lightwebinc/bcommon/cbor"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/contracts"
	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/store"

	"github.com/kryptokrates/nektar-core/merkle"
)

const (
	// MaxPacketDecodedBytes bounds in-memory decoded packet payloads (256 MiB).
	MaxPacketDecodedBytes = 256 << 20
	// PacketBlobChunkSize is the maximum binary chunk size (1 MiB).
	PacketBlobChunkSize = 1 << 20
)

// PacketEnvelopeHeader is the authenticated plaintext header (AAD) of an encrypted MemoryPacket.
type PacketEnvelopeHeader struct {
	Version      uint64      `json:"version"`
	KDF          string      `json:"kdf"`
	Cipher       string      `json:"cipher"`
	Compression  string      `json:"compression"`
	Salt         []byte      `json:"salt"`       // 4-byte nonce salt for chunked AES-256-GCM
	WrappedDEK   []byte      `json:"wrappedDek"` // ephemeral 32-byte DEK wrapped via BRC-42 / ECDH
	RecipientPub string      `json:"recipientPub,omitempty"`
	Extra        []cbor.Pair `json:"-"` // preserved non-critical odd CBOR extension keys
}

// PacketTrailer is the final integrity record of a MemoryPacket authenticating completeness.
type PacketTrailer struct {
	StreamDigest []byte            `json:"streamDigest"` // 32B DSHA-256 of all preceding CBOR sequence item bytes
	RecordCounts map[uint64]uint64 `json:"recordCounts"`
	SignerPub    string            `json:"signerPub,omitempty"`
	Signature    []byte            `json:"signature,omitempty"` // low-S DER over DSHA256(TagMemoryPacket || signableCBOR)
	Extra        []cbor.Pair       `json:"-"`                   // preserved non-critical odd CBOR extension keys
}

// MemoryPacket is the single canonical transaction-style transfer object for Memory fragments ("nektar-memory-packet").
type MemoryPacket struct {
	Format            string                           `json:"format"`
	PacketID          string                           `json:"packetId,omitempty"`
	Network           string                           `json:"network,omitempty"`
	Repo              string                           `json:"repo"`
	Branch            string                           `json:"branch"`
	GenesisPub        string                           `json:"genesisPub,omitempty"`
	GenesisShardID    string                           `json:"genesisShardId,omitempty"`
	OwnerPub          string                           `json:"ownerPub"`
	BaseCommit        string                           `json:"baseCommit,omitempty"`
	HeadCommit        string                           `json:"headCommit,omitempty"`
	BaseAnchorN       int64                            `json:"baseAnchorN"`
	BaseAnchorTxID    string                           `json:"baseAnchorTxid,omitempty"`
	BaseStateQ        []byte                           `json:"baseStateQ,omitempty"`
	BasePhase         string                           `json:"basePhase,omitempty"`
	BaseMmrRoot       []byte                           `json:"baseMmrRoot,omitempty"`
	OwnerSync         bool                             `json:"ownerSync,omitempty"`
	SelfContained     bool                             `json:"selfContained,omitempty"`
	ExportedAt        int64                            `json:"exportedAt"`
	VaultRelease      *OwnerVaultRelease               `json:"vaultRelease,omitempty"`
	HeaderExtra       []cbor.Pair                      `json:"-"` // preserved non-critical odd Header extension keys
	Origins           []PacketOriginEntry              `json:"origins,omitempty"`
	Parents           []PacketParentRef                `json:"parents,omitempty"`
	Commits           []CommitObject                   `json:"commits"`
	Trees             map[string]TreeObject            `json:"trees"`
	Blobs             map[string]BlobObject            `json:"blobs"`
	ChirpManifest     map[string]string                `json:"chirpManifest,omitempty"`
	KeyCommitments    map[string]string                `json:"keyCommitments,omitempty"`
	Transitions       []core.TransitionRecord          `json:"transitions,omitempty"`
	Anchors           []store.BatchAnchor              `json:"anchors,omitempty"`
	AnchorConsistency *merkle.MMRConsistencyProof      `json:"anchorConsistency,omitempty"`
	Fragments         []store.FragmentRecord           `json:"fragments,omitempty"`
	BatchProofs       map[int64]*SubsetDisclosureProof `json:"batchProofs,omitempty"`
	Trailer           *PacketTrailer                  `json:"trailer,omitempty"`
}

// PacketEncodeOpts configures canonical MemoryPacket encoding (self-contained blobs, trailer signing, outer AEAD).
type PacketEncodeOpts struct {
	// Objects resolves volumetric CHIRP blobs when SelfContained is true.
	Objects bstack.ObjectStore
	// SelfContained streams volumetric (>64 KiB) plaintext blobs inline as <=1 MiB TypeBlobChunk records.
	SelfContained bool
	// SignerPub + SignDigest optionally sign the final PacketTrailer for exporter authentication.
	SignerPub  string
	SignDigest func(digest []byte) ([]byte, error)
	// WrapDEK optionally enables mode 0x01 outer BRC-42/ECDH AEAD encryption over the entire zstd CBOR stream.
	WrapDEK      func(dek []byte) (wrappedDEK []byte, recipientPub string, err error)
	RecipientPub string
}

// PreverifiedAnchorHint carries a single anchor's already-verified SPV state + exact BEEF SHA-256
// from an immediately preceding contracts.VerifyFragmentWithMemo call in the same deal.
type PreverifiedAnchorHint struct {
	TxID        string
	BeefSHA256  [32]byte
	State       *contracts.AnchorState
	Settled     bool
	BlockHeight uint32
}

// PacketVerifyOpts configures streaming/offline MemoryPacket verification.
type PacketVerifyOpts struct {
	Objects              bstack.ObjectStore
	Tracker              chaintracker.ChainTracker
	MemoryMode           bool
	AllowMissingExternal bool               // false = fail closed on missing external CHIRP blobs
	RequireSignedTrailer bool               // true = reject capsules without a verified exporter Trailer signature
	LocalBaseAnchor      *store.BatchAnchor // receiver's verified anchor at BaseAnchorN for incremental deltas
	// PreverifiedAnchor avoids duplicate guard.ParseBEEF + NektarAnchor decode + BUMP verification
	// when the exact same anchor BEEF bytes were already verified in the same deal.
	PreverifiedAnchor *PreverifiedAnchorHint
	// UnwrapDEK decrypts the ephemeral 32-byte DEK when reading an encrypted MemoryPacket envelope.
	UnwrapDEK func(hdr PacketEnvelopeHeader) (dek []byte, err error)
	// AllowLegacyUnsignedParentEdges permits historical pre-Metanet fixtures without Sig(P_parent).
	// Default false fails closed (RC2) on unsigned authoritative "supersedes" or "refines" edges.
	AllowLegacyUnsignedParentEdges bool
}

// PacketVerifyReport summarizes offline cryptographic, Automaton, and BSV SPV verification of a MemoryPacket.
type PacketVerifyReport struct {
	OK                   bool            `json:"ok"`
	Repo                 string          `json:"repo"`
	Branch               string          `json:"branch"`
	HeadCommit           string          `json:"headCommit"`
	CommitsVerified      int             `json:"commitsVerified"`
	TreesVerified        int             `json:"treesVerified"`
	BlobsVerified        int             `json:"blobsVerified"`
	BlobsRedacted        int             `json:"blobsRedacted,omitempty"`
	BlobsMissingExternal int             `json:"blobsMissingExternal,omitempty"`
	EdgesVerified        int             `json:"edgesVerified,omitempty"`
	TransitionsVerified  int             `json:"transitionsVerified,omitempty"`
	HeadPhase            string          `json:"headPhase,omitempty"`
	Accepting            bool            `json:"accepting,omitempty"`
	TransitionMerkleRoot string          `json:"transitionMerkleRoot,omitempty"`
	AnchorsVerified      int             `json:"anchorsVerified"`
	SettledAnchors       int             `json:"settledAnchors"`
	TrailerVerified      bool            `json:"trailerVerified"`
	TrailerSignerPub     string          `json:"trailerSignerPub,omitempty"`
	EncryptedEnvelope    bool            `json:"encryptedEnvelope,omitempty"`
	SettledByN           map[int64]bool  `json:"-"`
	BlockHeightByN       map[int64]int64 `json:"-"`
	GenesisShardID       string          `json:"genesisShardId,omitempty"`
	Reason               string          `json:"reason,omitempty"`
}

// IsMemoryPacketBytes reports whether raw is a canonical MemoryPacket (plaintext or encrypted envelope).
func IsMemoryPacketBytes(raw []byte) bool {
	return isJSONBundleBytes(raw)
}

// EncodeMemoryPacket serializes cap as a canonical MemoryPacket ("nektar-memory-packet").
func EncodeMemoryPacket(cap *MemoryPacket) ([]byte, error) {
	return EncodeMemoryPacketWithOpts(cap, PacketEncodeOpts{})
}

// EncodeMemoryPacketWithOpts serializes cap as a canonical MemoryPacket with optional
// self-contained blob embedding, signed completeness trailer, and outer BRC-42/ECDH AEAD envelope.
func EncodeMemoryPacketWithOpts(cap *MemoryPacket, opts PacketEncodeOpts) ([]byte, error) {
	if cap == nil {
		return nil, errors.New("memrepo: nil capsule")
	}
	var buf bytes.Buffer
	if err := WriteMemoryPacket(&buf, cap, opts); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// DecodeMemoryPacket strictly decodes a plaintext MemoryPacket and verifies its integrity trailer.
func DecodeMemoryPacket(raw []byte) (*MemoryPacket, error) {
	return DecodeMemoryPacketWithOpts(raw, PacketVerifyOpts{})
}

// DecodeMemoryPacketWithOpts decodes a plaintext or outer-AEAD encrypted MemoryPacket and verifies its integrity trailer.
func DecodeMemoryPacketWithOpts(raw []byte, opts PacketVerifyOpts) (*MemoryPacket, error) {
	return ReadMemoryPacket(bytes.NewReader(raw), opts)
}

// VerifyMemoryPacket verifies every cryptographic commitment in cap offline (convenience wrapper over VerifyMemoryPacketWithOpts).
func VerifyMemoryPacket(
	ctx context.Context,
	cap *MemoryPacket,
	objects bstack.ObjectStore,
	tracker chaintracker.ChainTracker,
	memoryMode bool,
) (*PacketVerifyReport, error) {
	return VerifyMemoryPacketWithOpts(ctx, cap, PacketVerifyOpts{
		Objects:    objects,
		Tracker:    tracker,
		MemoryMode: memoryMode,
	})
}

// VerifyMemoryPacketWithOpts verifies every cryptographic commitment in cap offline:
// blob hashes & streamed/CHIRP contents (fail-closed on missing blobs unless AllowMissingExternal),
// redacted hash-preserving stubs, trees & JevGraph sidecars, signed commits & DAG lineage,
// Merkle Automaton TransitionRecord replay, contiguous/checkpointed NektarAnchor Rúnar UTXO SPV + MMR,
// and fragment/SubsetDisclosureProof batch roots.
func VerifyMemoryPacketWithOpts(
	ctx context.Context,
	cap *MemoryPacket,
	opts PacketVerifyOpts,
) (*PacketVerifyReport, error) {
	if cap == nil {
		return nil, errors.New("memrepo: nil capsule")
	}
	rep := &PacketVerifyReport{
		OK:             true,
		Repo:           cap.Repo,
		Branch:         cap.Branch,
		HeadCommit:     cap.HeadCommit,
		GenesisShardID: cap.GenesisShardID,
		SettledByN:     make(map[int64]bool),
		BlockHeightByN: make(map[int64]int64),
	}
	if cap.Trailer != nil {
		if err := verifyTrailerSignature(cap.Trailer, opts.RequireSignedTrailer); err != nil {
			rep.OK = false
			rep.Reason = err.Error()
			return rep, nil //nolint:nilerr // verification failure is reported via PacketVerifyReport
		}
		rep.TrailerVerified = len(cap.Trailer.StreamDigest) == 32
		rep.TrailerSignerPub = cap.Trailer.SignerPub
	} else if opts.RequireSignedTrailer {
		rep.OK = false
		rep.Reason = "capsule missing required signed trailer"
		return rep, nil
	}

	if !verifyPacketObjects(cap, opts, rep) {
		return rep, nil
	}
	for _, orig := range cap.Origins {
		if err := VerifyTransferHopChain(orig, "", false); err != nil {
			rep.OK = false
			rep.Reason = err.Error()
			return rep, nil //nolint:nilerr // verification failure is reported via PacketVerifyReport
		}
	}
	if !verifyPacketMetanetEdges(cap, opts, rep) {
		return rep, nil
	}
	if !verifyPacketTransitions(cap, rep) {
		return rep, nil
	}
	if err := verifyPacketAnchors(ctx, cap, opts, rep); err != nil || !rep.OK {
		return rep, err
	}
	verifyPacketFragmentsAndBatches(cap, rep)
	return rep, nil
}

// VerifyMemoryPacketStream decodes and verifies a standard JSON shard bundle directly from an io.Reader stream.
func VerifyMemoryPacketStream(ctx context.Context, r io.Reader, opts PacketVerifyOpts) (*MemoryPacket, *PacketVerifyReport, error) {
	cap, encrypted, err := readMemoryPacketInternal(r, opts)
	if err != nil {
		return nil, nil, err
	}
	rep, err := VerifyMemoryPacketWithOpts(ctx, cap, opts)
	if rep != nil {
		rep.EncryptedEnvelope = encrypted
		if cap.Trailer != nil {
			rep.TrailerVerified = true
		}
	}
	return cap, rep, err
}
