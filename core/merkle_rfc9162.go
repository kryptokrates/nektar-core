package core

import (
	"crypto"
	_ "crypto/sha256" // ensure crypto.SHA256 is registered
	_ "crypto/sha512" // ensure crypto.SHA384 and crypto.SHA512 are registered for RFC 9162 hash agility
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/transparency-dev/merkle"
	"github.com/transparency-dev/merkle/compact"
	"github.com/transparency-dev/merkle/proof"
	"github.com/transparency-dev/merkle/rfc6962"
)

// RFC9162HashAlg identifies the negotiated hash algorithm for an RFC 9162 (CT v2.0) Merkle log.
type RFC9162HashAlg string

const (
	RFC9162SHA256 RFC9162HashAlg = "sha256"
	RFC9162SHA384 RFC9162HashAlg = "sha384"
	RFC9162SHA512 RFC9162HashAlg = "sha512"
)

// NormalizeRFC9162HashAlg returns the canonical lowercase algorithm name (defaulting empty to sha256).
func NormalizeRFC9162HashAlg(alg RFC9162HashAlg) RFC9162HashAlg {
	clean := RFC9162HashAlg(strings.ToLower(strings.TrimSpace(string(alg))))
	if clean == "" {
		return RFC9162SHA256
	}
	return clean
}

// HasherForRFC9162 resolves the domain-separated (0x00 leaf / 0x01 node) LogHasher and digest byte size for alg.
func HasherForRFC9162(alg RFC9162HashAlg) (merkle.LogHasher, int, error) {
	switch NormalizeRFC9162HashAlg(alg) {
	case RFC9162SHA256:
		return rfc6962.DefaultHasher, 32, nil
	case RFC9162SHA384:
		return rfc6962.New(crypto.SHA384), 48, nil
	case RFC9162SHA512:
		return rfc6962.New(crypto.SHA512), 64, nil
	default:
		return nil, 0, fmt.Errorf("rfc9162: unsupported hash algorithm %q", alg)
	}
}

// RFC9162InclusionProof proves that LeafHashHex at Index is included in an RFC 9162 §2.1.3 Merkle tree
// of Size with RootHex under HashAlg. Domain separation (0x00 leaf, 0x01 interior) prevents CVE-2012-2459.
type RFC9162InclusionProof struct {
	HashAlg     RFC9162HashAlg `json:"hashAlg,omitempty"`
	Index       uint64         `json:"index"`
	Size        uint64         `json:"size"`
	LeafHashHex string         `json:"leafHashHex"`
	RootHex     string         `json:"rootHex"`
	HashesHex   []string       `json:"hashesHex"`
}

// RFC9162ConsistencyBundle proves append-only log evolution from prefix tree FromSize (FromRoot)
// to extended tree ToSize (ToRoot) per RFC 9162 §2.1.4.
type RFC9162ConsistencyBundle struct {
	HashAlg   RFC9162HashAlg `json:"hashAlg,omitempty"`
	FromSize  uint64         `json:"fromSize"`
	ToSize    uint64         `json:"toSize"`
	FromRoot  string         `json:"fromRoot"`
	ToRoot    string         `json:"toRoot"`
	HashesHex []string       `json:"hashesHex"`
}

// RFC9162Checkpoint is a signed transparency-log tree head (RFC 9162 §4 / C2SP tlog-checkpoint / Merklon pattern).
// Decouples LogID from a single public key hash so §19 key rotation preserves stable log identity,
// and optionally binds an external BSV NektarAnchor transaction ID.
type RFC9162Checkpoint struct {
	LogID        string         `json:"logId"`
	HashAlg      RFC9162HashAlg `json:"hashAlg"`
	TreeSize     uint64         `json:"treeSize"`
	RootHex      string         `json:"rootHex"`
	Timestamp    int64          `json:"timestamp"`
	AnchorTxID   string         `json:"anchorTxid,omitempty"`
	SignerPub    string         `json:"signerPub"`
	SignerEpoch  uint64         `json:"signerEpoch,omitempty"`
	SignatureHex string         `json:"signatureHex"`
}

// FormatCheckpointBody renders the standard 3-line C2SP tlog-checkpoint body (<origin>\n<size>\n<base64(root)>\n).
func (cp RFC9162Checkpoint) FormatCheckpointBody() (string, error) {
	origin := strings.TrimSpace(cp.LogID)
	if origin == "" || strings.ContainsAny(origin, "\r\n") {
		return "", errors.New("rfc9162: invalid checkpoint logId")
	}
	_, wantLen, err := HasherForRFC9162(cp.HashAlg)
	if err != nil {
		return "", err
	}
	rootB, err := hex.DecodeString(strings.TrimSpace(cp.RootHex))
	if err != nil || len(rootB) != wantLen {
		return "", fmt.Errorf("rfc9162: checkpoint rootHex must be %d-byte hex", wantLen)
	}
	return fmt.Sprintf("%s\n%d\n%s\n", origin, cp.TreeSize, base64.StdEncoding.EncodeToString(rootB)), nil
}

// RFC9162CheckpointDigest computes the canonical domain-separated 32-byte digest signed in an RFC9162Checkpoint.
func RFC9162CheckpointDigest(cp RFC9162Checkpoint) ([]byte, error) {
	if cp.Timestamp <= 0 {
		return nil, errors.New("rfc9162: checkpoint timestamp must be > 0")
	}
	body, err := cp.FormatCheckpointBody()
	if err != nil {
		return nil, err
	}
	alg := NormalizeRFC9162HashAlg(cp.HashAlg)
	return DSHA256(Concat(
		TagRFC9162Checkpoint,
		Field([]byte(alg)),
		Field([]byte(body)),
		U64LE(uint64(cp.Timestamp)),
		U64LE(cp.SignerEpoch),
		Field([]byte(strings.TrimSpace(cp.AnchorTxID))),
	)), nil
}

// SignRFC9162Checkpoint signs a pre-populated RFC9162Checkpoint using signDigest (keeping raw private keys inside custody).
func SignRFC9162Checkpoint(
	cp RFC9162Checkpoint,
	signDigest func(digest []byte) ([]byte, error),
) (*RFC9162Checkpoint, error) {
	if signDigest == nil {
		return nil, errors.New("rfc9162: nil checkpoint signer")
	}
	if _, _, err := ParseStrictCompressedPubKey(strings.TrimSpace(cp.SignerPub)); err != nil {
		return nil, fmt.Errorf("rfc9162: invalid checkpoint signerPub: %w", err)
	}
	cp.LogID = strings.TrimSpace(cp.LogID)
	cp.HashAlg = NormalizeRFC9162HashAlg(cp.HashAlg)
	cp.RootHex = strings.ToLower(strings.TrimSpace(cp.RootHex))
	cp.SignerPub = strings.ToLower(strings.TrimSpace(cp.SignerPub))
	cp.SignatureHex = ""
	digest, err := RFC9162CheckpointDigest(cp)
	if err != nil {
		return nil, err
	}
	sig, err := signDigest(digest)
	if err != nil || len(sig) == 0 {
		return nil, fmt.Errorf("rfc9162: sign checkpoint: %w", err)
	}
	cp.SignatureHex = hex.EncodeToString(sig)
	if err := VerifyRFC9162Checkpoint(cp); err != nil {
		return nil, err
	}
	return &cp, nil
}

// VerifyRFC9162Checkpoint verifies the structural validity and strict low-S ECDSA signature of cp.
func VerifyRFC9162Checkpoint(cp RFC9162Checkpoint) error {
	digest, err := RFC9162CheckpointDigest(cp)
	if err != nil {
		return err
	}
	sigBytes, err := hex.DecodeString(strings.TrimSpace(cp.SignatureHex))
	if err != nil || len(sigBytes) == 0 {
		return errors.New("rfc9162: invalid checkpoint signatureHex")
	}
	pubHex := strings.ToLower(strings.TrimSpace(cp.SignerPub))
	if err := FastVerifyStrictBytes(pubHex, sigBytes, digest); err != nil {
		return fmt.Errorf("rfc9162: checkpoint signature verification failed: %w", err)
	}
	return nil
}

// SuperBatchEntry commits one shard's batch Merkle root inside a cross-shard Super-Merkle batch (§4 / App C).
type SuperBatchEntry struct {
	Shard   string `json:"shard"`
	BatchN  int64  `json:"batchN"`
	RootHex string `json:"rootHex"`
}

// SuperMerkleBatch holds a canonically sorted cross-shard RFC 9162 Super-Merkle root and per-shard inclusion proofs.
type SuperMerkleBatch struct {
	HashAlg      RFC9162HashAlg                   `json:"hashAlg"`
	SuperRootHex string                           `json:"superRootHex"`
	Entries      []SuperBatchEntry                `json:"entries"`
	Proofs       map[string]RFC9162InclusionProof `json:"proofs"`
}

// RFC9162Tree is an append-only, hash-agile RFC 9162 §2.1 Merkle log tree backed by compact ranges.
type RFC9162Tree struct {
	alg        RFC9162HashAlg
	hasher     merkle.LogHasher
	digestSize int
	rf         compact.RangeFactory
	rng        *compact.Range
	leafHashes [][]byte
	nodes      map[compact.NodeID][]byte
}

// HashRFC9162Leaf computes HASH(0x00 || entry) under SHA-256 per RFC 9162 §2.1.1.
func HashRFC9162Leaf(entry []byte) []byte {
	return rfc6962.DefaultHasher.HashLeaf(entry)
}

// HashRFC9162LeafWithAlg computes HASH(0x00 || entry) under the negotiated RFC 9162 hash algorithm.
func HashRFC9162LeafWithAlg(alg RFC9162HashAlg, entry []byte) ([]byte, error) {
	h, _, err := HasherForRFC9162(alg)
	if err != nil {
		return nil, err
	}
	return h.HashLeaf(entry), nil
}

// NewRFC9162Tree creates an empty incremental RFC 9162 compact-range Merkle tree for alg.
func NewRFC9162Tree(alg RFC9162HashAlg) (*RFC9162Tree, error) {
	norm := NormalizeRFC9162HashAlg(alg)
	hasher, sz, err := HasherForRFC9162(norm)
	if err != nil {
		return nil, err
	}
	rf := compact.RangeFactory{Hash: hasher.HashChildren}
	return &RFC9162Tree{
		alg:        norm,
		hasher:     hasher,
		digestSize: sz,
		rf:         rf,
		rng:        rf.NewEmptyRange(0),
		nodes:      make(map[compact.NodeID][]byte),
	}, nil
}

// Append hashes entry with the 0x00 leaf prefix and appends it incrementally in O(log N) via compact.Range.
func (t *RFC9162Tree) Append(entry []byte) (uint64, error) {
	if t == nil {
		return 0, errors.New("rfc9162: nil tree")
	}
	idx := uint64(len(t.leafHashes))
	lh := t.hasher.HashLeaf(entry)
	t.leafHashes = append(t.leafHashes, lh)
	t.nodes[compact.NewNodeID(0, idx)] = append([]byte(nil), lh...)
	if err := t.rng.Append(lh, func(id compact.NodeID, h []byte) {
		t.nodes[id] = append([]byte(nil), h...)
	}); err != nil {
		return 0, fmt.Errorf("rfc9162: append leaf %d: %w", idx, err)
	}
	return idx, nil
}

// BuildRFC9162TreeWithAlg constructs a domain-separated RFC 9162 Merkle tree using alg.
func BuildRFC9162TreeWithAlg(alg RFC9162HashAlg, entries [][]byte) (*RFC9162Tree, error) {
	tr, err := NewRFC9162Tree(alg)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if _, err := tr.Append(entry); err != nil {
			return nil, err
		}
	}
	return tr, nil
}

// BuildRFC9162Tree constructs a domain-separated RFC 9162 SHA-256 Merkle tree over raw entry payloads.
func BuildRFC9162Tree(entries [][]byte) (*RFC9162Tree, error) {
	return BuildRFC9162TreeWithAlg(RFC9162SHA256, entries)
}

// HashAlg returns the tree's configured RFC 9162 hash algorithm.
func (t *RFC9162Tree) HashAlg() RFC9162HashAlg {
	if t == nil || t.alg == "" {
		return RFC9162SHA256
	}
	return t.alg
}

// Size returns the number of leaves in the RFC 9162 tree.
func (t *RFC9162Tree) Size() uint64 {
	if t == nil {
		return 0
	}
	return uint64(len(t.leafHashes))
}

// Root returns the current RFC 9162 Merkle Tree Head (MTH) root digest.
func (t *RFC9162Tree) Root() []byte {
	if t == nil {
		return rfc6962.DefaultHasher.EmptyRoot()
	}
	if len(t.leafHashes) == 0 {
		return t.hasher.EmptyRoot()
	}
	root, err := t.rng.GetRootHash(nil)
	if err != nil {
		return t.hasher.EmptyRoot()
	}
	return append([]byte(nil), root...)
}

// RootHex returns the lowercase hex-encoded RFC 9162 root digest.
func (t *RFC9162Tree) RootHex() string {
	return hex.EncodeToString(t.Root())
}

// Checkpoint signs an RFC9162Checkpoint for the tree's current head state.
func (t *RFC9162Tree) Checkpoint(
	logID string,
	timestamp int64,
	signerPubHex string,
	signerEpoch uint64,
	signDigest func(digest []byte) ([]byte, error),
) (*RFC9162Checkpoint, error) {
	if t == nil {
		return nil, errors.New("rfc9162: nil tree")
	}
	return SignRFC9162Checkpoint(RFC9162Checkpoint{
		LogID:       logID,
		HashAlg:     t.HashAlg(),
		TreeSize:    t.Size(),
		RootHex:     t.RootHex(),
		Timestamp:   timestamp,
		SignerPub:   signerPubHex,
		SignerEpoch: signerEpoch,
	}, signDigest)
}

func (t *RFC9162Tree) prefixRoot(prefixSize uint64) ([]byte, error) {
	if t == nil || prefixSize > uint64(len(t.leafHashes)) {
		return nil, ErrIndexOutRange
	}
	if prefixSize == 0 {
		return t.hasher.EmptyRoot(), nil
	}
	if prefixSize == uint64(len(t.leafHashes)) {
		return t.Root(), nil
	}
	rng := t.rf.NewEmptyRange(0)
	for i := range prefixSize {
		if err := rng.Append(t.leafHashes[i], nil); err != nil {
			return nil, err
		}
	}
	return rng.GetRootHash(nil)
}

func (t *RFC9162Tree) collectProofHashes(plan proof.Nodes) ([]string, error) {
	raw := make([][]byte, len(plan.IDs))
	for i, id := range plan.IDs {
		h, ok := t.nodes[id]
		if !ok {
			return nil, fmt.Errorf("rfc9162: missing compact node level=%d index=%d", id.Level, id.Index)
		}
		raw[i] = append([]byte(nil), h...)
	}
	rehashed, err := plan.Rehash(raw, t.hasher.HashChildren)
	if err != nil {
		return nil, err
	}
	out := make([]string, len(rehashed))
	for i, h := range rehashed {
		out[i] = hex.EncodeToString(h)
	}
	return out, nil
}

// ProveInclusion constructs a domain-separated RFC 9162 §2.1.3 inclusion proof for leaf at index.
func (t *RFC9162Tree) ProveInclusion(index uint64) (*RFC9162InclusionProof, error) {
	if t == nil || index >= uint64(len(t.leafHashes)) {
		return nil, ErrIndexOutRange
	}
	size := uint64(len(t.leafHashes))
	plan, err := proof.Inclusion(index, size)
	if err != nil {
		return nil, err
	}
	hashesHex, err := t.collectProofHashes(plan)
	if err != nil {
		return nil, err
	}
	return &RFC9162InclusionProof{
		HashAlg:     t.HashAlg(),
		Index:       index,
		Size:        size,
		LeafHashHex: hex.EncodeToString(t.leafHashes[index]),
		RootHex:     t.RootHex(),
		HashesHex:   hashesHex,
	}, nil
}

// VerifyRFC9162Inclusion verifies an RFC9162InclusionProof against its committed RootHex and HashAlg.
func VerifyRFC9162Inclusion(p *RFC9162InclusionProof) error {
	if p == nil {
		return ErrInvalidProof
	}
	if len(p.HashesHex) > MaxMerkleProofDepth {
		return ErrProofDepthExceed
	}
	hasher, wantLen, err := HasherForRFC9162(p.HashAlg)
	if err != nil {
		return err
	}
	leafHash, err := hex.DecodeString(strings.TrimSpace(p.LeafHashHex))
	if err != nil || len(leafHash) != wantLen {
		return ErrInvalidProof
	}
	root, err := hex.DecodeString(strings.TrimSpace(p.RootHex))
	if err != nil || len(root) != wantLen {
		return ErrInvalidProof
	}
	hashes := make([][]byte, len(p.HashesHex))
	for i, hx := range p.HashesHex {
		b, dErr := hex.DecodeString(strings.TrimSpace(hx))
		if dErr != nil || len(b) != wantLen {
			return ErrInvalidProof
		}
		hashes[i] = b
	}
	return proof.VerifyInclusion(hasher, p.Index, p.Size, leafHash, hashes, root)
}

// VerifyInclusionAgainstCheckpoint verifies cp's signature and verifies that p proves inclusion in cp.
func VerifyInclusionAgainstCheckpoint(p *RFC9162InclusionProof, cp RFC9162Checkpoint) error {
	if p == nil {
		return ErrInvalidProof
	}
	if err := VerifyRFC9162Checkpoint(cp); err != nil {
		return err
	}
	if NormalizeRFC9162HashAlg(p.HashAlg) != NormalizeRFC9162HashAlg(cp.HashAlg) {
		return errors.New("rfc9162: inclusion proof hashAlg mismatches checkpoint")
	}
	if p.Size != cp.TreeSize || !strings.EqualFold(p.RootHex, cp.RootHex) {
		return errors.New("rfc9162: inclusion proof tree head mismatches signed checkpoint")
	}
	return VerifyRFC9162Inclusion(p)
}

// ProveConsistency constructs an RFC 9162 §2.1.4 append-only consistency proof between prefix fromSize and toSize.
func (t *RFC9162Tree) ProveConsistency(fromSize, toSize uint64) (*RFC9162ConsistencyBundle, error) {
	if t == nil || fromSize == 0 || fromSize > toSize || toSize > uint64(len(t.leafHashes)) {
		return nil, ErrIndexOutRange
	}
	fromRoot, err := t.prefixRoot(fromSize)
	if err != nil {
		return nil, err
	}
	toRoot, err := t.prefixRoot(toSize)
	if err != nil {
		return nil, err
	}
	treeAtTo := t
	if toSize < uint64(len(t.leafHashes)) {
		rng := t.rf.NewEmptyRange(0)
		subNodes := make(map[compact.NodeID][]byte, toSize*2)
		for i := range toSize {
			lh := t.leafHashes[i]
			subNodes[compact.NewNodeID(0, i)] = append([]byte(nil), lh...)
			if aErr := rng.Append(lh, func(id compact.NodeID, h []byte) {
				subNodes[id] = append([]byte(nil), h...)
			}); aErr != nil {
				return nil, aErr
			}
		}
		treeAtTo = &RFC9162Tree{
			alg:        t.alg,
			hasher:     t.hasher,
			digestSize: t.digestSize,
			rf:         t.rf,
			rng:        rng,
			leafHashes: t.leafHashes[:toSize],
			nodes:      subNodes,
		}
	}
	plan, err := proof.Consistency(fromSize, toSize)
	if err != nil {
		return nil, err
	}
	hashesHex, err := treeAtTo.collectProofHashes(plan)
	if err != nil {
		return nil, err
	}
	return &RFC9162ConsistencyBundle{
		HashAlg:   t.HashAlg(),
		FromSize:  fromSize,
		ToSize:    toSize,
		FromRoot:  hex.EncodeToString(fromRoot),
		ToRoot:    hex.EncodeToString(toRoot),
		HashesHex: hashesHex,
	}, nil
}

// VerifyRFC9162Consistency verifies an RFC9162ConsistencyBundle proving FromRoot (FromSize) is a prefix of ToRoot (ToSize).
func VerifyRFC9162Consistency(b *RFC9162ConsistencyBundle) error {
	if b == nil || b.FromSize == 0 || b.FromSize > b.ToSize {
		return ErrInvalidProof
	}
	if len(b.HashesHex) > MaxMerkleProofDepth*2 {
		return ErrProofDepthExceed
	}
	hasher, wantLen, err := HasherForRFC9162(b.HashAlg)
	if err != nil {
		return err
	}
	fromRoot, err := hex.DecodeString(strings.TrimSpace(b.FromRoot))
	if err != nil || len(fromRoot) != wantLen {
		return ErrInvalidProof
	}
	toRoot, err := hex.DecodeString(strings.TrimSpace(b.ToRoot))
	if err != nil || len(toRoot) != wantLen {
		return ErrInvalidProof
	}
	hashes := make([][]byte, len(b.HashesHex))
	for i, hx := range b.HashesHex {
		raw, dErr := hex.DecodeString(strings.TrimSpace(hx))
		if dErr != nil || len(raw) != wantLen {
			return ErrInvalidProof
		}
		hashes[i] = raw
	}
	return proof.VerifyConsistency(hasher, b.FromSize, b.ToSize, hashes, fromRoot, toRoot)
}

// VerifyConsistencyBetweenCheckpoints verifies both signed checkpoints (Merklon pattern) and proves
// append-only log evolution from older to newer without split-view or history rewriting.
func VerifyConsistencyBetweenCheckpoints(b *RFC9162ConsistencyBundle, older, newer RFC9162Checkpoint) error {
	if b == nil {
		return ErrInvalidProof
	}
	if err := VerifyRFC9162Checkpoint(older); err != nil {
		return fmt.Errorf("older checkpoint: %w", err)
	}
	if err := VerifyRFC9162Checkpoint(newer); err != nil {
		return fmt.Errorf("newer checkpoint: %w", err)
	}
	if strings.TrimSpace(older.LogID) != strings.TrimSpace(newer.LogID) {
		return errors.New("rfc9162: checkpoint logId mismatch")
	}
	alg := NormalizeRFC9162HashAlg(older.HashAlg)
	if alg != NormalizeRFC9162HashAlg(newer.HashAlg) || alg != NormalizeRFC9162HashAlg(b.HashAlg) {
		return errors.New("rfc9162: checkpoint hashAlg mismatch")
	}
	if newer.Timestamp < older.Timestamp {
		return errors.New("rfc9162: non-monotonic checkpoint timestamp")
	}
	if older.TreeSize == 0 {
		if newer.TreeSize == 0 && !strings.EqualFold(older.RootHex, newer.RootHex) {
			return errors.New("rfc9162: empty checkpoint root mismatch")
		}
		return nil
	}
	if b.FromSize != older.TreeSize || b.ToSize != newer.TreeSize {
		return errors.New("rfc9162: consistency proof sizes mismatch checkpoints")
	}
	if !strings.EqualFold(b.FromRoot, older.RootHex) || !strings.EqualFold(b.ToRoot, newer.RootHex) {
		return errors.New("rfc9162: consistency proof roots mismatch checkpoints")
	}
	return VerifyRFC9162Consistency(b)
}

// EncodeSuperBatchEntry encodes a single shard's batch root commitment for BuildSuperMerkleBatch.
func EncodeSuperBatchEntry(e SuperBatchEntry) ([]byte, error) {
	shard := strings.TrimSpace(e.Shard)
	if shard == "" || e.BatchN < 0 {
		return nil, errors.New("super-batch: invalid shard or batchN")
	}
	rootB, err := hex.DecodeString(strings.TrimSpace(e.RootHex))
	if err != nil || len(rootB) != 32 {
		return nil, errors.New("super-batch: rootHex must be 32-byte hex")
	}
	return Concat(TagSuperBatchV1, Field([]byte(shard)), U64LE(uint64(e.BatchN)), rootB), nil
}

// BuildSuperMerkleBatch computes a cross-shard RFC 9162 Super-Merkle commitment over canonically sorted shard roots.
func BuildSuperMerkleBatch(entries []SuperBatchEntry) (*SuperMerkleBatch, error) {
	if len(entries) == 0 {
		return nil, ErrEmptyLeaves
	}
	sorted := make([]SuperBatchEntry, len(entries))
	copy(sorted, entries)
	slices.SortFunc(sorted, func(a, b SuperBatchEntry) int {
		if c := strings.Compare(a.Shard, b.Shard); c != 0 {
			return c
		}
		switch {
		case a.BatchN < b.BatchN:
			return -1
		case a.BatchN > b.BatchN:
			return 1
		default:
			return 0
		}
	})
	rawLeaves := make([][]byte, len(sorted))
	for i, e := range sorted {
		enc, err := EncodeSuperBatchEntry(e)
		if err != nil {
			return nil, err
		}
		rawLeaves[i] = enc
	}
	tr, err := BuildRFC9162Tree(rawLeaves)
	if err != nil {
		return nil, err
	}
	proofs := make(map[string]RFC9162InclusionProof, len(sorted))
	for i, e := range sorted {
		ip, pErr := tr.ProveInclusion(uint64(i))
		if pErr != nil {
			return nil, pErr
		}
		proofs[fmt.Sprintf("%s#%d", e.Shard, e.BatchN)] = *ip
	}
	return &SuperMerkleBatch{
		HashAlg:      tr.HashAlg(),
		SuperRootHex: tr.RootHex(),
		Entries:      sorted,
		Proofs:       proofs,
	}, nil
}

// Compatibility aliases for callers referencing the historical CT v1 naming.
type (
	RFC6962InclusionProof    = RFC9162InclusionProof
	RFC6962ConsistencyBundle = RFC9162ConsistencyBundle
	RFC6962Tree              = RFC9162Tree
)

func HashRFC6962Leaf(entry []byte) []byte                          { return HashRFC9162Leaf(entry) }
func BuildRFC6962Tree(entries [][]byte) (*RFC9162Tree, error)      { return BuildRFC9162Tree(entries) }
func VerifyRFC6962Inclusion(p *RFC9162InclusionProof) error        { return VerifyRFC9162Inclusion(p) }
func VerifyRFC6962Consistency(b *RFC9162ConsistencyBundle) error   { return VerifyRFC9162Consistency(b) }
