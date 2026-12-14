package bstack

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/lightwebinc/bbox/boxrec"
	"github.com/lightwebinc/bcommon/commit"
	"github.com/lightwebinc/bstore/storerec"
)

const (
	// InlineOfferMaxBytes is the maximum raw BRC-369 ciphertext size embedded directly inside an OfferAd
	// on the `tm_nektar_*` CBOR wire (12 KiB leaves headroom for OfferAd metadata under 16 KiB MaxPayload).
	InlineOfferMaxBytes = 12 << 10
	// InlineOfferMaxHexLen is the hex-encoded length corresponding to InlineOfferMaxBytes (24,576 chars).
	InlineOfferMaxHexLen = InlineOfferMaxBytes * 2
	// InlineDirectMaxBytes is Lightweb's 16 KiB (`boxrec.MaxContent`) Tier-1 inline payload bound.
	InlineDirectMaxBytes = boxrec.MaxContent
	// InlineDirectMaxHexLen is the hex-encoded length corresponding to InlineDirectMaxBytes (32,768 chars).
	InlineDirectMaxHexLen = InlineDirectMaxBytes * 2

	DeliveryTierInline = "inline"
	DeliveryTierBstore = "bstore"
)

// ErrBstoreGatewayUnsupportedOnWindows is returned on Windows because upstream
// lightwebinc/bstore/internal/publish uses POSIX syscall.Flock.
var ErrBstoreGatewayUnsupportedOnWindows = errors.New("bstore gateway: embedded gateway requires Linux/macOS (upstream uses POSIX flock)")

// ClassifyDeliveryTier returns "inline" for <= 16 KiB payloads (`boxrec.MaxContent`) and "bstore"
// for > 16 KiB capsules/blobs offloaded to `bstore` + CHIRP (BRC-167).
func ClassifyDeliveryTier(payloadBytes int) string {
	if payloadBytes <= InlineDirectMaxBytes {
		return DeliveryTierInline
	}
	return DeliveryTierBstore
}

// NormalizeBstoreBucket normalizes a bucket name into Lightweb's BRC-87 `<name>_<10letters>` grammar (`storerec.CheckBucket`).
// Already-compliant bucket identifiers are returned unchanged; new buckets at creation should call NewBstoreBucket.
func NormalizeBstoreBucket(bucket string) string {
	s := strings.ToLower(strings.TrimSpace(bucket))
	if s != "" && storerec.CheckBucket(s) == nil && CheckBRC87Topic(storerec.RecordsPrefix+s) == nil && CheckBRC87Topic(storerec.BlobPrefix+s) == nil {
		return s
	}
	prefix := SanitizeBRC87Label(s, "nektar", storerec.MaxName)
	return prefix + "_" + deterministicLetters10("bstore:"+s)
}

// BuildBstoreEntryForData stores `data` into a content-addressed BRC-167 CHIRP store and constructs
// a spec-validated Lightweb `storerec.Entry` (`ste\x01` canonical CBOR record) bound to a real
// mined `bstore` `bucketID` (`storerec.BucketID(chainTxid, chainVout)`). Zero bucketID fails closed.
//
//nolint:revive // exported API signature
func BuildBstoreEntryForData(
	store ObjectStore,
	bucket string,
	bucketID [32]byte,
	writerPub []byte,
	objectKey string,
	contentType string,
	data []byte,
	createdMs uint64,
) (chirpURL string, entry *storerec.Entry, entryCBOR []byte, hashes [][32]byte, err error) {
	if store == nil {
		return "", nil, nil, nil, errors.New("bstore tier: object store required")
	}
	if bucketID == ([32]byte{}) {
		return "", nil, nil, nil, errors.New("bstore tier: real mined bucketID (storerec.BucketID) required")
	}
	if len(writerPub) != 33 {
		return "", nil, nil, nil, storerec.ErrIdentity
	}
	normBucket := NormalizeBstoreBucket(bucket)
	cleanKey := strings.TrimLeft(strings.TrimSpace(objectKey), "/")
	if cleanKey == "" {
		return "", nil, nil, nil, errors.New("bstore tier: non-empty object key required")
	}
	if base, _, ok := strings.Cut(contentType, ";"); ok {
		contentType = base
	}
	contentType = strings.ToLower(strings.TrimSpace(contentType))
	if storerec.CheckContentType(contentType) != nil {
		return "", nil, nil, nil, fmt.Errorf("bstore tier: invalid content type %q", contentType)
	}
	if createdMs == 0 {
		createdMs = uint64(time.Now().UnixMilli())
	}

	var rootHash [32]byte
	var contentHash [32]byte
	var proofRoot [32]byte
	if len(data) == 0 {
		rootHash = storerec.EmptyRoot
		contentHash = storerec.EmptyHash
		proofRoot = storerec.EmptyHash
	} else {
		var sErr error
		chirpURL, rootHash, hashes, sErr = StoreChirpWithHashes(store, data)
		if sErr != nil {
			return "", nil, nil, nil, sErr
		}
		contentHash = sha256.Sum256(data)
		proofRoot, sErr = commit.SegmentRoot(data, storerec.SegmentSize)
		if sErr != nil {
			return "", nil, nil, nil, fmt.Errorf("bstore tier: segment proof root: %w", sErr)
		}
	}

	e := &storerec.Entry{
		Bucket:       normBucket,
		ID:           bucketID,
		Writer:       append([]byte(nil), writerPub...),
		Key:          cleanKey,
		Kind:         storerec.KindPut,
		Created:      createdMs,
		Size:         uint64(len(data)),
		Root:         rootHash,
		ContentHash:  contentHash,
		ProofRoot:    proofRoot,
		ProofProfile: storerec.ProofProfile,
		ContentType:  contentType,
	}
	enc, encErr := e.Encode()
	if encErr != nil {
		return "", nil, nil, nil, fmt.Errorf("bstore tier: encode storerec.Entry: %w", encErr)
	}
	return chirpURL, e, enc, hashes, nil
}
