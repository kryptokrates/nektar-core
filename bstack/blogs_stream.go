package bstack

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/carrier"
	"github.com/lightwebinc/bcommon/cbor"
	"github.com/lightwebinc/bcommon/commit"
	"github.com/lightwebinc/bcommon/funding"
	"github.com/lightwebinc/bcommon/guard"
	"github.com/lightwebinc/bcommon/pushdrop"
	"github.com/lightwebinc/bcommon/record"

	"github.com/kryptokrates/nektar-core/core"
)

// Frozen LightBSV blogs v1 protocol constants (github.com/lightwebinc/blogs).
const (
	BlogsProtocolName  = "blogs"
	BlogsKeyBatch      = "batch"
	BlogsKeyAnchor     = "anchor"
	BlogsTopicPrefix   = "tm_log_"
	BlogsLookupService = "ls_log"

	blogsSuffixLen           = 10
	blogsMaxStream           = 50 - len(BlogsTopicPrefix) // 43
	blogsMaxStreamName       = blogsMaxStream - 1 - blogsSuffixLen
	blogsMinStream           = 1 + 1 + blogsSuffixLen
	blogsMaxSafe             = 1<<53 - 1
	blogsMaxContent          = 256 << 10
	blogsMaxBatchRecord      = blogsMaxContent + 4096
	blogsMaxAnchorRecord     = 1024
	blogsMaxIntervalBatches  = 1 << 16
	BlogsEncodingLines       = uint64(1)
	BlogsProfileFull         = uint64(1)
	// LightBSV blogs@v0.7.1 logrec.Admit Rule 7 requires interval anchor tokens (bla\x01)
	// to spend a producer bl\x02 funding slot. 4 × 50 = 200 sats total (4x cheaper than 800 sats)
	// satisfies Rule 7 and covers anchor fees cleanly.
	DefaultBlogsFundingSats  = uint64(50)
	DefaultBlogsTreeWidth    = 4
)

var (
	BlogsTagAnchor   = []byte{'b', 'l', 0x01}
	BlogsTagFunding  = []byte{'b', 'l', 0x02}
	BlogsMagicBatch  = []byte{'b', 'l', 'b', 0x01}
	BlogsMagicAnchor = []byte{'b', 'l', 'a', 0x01}

	BlogsProtocol         = sdkwallet.Protocol{SecurityLevel: sdkwallet.SecurityLevelEveryApp, Protocol: BlogsProtocolName}
	BlogsBatchDerivation  = pushdrop.Derivation{Protocol: BlogsProtocol, KeyID: BlogsKeyBatch}
	BlogsAnchorDerivation = pushdrop.Derivation{Protocol: BlogsProtocol, KeyID: BlogsKeyAnchor}

	// BlogsCarrierParams pins LightBSV's canonical blogs batch carrier parameters.
	BlogsCarrierParams = carrier.Params{
		Derivation: BlogsBatchDerivation,
		FundingTag: BlogsTagFunding,
		ValidatePayload: func(b []byte) error {
			_, err := DecodeBlogsBatch(b)
			return err
		},
	}
)

// CheckBlogsStream validates LightBSV's `<name>_<10 lowercase letters>` stream identifier grammar.
func CheckBlogsStream(s string) error {
	if len(s) < blogsMinStream || len(s) > blogsMaxStream {
		return errors.New("blogs: stream identifier length out of bounds")
	}
	cut := len(s) - blogsSuffixLen - 1
	if s[cut] != '_' {
		return errors.New("blogs: stream identifier missing suffix separator")
	}
	for i := cut + 1; i < len(s); i++ {
		if s[i] < 'a' || s[i] > 'z' {
			return errors.New("blogs: stream suffix must be 10 lowercase ASCII letters")
		}
	}
	name := s[:cut]
	if len(name) == 0 || len(name) > blogsMaxStreamName {
		return errors.New("blogs: stream name length out of bounds")
	}
	for i := range len(name) {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z':
		case c == '_':
			if i == 0 || i == len(name)-1 || name[i-1] == '_' {
				return errors.New("blogs: invalid underscore placement in stream name")
			}
		default:
			return errors.New("blogs: stream name allows only lowercase ASCII letters and single underscores")
		}
	}
	return nil
}

// NormalizeBlogsStream normalizes a human stream label into a valid LightBSV `<name>_<10letters>` stream ID.
func NormalizeBlogsStream(stream string) string {
	s := strings.ToLower(strings.TrimSpace(stream))
	if s == "" {
		s = "nektar"
	}
	if CheckBlogsStream(s) == nil {
		return s
	}
	var b strings.Builder
	lastUnderscore := false
	for i := 0; i < len(s) && b.Len() < blogsMaxStreamName; i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' {
			b.WriteByte(c)
			lastUnderscore = false
		} else if (c == '_' || c == '-') && b.Len() > 0 && !lastUnderscore {
			b.WriteByte('_')
			lastUnderscore = true
		}
	}
	prefix := strings.Trim(b.String(), "_")
	if prefix == "" {
		prefix = "nektar"
	}
	sfx := deterministicLetters10("blogs:" + s)
	cand := prefix + "_" + sfx
	if CheckBlogsStream(cand) == nil {
		return cand
	}
	return "nektar_" + sfx
}

// BlogsTopic returns `tm_log_<stream>` for a validated stream identifier.
func BlogsTopic(stream string) (string, error) {
	if err := CheckBlogsStream(stream); err != nil {
		return "", err
	}
	return BlogsTopicPrefix + stream, nil
}

// BlogsBatch is the canonical CBOR batch record (`blb\x01`) carried in an unmined `bcommon/carrier` on `tm_log_<stream>`.
type BlogsBatch struct {
	Producer  []byte   // key 1, 33-byte compressed pubkey
	Stream    string   // key 2
	Seq       uint64   // key 3, 1..MaxSafe
	Prev      [32]byte // key 4, previous batch commitment (zero iff Seq == 1)
	Timestamp uint64   // key 5, Unix ms
	Count     uint64   // key 6, LF-terminated log record count
	Encoding  uint64   // key 7, BlogsEncodingLines (1)
	Profile   uint64   // key 8, BlogsProfileFull (1)
	Content   []byte   // key 9, UTF-8 lines ending in '\n'
	Size      uint64   // key 11, decoded content byte length
	Extra     cbor.Map
}

// Validate checks every frozen LightBSV `blogs` batch field & cross-field rule.
func (b *BlogsBatch) Validate() error {
	if _, err := guard.ParsePubKey(b.Producer); err != nil {
		return fmt.Errorf("blogs batch: invalid producer key: %w", err)
	}
	if err := CheckBlogsStream(b.Stream); err != nil {
		return err
	}
	if err := record.InRange(b.Seq, 1, blogsMaxSafe, "seq"); err != nil {
		return err
	}
	if err := record.InRange(b.Timestamp, 1, blogsMaxSafe, "timestamp"); err != nil {
		return err
	}
	if err := record.InRange(b.Count, 1, blogsMaxSafe, "count"); err != nil {
		return err
	}
	if b.Encoding != BlogsEncodingLines {
		return errors.New("blogs batch: unsupported encoding")
	}
	if b.Profile != BlogsProfileFull {
		return errors.New("blogs batch: unsupported profile")
	}
	if len(b.Content) == 0 || len(b.Content) > blogsMaxContent {
		return errors.New("blogs batch: content length out of bounds")
	}
	if !utf8.Valid(b.Content) || b.Content[len(b.Content)-1] != '\n' {
		return errors.New("blogs batch: content must be valid UTF-8 ending with LF")
	}
	lines := uint64(bytes.Count(b.Content, []byte{'\n'}))
	if lines != b.Count {
		return fmt.Errorf("blogs batch: declared count %d != LF count %d", b.Count, lines)
	}
	if b.Size != uint64(len(b.Content)) {
		return fmt.Errorf("blogs batch: declared size %d != content length %d", b.Size, len(b.Content))
	}
	if (b.Seq == 1) != (b.Prev == [32]byte{}) {
		return errors.New("blogs batch: prev must be zero iff seq == 1")
	}
	return record.CheckExtraKeys(b.Extra, 11)
}

// Encode serializes the batch record into canonical CBOR (`blb\x01`).
func (b *BlogsBatch) Encode() ([]byte, error) {
	if err := b.Validate(); err != nil {
		return nil, err
	}
	m := cbor.Map{
		{Key: uint64(0), Val: BlogsMagicBatch},
		{Key: uint64(1), Val: append([]byte(nil), b.Producer...)},
		{Key: uint64(2), Val: b.Stream},
		{Key: uint64(3), Val: b.Seq},
		{Key: uint64(4), Val: append([]byte(nil), b.Prev[:]...)},
		{Key: uint64(5), Val: b.Timestamp},
		{Key: uint64(6), Val: b.Count},
		{Key: uint64(7), Val: b.Encoding},
		{Key: uint64(8), Val: b.Profile},
		{Key: uint64(9), Val: append([]byte(nil), b.Content...)},
		{Key: uint64(11), Val: b.Size},
	}
	return record.Encode(m, b.Extra, blogsMaxBatchRecord)
}

// DecodeBlogsBatch decodes and validates a canonical CBOR `blb\x01` batch record.
func DecodeBlogsBatch(raw []byte) (*BlogsBatch, error) {
	f, err := record.Decode(raw, blogsMaxBatchRecord, 11, BlogsMagicBatch)
	if err != nil {
		return nil, err
	}
	b := &BlogsBatch{Extra: f.Extra}
	if b.Producer, err = f.BytesN(1, 33); err != nil {
		return nil, err
	}
	if b.Stream, err = f.Text(2); err != nil {
		return nil, err
	}
	if b.Seq, err = f.Uint(3, 1, blogsMaxSafe); err != nil {
		return nil, err
	}
	prev, err := f.BytesN(4, 32)
	if err != nil {
		return nil, err
	}
	copy(b.Prev[:], prev)
	if b.Timestamp, err = f.Uint(5, 1, blogsMaxSafe); err != nil {
		return nil, err
	}
	if b.Count, err = f.Uint(6, 1, blogsMaxSafe); err != nil {
		return nil, err
	}
	if b.Encoding, err = f.Uint(7, 1, blogsMaxSafe); err != nil {
		return nil, err
	}
	if b.Profile, err = f.Uint(8, 1, blogsMaxSafe); err != nil {
		return nil, err
	}
	if b.Content, err = f.BytesRange(9, 1, blogsMaxContent); err != nil {
		return nil, err
	}
	if b.Size, err = f.Uint(11, 1, blogsMaxContent); err != nil {
		return nil, err
	}
	if err := b.Validate(); err != nil {
		return nil, err
	}
	return b, nil
}

// BlogsAnchor is the canonical CBOR interval-anchor record (`bla\x01`) carried in a mined 1-sat PushDrop token.
type BlogsAnchor struct {
	Producer  []byte   // key 1
	Stream    string   // key 2
	Interval  uint64   // key 3, 1..MaxSafe
	Prev      [32]byte // key 4, previous anchor token txid in hash byte order (zero iff Interval == 1)
	First     uint64   // key 5, first batch seq covered (1 on Interval == 1)
	Count     uint64   // key 6, number of contiguous batches covered
	Root      [32]byte // key 7, RFC 6962 commit.Root over batch commitments
	Timestamp uint64   // key 8, Unix ms
	Extra     cbor.Map
}

// Validate checks every frozen LightBSV `blogs` anchor field & cross-field rule.
func (a *BlogsAnchor) Validate() error {
	if _, err := guard.ParsePubKey(a.Producer); err != nil {
		return fmt.Errorf("blogs anchor: invalid producer key: %w", err)
	}
	if err := CheckBlogsStream(a.Stream); err != nil {
		return err
	}
	if err := record.InRange(a.Interval, 1, blogsMaxSafe, "interval"); err != nil {
		return err
	}
	if err := record.InRange(a.First, 1, blogsMaxSafe, "first"); err != nil {
		return err
	}
	if err := record.InRange(a.Count, 1, blogsMaxIntervalBatches, "count"); err != nil {
		return err
	}
	if err := record.InRange(a.Timestamp, 1, blogsMaxSafe, "timestamp"); err != nil {
		return err
	}
	if (a.Interval == 1) != (a.Prev == [32]byte{}) {
		return errors.New("blogs anchor: prev must be zero iff interval == 1")
	}
	if a.Interval == 1 && a.First != 1 {
		return errors.New("blogs anchor: interval 1 must start at seq 1")
	}
	if a.First+a.Count-1 > blogsMaxSafe {
		return errors.New("blogs anchor: last seq overflow")
	}
	return record.CheckExtraKeys(a.Extra, 8)
}

// Encode serializes the anchor record into canonical CBOR (`bla\x01`).
func (a *BlogsAnchor) Encode() ([]byte, error) {
	if err := a.Validate(); err != nil {
		return nil, err
	}
	m := cbor.Map{
		{Key: uint64(0), Val: BlogsMagicAnchor},
		{Key: uint64(1), Val: append([]byte(nil), a.Producer...)},
		{Key: uint64(2), Val: a.Stream},
		{Key: uint64(3), Val: a.Interval},
		{Key: uint64(4), Val: append([]byte(nil), a.Prev[:]...)},
		{Key: uint64(5), Val: a.First},
		{Key: uint64(6), Val: a.Count},
		{Key: uint64(7), Val: append([]byte(nil), a.Root[:]...)},
		{Key: uint64(8), Val: a.Timestamp},
	}
	return record.Encode(m, a.Extra, blogsMaxAnchorRecord)
}

// DecodeBlogsAnchor decodes and validates a canonical CBOR `bla\x01` anchor record.
func DecodeBlogsAnchor(raw []byte) (*BlogsAnchor, error) {
	f, err := record.Decode(raw, blogsMaxAnchorRecord, 8, BlogsMagicAnchor)
	if err != nil {
		return nil, err
	}
	a := &BlogsAnchor{Extra: f.Extra}
	if a.Producer, err = f.BytesN(1, 33); err != nil {
		return nil, err
	}
	if a.Stream, err = f.Text(2); err != nil {
		return nil, err
	}
	if a.Interval, err = f.Uint(3, 1, blogsMaxSafe); err != nil {
		return nil, err
	}
	prev, err := f.BytesN(4, 32)
	if err != nil {
		return nil, err
	}
	copy(a.Prev[:], prev)
	if a.First, err = f.Uint(5, 1, blogsMaxSafe); err != nil {
		return nil, err
	}
	if a.Count, err = f.Uint(6, 1, blogsMaxIntervalBatches); err != nil {
		return nil, err
	}
	root, err := f.BytesN(7, 32)
	if err != nil {
		return nil, err
	}
	copy(a.Root[:], root)
	if a.Timestamp, err = f.Uint(8, 1, blogsMaxSafe); err != nil {
		return nil, err
	}
	if err := a.Validate(); err != nil {
		return nil, err
	}
	return a, nil
}

// BlogsIntervalRoot computes the RFC 6962 Merkle root (`bcommon/commit.Root`) over batch commitments.
func BlogsIntervalRoot(commitments [][32]byte) [32]byte {
	return commit.Root(commitments)
}

// ProveBlogsBatch computes the RFC 6962 inclusion path of batch `seq` inside anchor `a`.
func ProveBlogsBatch(a *BlogsAnchor, commitments [][32]byte, seq uint64) (commit.Path, error) {
	if a == nil || uint64(len(commitments)) != a.Count || seq < a.First || seq > a.First+a.Count-1 {
		return nil, commit.ErrIndex
	}
	return commit.Prove(commitments, int(seq-a.First))
}

// VerifyBlogsBatch verifies that batch commitment `c` sits at exact position `seq - a.First` under `a.Root`.
func VerifyBlogsBatch(a *BlogsAnchor, c [32]byte, seq uint64, path commit.Path) bool {
	if a == nil || seq < a.First || seq > a.First+a.Count-1 {
		return false
	}
	idx, ok := blogsPathIndex(path, a.Count)
	if !ok || idx != seq-a.First {
		return false
	}
	return commit.Verify(c, path, a.Root)
}

func blogsPathIndex(path commit.Path, n uint64) (uint64, bool) {
	lo, size := uint64(0), n
	for i := len(path) - 1; i >= 0; i-- {
		if size < 2 {
			return 0, false
		}
		k := uint64(1)
		for k*2 < size {
			k *= 2
		}
		if path[i].Left {
			lo, size = lo+k, size-k
		} else {
			size = k
		}
	}
	if size != 1 {
		return 0, false
	}
	return lo, true
}

// PersistedBlogsStreamState holds durable producer state across restarts.
type PersistedBlogsStreamState struct {
	Stream             string   `json:"stream"`
	Seq                uint64   `json:"seq"`
	PrevBatchHex       string   `json:"prevBatchHex,omitempty"`
	Interval           uint64   `json:"interval"`
	PrevAnchorHashHex  string   `json:"prevAnchorHashHex,omitempty"`
	PrevAnchorRawHex   string   `json:"prevAnchorRawHex,omitempty"`
	PrevAnchorVout     uint32   `json:"prevAnchorVout"`
	FirstUnanchoredSeq uint64   `json:"firstUnanchoredSeq"`
	PendingCommitHexes []string `json:"pendingCommitHexes,omitempty"`
}

// BlogsBatchResult summarizes one emitted `blb\x01` carrier batch.
type BlogsBatchResult struct {
	Stream      string       `json:"stream"`
	Topic       string       `json:"topic"`
	Seq         uint64       `json:"seq"`
	CarrierTxID string       `json:"carrierTxid"`
	Commitment  [32]byte     `json:"-"`
	CarrierBEEF []byte       `json:"-"`
	Batch       *BlogsBatch  `json:"-"`
}

// BlogsAnchorResult summarizes one mined `bla\x01` interval anchor token.
type BlogsAnchorResult struct {
	Stream         string        `json:"stream"`
	Topic          string        `json:"topic"`
	Interval       uint64        `json:"interval"`
	First          uint64        `json:"first"`
	Count          uint64        `json:"count"`
	RootHex        string        `json:"rootHex"`
	AnchorTxID     string        `json:"anchorTxid"`
	AnchorBEEF     []byte        `json:"-"`
	Anchor         *BlogsAnchor  `json:"-"`
	Commitments    [][32]byte    `json:"-"`
}

// BlogsStreamConfig configures a stateful LightBSV `blogs` stream producer.
type BlogsStreamConfig struct {
	Stream              string
	IdentityPubHex      string
	Wallet              sdkwallet.Interface
	FundTree            CarrierFundFunc
	SettleAnchor        func(ctx context.Context, tx *transaction.Transaction) (*transaction.MerklePath, uint32, error)
	FundAndSettleAnchor  func(ctx context.Context, prevTx *transaction.Transaction, prevVout uint32, anchorLock *script.Script, unlocker transaction.UnlockingScriptTemplate) (*transaction.Transaction, *transaction.MerklePath, uint32, error)
	VerifyRoot           func(ctx context.Context, root *chainhash.Hash, height uint32) bool
	LookupProof          func(ctx context.Context, txid string) (*transaction.MerklePath, uint32, bool)
	LookupProofLocal     func(ctx context.Context, txid string) (*transaction.MerklePath, uint32, bool)
	PublishTopic         func(ctx context.Context, topic string, beef []byte) error
	LoadState            func() (PersistedBlogsStreamState, bool)
	SaveState            func(PersistedBlogsStreamState) error
	LoadPostage          func() (PersistedCarrierTrees, bool)
	SavePostage          func(PersistedCarrierTrees) error
	PostageFlushInterval time.Duration
	BatchWindow          time.Duration
	MaxBatchLines        int
}

const (
	defaultBlogsMaxBatchLines = 256
	maxBlogsBufferedBytes     = 48 * 1024
)

// BlogsStreamProducer emits `blb\x01` carrier batches and `bla\x01` RFC 6962 interval anchors onto `tm_log_<stream>`.
type BlogsStreamProducer struct {
	mu                 sync.Mutex
	cfg                BlogsStreamConfig
	stream             string
	topic              string
	producerPub        []byte
	postage            *CarrierPostage
	seq                uint64
	prevBatch          [32]byte
	interval           uint64
	prevAnchorHash     [32]byte
	prevAnchorRawHex   string
	prevAnchorVout     uint32
	firstUnanchoredSeq uint64
	pendingCommits     [][32]byte

	bufMu    sync.Mutex
	bufBytes []byte
	bufCount uint64
	bufTimer *time.Timer
	bufGen   uint64
	closed   bool
	bgWG     sync.WaitGroup
}

// NewBlogsStreamProducer initializes a LightBSV `blogs` stream producer backed by `CarrierPostage`.
func NewBlogsStreamProducer(cfg BlogsStreamConfig) (*BlogsStreamProducer, error) {
	_, pubBytes, err := core.ParseStrictCompressedPubKey(cfg.IdentityPubHex)
	if err != nil {
		return nil, fmt.Errorf("blogs producer: invalid identity pubkey: %w", err)
	}
	if cfg.Wallet == nil {
		return nil, errors.New("blogs producer: wallet required")
	}
	stream := NormalizeBlogsStream(cfg.Stream)
	topic, err := BlogsTopic(stream)
	if err != nil {
		return nil, err
	}
	p := &BlogsStreamProducer{
		cfg:                cfg,
		stream:             stream,
		topic:              topic,
		producerPub:        pubBytes,
		firstUnanchoredSeq: 1,
	}
	p.postage = NewCarrierPostage(CarrierPostageConfig{
		IdentityPubHex:    cfg.IdentityPubHex,
		Params:            BlogsCarrierParams,
		Topic:             topic,
		Width:             DefaultBlogsTreeWidth,
		OutputSats:        DefaultBlogsFundingSats,
		Fund:              cfg.FundTree,
		VerifyRoot:        cfg.VerifyRoot,
		LookupProof:       cfg.LookupProof,
		LookupProofLocal:  cfg.LookupProofLocal,
		LoadState:         cfg.LoadPostage,
		SaveState:         cfg.SavePostage,
		SaveFlushInterval: cfg.PostageFlushInterval,
		PublishTree: func(ctx context.Context, t string, treeBEEF []byte) {
			if cfg.PublishTopic != nil {
				_ = cfg.PublishTopic(ctx, t, treeBEEF)
			}
		},
	})
	if cfg.LoadState != nil {
		if st, ok := cfg.LoadState(); ok && st.Stream == stream {
			p.seq = st.Seq
			if b, dErr := hex.DecodeString(st.PrevBatchHex); dErr == nil && len(b) == 32 {
				copy(p.prevBatch[:], b)
			}
			p.interval = st.Interval
			if b, dErr := hex.DecodeString(st.PrevAnchorHashHex); dErr == nil && len(b) == 32 {
				copy(p.prevAnchorHash[:], b)
			}
			p.prevAnchorRawHex = st.PrevAnchorRawHex
			p.prevAnchorVout = st.PrevAnchorVout
			if st.FirstUnanchoredSeq >= 1 {
				p.firstUnanchoredSeq = st.FirstUnanchoredSeq
			}
			for _, hx := range st.PendingCommitHexes {
				if b, dErr := hex.DecodeString(hx); dErr == nil && len(b) == 32 {
					var c [32]byte
					copy(c[:], b)
					p.pendingCommits = append(p.pendingCommits, c)
				}
			}
		}
	}
	return p, nil
}

func (p *BlogsStreamProducer) Stream() string         { return p.stream }
func (p *BlogsStreamProducer) Topic() string          { return p.topic }
func (p *BlogsStreamProducer) Postage() *CarrierPostage { return p.postage }

// AdoptRemoteHead advances the producer's sequence & prev-batch hash when another device sharing the
// same wallet identity has already published higher contiguous batches onto the same `blogs` stream.
func (p *BlogsStreamProducer) AdoptRemoteHead(seq uint64, prevCommit [32]byte) error {
	if p == nil || seq == 0 {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if seq <= p.seq {
		return nil
	}
	p.seq = seq
	p.prevBatch = prevCommit
	if p.firstUnanchoredSeq <= seq && len(p.pendingCommits) == 0 {
		p.firstUnanchoredSeq = seq + 1
	}
	return p.saveLocked()
}

func (p *BlogsStreamProducer) saveLocked() error {
	if p.cfg.SaveState == nil {
		return nil
	}
	commits := make([]string, 0, len(p.pendingCommits))
	for _, c := range p.pendingCommits {
		commits = append(commits, hex.EncodeToString(c[:]))
	}
	st := PersistedBlogsStreamState{
		Stream:             p.stream,
		Seq:                p.seq,
		PrevBatchHex:       hex.EncodeToString(p.prevBatch[:]),
		Interval:           p.interval,
		PrevAnchorHashHex:  hex.EncodeToString(p.prevAnchorHash[:]),
		PrevAnchorRawHex:   p.prevAnchorRawHex,
		PrevAnchorVout:     p.prevAnchorVout,
		FirstUnanchoredSeq: p.firstUnanchoredSeq,
		PendingCommitHexes: commits,
	}
	return p.cfg.SaveState(st)
}

// EnqueueJSONLine buffers payload into a bounded (`256` lines / `48 KiB` / `BatchWindow`) multi-line
// `blb\x01` batch so concurrent HFT deal audit events coalesce into a single carrier slot and SQLite
// state write without contending on `p.mu` or `store.DB.mu`. When the buffer reaches capacity, it
// flushes synchronously (deterministic backpressure; zero dropped audit events).
func (p *BlogsStreamProducer) EnqueueJSONLine(ctx context.Context, payload any) error {
	canon, err := core.CanonicalJSON(payload)
	if err != nil {
		return fmt.Errorf("blogs producer: canonical JSON: %w", err)
	}
	line := append(append([]byte(nil), canon...), '\n')
	if p.cfg.BatchWindow <= 0 {
		_, err = p.AppendLines(ctx, line, 1)
		return err
	}

	maxLines := uint64(p.cfg.MaxBatchLines)
	if maxLines == 0 {
		maxLines = defaultBlogsMaxBatchLines
	}

	p.bufMu.Lock()
	if p.closed {
		p.bufMu.Unlock()
		_, err = p.appendLinesDirect(ctx, line, 1)
		return err
	}
	if p.bufCount > 0 && len(p.bufBytes)+len(line) > maxBlogsBufferedBytes {
		flushBytes, flushCount := p.takeBufferedLocked()
		p.bufBytes = append(p.bufBytes[:0], line...)
		p.bufCount = 1
		p.armFlushTimerLocked()
		p.bufMu.Unlock()
		_, err = p.appendLinesDirect(ctx, flushBytes, flushCount)
		return err
	}
	p.bufBytes = append(p.bufBytes, line...)
	p.bufCount++
	if p.bufCount >= maxLines || len(p.bufBytes) >= maxBlogsBufferedBytes {
		flushBytes, flushCount := p.takeBufferedLocked()
		p.bufMu.Unlock()
		_, err = p.appendLinesDirect(ctx, flushBytes, flushCount)
		return err
	}
	p.armFlushTimerLocked()
	p.bufMu.Unlock()
	return nil
}

func (p *BlogsStreamProducer) armFlushTimerLocked() {
	if p.bufTimer != nil || p.closed || p.cfg.BatchWindow <= 0 || p.bufCount == 0 {
		return
	}
	p.bufGen++
	gen := p.bufGen
	p.bgWG.Add(1)
	p.bufTimer = time.AfterFunc(p.cfg.BatchWindow, func() {
		defer p.bgWG.Done()
		p.flushBufferedGen(gen)
	})
}

func (p *BlogsStreamProducer) takeBufferedLocked() ([]byte, uint64) {
	if p.bufTimer != nil {
		if p.bufTimer.Stop() {
			p.bgWG.Done()
		}
		p.bufTimer = nil
	}
	p.bufGen++
	if p.bufCount == 0 || len(p.bufBytes) == 0 {
		p.bufBytes = p.bufBytes[:0]
		p.bufCount = 0
		return nil, 0
	}
	out := append([]byte(nil), p.bufBytes...)
	cnt := p.bufCount
	p.bufBytes = p.bufBytes[:0]
	p.bufCount = 0
	return out, cnt
}

func (p *BlogsStreamProducer) flushBufferedGen(gen uint64) {
	p.bufMu.Lock()
	if p.bufGen != gen || p.bufCount == 0 {
		p.bufTimer = nil
		p.bufMu.Unlock()
		return
	}
	p.bufTimer = nil
	out := append([]byte(nil), p.bufBytes...)
	cnt := p.bufCount
	p.bufBytes = p.bufBytes[:0]
	p.bufCount = 0
	p.bufMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, _ = p.appendLinesDirect(ctx, out, cnt)
}

// FlushBuffered synchronously drains any queued EnqueueJSONLine events as one multi-line `blb\x01` batch.
func (p *BlogsStreamProducer) FlushBuffered(ctx context.Context) (*BlogsBatchResult, error) {
	p.bufMu.Lock()
	flushBytes, flushCount := p.takeBufferedLocked()
	p.bufMu.Unlock()
	if flushCount == 0 || len(flushBytes) == 0 {
		return nil, nil
	}
	return p.appendLinesDirect(ctx, flushBytes, flushCount)
}

// Close stops background batch timers, flushes any buffered audit lines, and drains CarrierPostage cursor saves.
func (p *BlogsStreamProducer) Close(ctx context.Context) error {
	if p == nil {
		return nil
	}
	p.bufMu.Lock()
	p.closed = true
	flushBytes, flushCount := p.takeBufferedLocked()
	p.bufMu.Unlock()

	p.bgWG.Wait()
	var firstErr error
	if flushCount > 0 && len(flushBytes) > 0 {
		if _, err := p.appendLinesDirect(ctx, flushBytes, flushCount); err != nil {
			firstErr = err
		}
	}
	if p.postage != nil {
		p.postage.Close(ctx)
	}
	return firstErr
}

// AppendJSONLine serializes payload as canonical JSON + LF, mints an unmined `blb\x01` carrier batch,
// queues its commitment for the next RFC 6962 interval anchor, and publishes to `tm_log_<stream>`.
func (p *BlogsStreamProducer) AppendJSONLine(ctx context.Context, payload any) (*BlogsBatchResult, error) {
	canon, err := core.CanonicalJSON(payload)
	if err != nil {
		return nil, fmt.Errorf("blogs producer: canonical JSON: %w", err)
	}
	line := append(append([]byte(nil), canon...), '\n')
	return p.AppendLines(ctx, line, 1)
}

// AppendLines flushes any earlier buffered lines to preserve causal ordering, then mints an unmined
// `blb\x01` carrier batch over `lines` (`count` LF-terminated UTF-8 lines).
func (p *BlogsStreamProducer) AppendLines(ctx context.Context, lines []byte, count uint64) (*BlogsBatchResult, error) {
	if _, err := p.FlushBuffered(ctx); err != nil {
		return nil, err
	}
	return p.appendLinesDirect(ctx, lines, count)
}

func (p *BlogsStreamProducer) appendLinesDirect(ctx context.Context, lines []byte, count uint64) (*BlogsBatchResult, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	nextSeq := p.seq + 1
	nowMs := uint64(max(time.Now().UnixMilli(), 1))
	batch := &BlogsBatch{
		Producer:  append([]byte(nil), p.producerPub...),
		Stream:    p.stream,
		Seq:       nextSeq,
		Prev:      p.prevBatch,
		Timestamp: nowMs,
		Count:     count,
		Encoding:  BlogsEncodingLines,
		Profile:   BlogsProfileFull,
		Content:   lines,
		Size:      uint64(len(lines)),
	}
	batchCBOR, err := batch.Encode()
	if err != nil {
		return nil, err
	}
	fundTx, vout, err := p.postage.SpendSlot(ctx, p.cfg.Wallet)
	if err != nil {
		return nil, fmt.Errorf("blogs producer: spend postage slot: %w", err)
	}
	carrierTx, err := carrier.Mint(ctx, p.cfg.Wallet, Originator, BlogsCarrierParams, batchCBOR, fundTx, vout)
	if err != nil {
		return nil, fmt.Errorf("blogs producer: mint batch carrier: %w", err)
	}
	if len(carrierTx.Inputs) > 0 && carrierTx.Inputs[0].SourceTransaction == nil {
		carrierTx.Inputs[0].SourceTransaction = fundTx
	}
	carrierBEEF, err := carrierTx.AtomicBEEF(false)
	if err != nil {
		return nil, fmt.Errorf("blogs producer: encode batch BEEF: %w", err)
	}
	commitHash := carrier.Commitment(carrierTx)

	p.seq = nextSeq
	p.prevBatch = commitHash
	p.pendingCommits = append(p.pendingCommits, commitHash)
	if err := p.saveLocked(); err != nil {
		return nil, err
	}
	if p.cfg.PublishTopic != nil {
		if err := p.cfg.PublishTopic(ctx, p.topic, carrierBEEF); err != nil {
			return nil, fmt.Errorf("blogs producer: publish batch to %s: %w", p.topic, err)
		}
	}
	return &BlogsBatchResult{
		Stream:      p.stream,
		Topic:       p.topic,
		Seq:         nextSeq,
		CarrierTxID: carrierTx.TxID().String(),
		Commitment:  commitHash,
		CarrierBEEF: carrierBEEF,
		Batch:       batch,
	}, nil
}

// FlushAnchor drains any buffered batch lines and mines a 1-sat `bla\x01` interval-anchor token committing
// all unanchored batch commitments under `bcommon/commit.Root` (RFC 6962), chaining directly from the previous interval's anchor token.
func (p *BlogsStreamProducer) FlushAnchor(ctx context.Context) (*BlogsAnchorResult, error) {
	if _, err := p.FlushBuffered(ctx); err != nil {
		return nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	if len(p.pendingCommits) == 0 {
		return nil, nil
	}
	if p.cfg.SettleAnchor == nil && p.cfg.FundAndSettleAnchor == nil {
		return nil, errors.New("blogs producer: SettleAnchor or FundAndSettleAnchor callback required to mine interval anchor")
	}

	nextInterval := p.interval + 1
	commits := append([][32]byte(nil), p.pendingCommits...)
	if len(commits) > blogsMaxIntervalBatches {
		commits = commits[:blogsMaxIntervalBatches]
	}
	root := BlogsIntervalRoot(commits)
	anchor := &BlogsAnchor{
		Producer:  append([]byte(nil), p.producerPub...),
		Stream:    p.stream,
		Interval:  nextInterval,
		Prev:      p.prevAnchorHash,
		First:     p.firstUnanchoredSeq,
		Count:     uint64(len(commits)),
		Root:      root,
		Timestamp: uint64(max(time.Now().UnixMilli(), 1)),
	}
	anchorCBOR, err := anchor.Encode()
	if err != nil {
		return nil, err
	}
	lock, err := BlogsAnchorDerivation.Lock(ctx, p.cfg.Wallet, Originator, [][]byte{BlogsTagAnchor, anchorCBOR}, true)
	if err != nil {
		return nil, fmt.Errorf("blogs producer: lock anchor token: %w", err)
	}
	tx, mp, err := p.settleIntervalAnchorToken(ctx, nextInterval, lock)
	if err != nil {
		return nil, err
	}
	if mp != nil {
		tx.MerklePath = mp
	}
	if tx.MerklePath == nil {
		return nil, errors.New("blogs producer: anchor token tx must carry verified MerklePath")
	}
	anchorBEEF, err := funding.BEEF(tx)
	if err != nil {
		return nil, fmt.Errorf("blogs producer: encode mined anchor BEEF: %w", err)
	}

	p.interval = nextInterval
	p.prevAnchorHash = [32]byte(*tx.TxID())
	p.prevAnchorRawHex = tx.Hex()
	p.prevAnchorVout = 0
	p.firstUnanchoredSeq += uint64(len(commits))
	p.pendingCommits = append([][32]byte(nil), p.pendingCommits[len(commits):]...)
	if err := p.saveLocked(); err != nil {
		return nil, err
	}
	if p.cfg.PublishTopic != nil {
		if err := p.cfg.PublishTopic(ctx, p.topic, anchorBEEF); err != nil {
			return nil, fmt.Errorf("blogs producer: publish anchor to %s: %w", p.topic, err)
		}
	}
	return &BlogsAnchorResult{
		Stream:      p.stream,
		Topic:       p.topic,
		Interval:    nextInterval,
		First:       anchor.First,
		Count:       anchor.Count,
		RootHex:     hex.EncodeToString(root[:]),
		AnchorTxID:  tx.TxID().String(),
		AnchorBEEF:  anchorBEEF,
		Anchor:      anchor,
		Commitments: commits,
	}, nil
}

func (p *BlogsStreamProducer) settleIntervalAnchorToken(ctx context.Context, nextInterval uint64, lock *script.Script) (*transaction.Transaction, *transaction.MerklePath, error) {
	if p.cfg.FundAndSettleAnchor != nil {
		return p.settleIntervalAnchorWalletFunded(ctx, nextInterval, lock)
	}
	fundTx, fundVout, sErr := p.postage.SpendSlot(ctx, p.cfg.Wallet)
	if sErr != nil {
		return nil, nil, fmt.Errorf("blogs producer: spend funding slot for anchor: %w", sErr)
	}
	tx := transaction.NewTransaction()
	if nextInterval > 1 {
		prevTx, rErr := transaction.NewTransactionFromHex(p.prevAnchorRawHex)
		if rErr != nil {
			return nil, nil, fmt.Errorf("blogs producer: rebuild previous anchor tx: %w", rErr)
		}
		tx.AddInputFromTx(prevTx, p.prevAnchorVout, BlogsAnchorDerivation.Unlocker(ctx, p.cfg.Wallet, Originator))
		tx.Inputs[len(tx.Inputs)-1].SequenceNumber = transaction.MaxTxInSequenceNum
	}
	tx.AddInputFromTx(fundTx, fundVout, BlogsBatchDerivation.Unlocker(ctx, p.cfg.Wallet, Originator))
	tx.Inputs[len(tx.Inputs)-1].SequenceNumber = transaction.MaxTxInSequenceNum
	tx.AddOutput(&transaction.TransactionOutput{
		Satoshis:      1,
		LockingScript: lock,
	})
	if err := tx.Sign(); err != nil {
		return nil, nil, fmt.Errorf("blogs producer: sign anchor token tx: %w", err)
	}
	mp, _, err := p.cfg.SettleAnchor(ctx, tx)
	if err != nil {
		return nil, nil, fmt.Errorf("blogs producer: settle anchor token tx: %w", err)
	}
	return tx, mp, nil
}

func (p *BlogsStreamProducer) settleIntervalAnchorWalletFunded(ctx context.Context, nextInterval uint64, lock *script.Script) (*transaction.Transaction, *transaction.MerklePath, error) {
	var prevTx *transaction.Transaction
	var unlocker transaction.UnlockingScriptTemplate
	if nextInterval > 1 {
		var err error
		prevTx, err = transaction.NewTransactionFromHex(p.prevAnchorRawHex)
		if err != nil {
			return nil, nil, fmt.Errorf("blogs producer: rebuild previous anchor tx: %w", err)
		}
		unlocker = BlogsAnchorDerivation.Unlocker(ctx, p.cfg.Wallet, Originator)
	}
	tx, mp, _, err := p.cfg.FundAndSettleAnchor(ctx, prevTx, p.prevAnchorVout, lock, unlocker)
	if err != nil {
		return nil, nil, fmt.Errorf("blogs producer: settle anchor token tx: %w", err)
	}
	return tx, mp, nil
}

// FundCarrierTreeFromOutputs is a convenience helper building outputs for CarrierFundFunc.
func BuildCarrierTreeOutputs(fundLock *script.Script, count int, sats uint64) []*transaction.TransactionOutput {
	if sats == 0 {
		sats = 1
	}
	outs := make([]*transaction.TransactionOutput, count)
	for i := range count {
		outs[i] = &transaction.TransactionOutput{
			Satoshis:      sats,
			LockingScript: lockOrNil(fundLock),
		}
	}
	return outs
}

func lockOrNil(s *script.Script) *script.Script { return s }

// SessionAuditWriter accumulates structured agent/L0-proxy/SpendGuard session events in RAM and seals them
// into LightBSV RFC-6962 `bcommon/commit` Merkle batches (`blb\x01`) for tamper-evident session auditing.
type SessionAuditWriter struct {
	mu     sync.Mutex
	stream string
	lines  [][]byte
	lastC  [32]byte
}

// NewSessionAuditWriter creates a verifiable `blogs` session audit buffer for stream.
func NewSessionAuditWriter(stream string) *SessionAuditWriter {
	return &SessionAuditWriter{
		stream: NormalizeBlogsStream(stream),
	}
}

// Stream returns the normalized `<name>_<10letters>` LightBSV blogs stream identifier.
func (w *SessionAuditWriter) Stream() string {
	if w == nil {
		return ""
	}
	return w.stream
}

// AppendEvent appends one canonical JSON audit line and returns its RFC-6962 `commit.LeafHash`.
func (w *SessionAuditWriter) AppendEvent(kind string, fields map[string]any) ([32]byte, error) {
	if w == nil {
		return [32]byte{}, errors.New("blogs: nil SessionAuditWriter")
	}
	doc := map[string]any{
		"kind": kind,
		"ts":   time.Now().UTC().UnixMilli(),
	}
	for k, v := range fields {
		doc[k] = v
	}
	line, err := core.CanonicalJSON(doc)
	if err != nil {
		return [32]byte{}, err
	}
	leaf := commit.HashLeaf(line)
	w.mu.Lock()
	w.lines = append(w.lines, line)
	w.mu.Unlock()
	return leaf, nil
}

// SnapshotRoot returns the current RFC-6962 `bcommon/commit.RootOfBytes` and line count without draining.
func (w *SessionAuditWriter) SnapshotRoot() (root [32]byte, count int) {
	if w == nil {
		return [32]byte{}, 0
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.lines) == 0 {
		return w.lastC, 0
	}
	return commit.RootOfBytes(w.lines), len(w.lines)
}

// ProveLine builds and verifies an RFC-6962 inclusion proof (`bcommon/commit.ProveBytes` + `commit.VerifyBytes`) for line idx.
func (w *SessionAuditWriter) ProveLine(idx int) (root [32]byte, leaf [32]byte, path [][32]byte, err error) {
	if w == nil {
		return [32]byte{}, [32]byte{}, nil, errors.New("blogs: nil SessionAuditWriter")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if idx < 0 || idx >= len(w.lines) {
		return [32]byte{}, [32]byte{}, nil, fmt.Errorf("blogs: audit line index %d out of range [0, %d)", idx, len(w.lines))
	}
	r := commit.RootOfBytes(w.lines)
	proof, pErr := commit.ProveBytes(w.lines, idx)
	if pErr != nil {
		return [32]byte{}, [32]byte{}, nil, pErr
	}
	if !commit.VerifyBytes(w.lines[idx], proof, r) {
		return [32]byte{}, [32]byte{}, nil, errors.New("blogs: internal commit.VerifyBytes failure")
	}
	siblings := make([][32]byte, len(proof))
	for i := range proof {
		siblings[i] = proof[i].Hash
	}
	return r, commit.HashLeaf(w.lines[idx]), siblings, nil
}
