package memengine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/klauspost/compress/zstd"

	"github.com/kryptokrates/nektar-core/core"
	policy "github.com/kryptokrates/nektar-core/guard"
	"github.com/kryptokrates/nektar-core/lattice"
	"github.com/kryptokrates/nektar-core/store"

	"github.com/kryptokrates/nektar-core/protocol"
)

const (
	// MaxTracePayloadRawBytes bounds a single trace side-payload before Zstd compression (4 MiB).
	MaxTracePayloadRawBytes = 4 << 20
	// MaxTraceDecompressedBytes caps Zstd decompression to prevent decompression-bomb DoS (16 MiB).
	MaxTraceDecompressedBytes = 16 << 20
	// RestrictedTierLevel is the CLKA tier threshold (L80) for restricted/secret records.
	RestrictedTierLevel = 80
	LockedNoteLevel     = RestrictedTierLevel
)

var (
	traceZstdEncOnce sync.Once
	traceZstdEnc     *zstd.Encoder
	traceZstdDecOnce sync.Once
	traceZstdDec     *zstd.Decoder
)

func getTraceZstdEncoder() (*zstd.Encoder, error) {
	var initErr error
	traceZstdEncOnce.Do(func() {
		traceZstdEnc, initErr = zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedDefault))
	})
	if traceZstdEnc == nil {
		return zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedDefault))
	}
	return traceZstdEnc, initErr
}

func getTraceZstdDecoder() (*zstd.Decoder, error) {
	var initErr error
	traceZstdDecOnce.Do(func() {
		traceZstdDec, initErr = zstd.NewReader(nil, zstd.WithDecoderMaxMemory(MaxTraceDecompressedBytes))
	})
	if traceZstdDec == nil {
		return zstd.NewReader(nil, zstd.WithDecoderMaxMemory(MaxTraceDecompressedBytes))
	}
	return traceZstdDec, initErr
}

// AppendTraceInput describes one execution transition (SessionStart, PromptPrefetch, PostToolUse,
// PreCompact, GroundedAnswer, WrapExec) to commit into a Space's Dual-Class Merkle Automaton.
type AppendTraceInput struct {
	Space          string                  `json:"space"`
	SessionID      string                  `json:"sessionId"`
	Client         string                  `json:"client"`
	EventKind      protocol.TraceEventKind `json:"eventKind"`
	ToolName       string                  `json:"toolName,omitempty"`
	InputBytes     []byte                  `json:"inputBytes,omitempty"`
	InputDigest    string                  `json:"inputDigest,omitempty"`
	OutputBytes    []byte                  `json:"outputBytes,omitempty"`
	OutputDigest   string                  `json:"outputDigest,omitempty"`
	PayloadBytes   []byte                  `json:"payloadBytes,omitempty"`
	DerivedFromIDs []string                `json:"derivedFromIds,omitempty"`
	Summary        string                  `json:"summary,omitempty"`
	Level          int                     `json:"level,omitempty"`
	HasSecret      bool                    `json:"hasSecret,omitempty"`
	Public         bool                    `json:"public,omitempty"`
	TimestampMS    int64                   `json:"timestampMs,omitempty"`
}

// AppendTraceResult summarizes a persisted, CLKA-encrypted, 0x02-anchored ClassTrace transition.
type AppendTraceResult struct {
	Space          string `json:"space"`
	Seq            int64  `json:"seq"`
	TraceID        string `json:"traceId"`
	SessionID      string `json:"sessionId"`
	SessionSeq     uint64 `json:"sessionSeq"`
	PrevTraceHash  string `json:"prevTraceHash"`
	TransitionHash string `json:"transitionHash"`
	Leaf           string `json:"leaf"`
	Level          int    `json:"level"`
	Encrypted      bool   `json:"encrypted"`
	PayloadStored  bool   `json:"payloadStored"`
	Dedup          bool   `json:"dedup,omitempty"`
}

// TraceView renders a decrypted ClassTrace transition plus optional decompressed payload for CLI/UI inspection.
type TraceView struct {
	Seq           int64                        `json:"seq"`
	Leaf          string                       `json:"leaf"`
	Level         int                          `json:"level"`
	AnchorTxID    string                       `json:"anchorTxid,omitempty"`
	Transition    protocol.CanonicalTransition `json:"transition"`
	Payload       string                       `json:"payload,omitempty"`
	PayloadPruned bool                         `json:"payloadPruned,omitempty"`
}

func resolveDigestOrSHA256(explicitHex string, raw []byte) (string, error) {
	if s := strings.ToLower(strings.TrimSpace(explicitHex)); s != "" {
		b, err := hex.DecodeString(s)
		if err != nil || len(b) != 32 {
			return "", errors.New("memory: trace digest must be 64-char hex")
		}
		return s, nil
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func scrubTraceSummary(raw string) (clean string, sawSecret bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", false
	}
	sr := policy.Scrub(trimmed)
	if sr.Verdict == policy.ScrubBlocked || len(sr.BlockedRules) > 0 {
		sawSecret = true
		trimmed = "[REDACTED-SECRET]"
	} else if sr.SanitizedText != "" {
		trimmed = sr.SanitizedText
	}
	if len(trimmed) > core.MaxTraceSummaryBytes {
		trimmed = trimmed[:core.MaxTraceSummaryBytes]
		for len(trimmed) > 0 && !utf8.ValidString(trimmed) {
			trimmed = trimmed[:len(trimmed)-1]
		}
	}
	return trimmed, sawSecret
}

func scrubTracePayloadBytes(raw []byte) (clean []byte, digest string, sawSecret bool) {
	if len(raw) == 0 {
		return nil, "", false
	}
	clean = raw
	if utf8.Valid(raw) {
		sr := policy.Scrub(string(raw))
		if sr.Verdict == policy.ScrubBlocked || len(sr.BlockedRules) > 0 {
			sawSecret = true
		}
		if sr.SanitizedText != "" && sr.Verdict == policy.ScrubRedacted {
			clean = []byte(sr.SanitizedText)
		}
	}
	pSum := sha256.Sum256(clean)
	return clean, hex.EncodeToString(pSum[:]), sawSecret
}

func (s *Service) sealTraceRecordBytes(ctx context.Context, rec *store.FragmentRecord, eventKind protocol.TraceEventKind, hdpBytes, canonCBOR []byte, useCLKA bool) error {
	if !useCLKA {
		rec.Data = canonCBOR
		sum := sha256.Sum256(canonCBOR)
		rec.ContentSHA256 = hex.EncodeToString(sum[:])
		return nil
	}
	var contentID [32]byte
	copy(contentID[:], hdpBytes)
	// Disjoint CLKA GGM HKDF subkey: domain "trace" + ContextTag "trace:<event>" isolate traces from Notes.
	sctx := s.buildLatticeSealContext(rec.Shard, "trace:"+string(eventKind), rec.CreatedAt)
	env, ck, lErr := s.lattice.SealFragmentGGM(ctx, lattice.GGMSealInput{
		Shard:       rec.Shard,
		Level:       rec.Level,
		Domain:      "trace",
		SealContext: sctx,
		ContentID:   contentID,
		Plaintext:   canonCBOR,
	})
	core.Zero32Array(&ck)
	if lErr != nil {
		return fmt.Errorf("memory: lattice seal trace: %w", lErr)
	}
	metaBytes, mErr := json.Marshal(env)
	if mErr != nil {
		return mErr
	}
	ctBytes, cErr := hex.DecodeString(env.Ciphertext)
	if cErr != nil {
		return cErr
	}
	rec.Ciphertext = ctBytes
	rec.KeyedMeta = metaBytes
	rec.LatticeEpoch = env.Epoch
	privDigest, pdErr := s.computePrivateContentDigest(ctx, rec.Shard, env.Epoch, rec.Level, canonCBOR)
	if pdErr != nil {
		return pdErr
	}
	rec.ContentSHA256 = privDigest
	return nil
}

type tracePayloadBuildInput struct {
	space         string
	effLevel      int
	eventKind     protocol.TraceEventKind
	payloadBytes  []byte
	payloadDigest string
	nowUnix       int64
	useCLKA       bool
}

func (s *Service) buildTracePayloadRow(ctx context.Context, p tracePayloadBuildInput) (*store.TracePayloadRow, error) {
	if len(p.payloadBytes) == 0 {
		return nil, nil
	}
	enc, zErr := getTraceZstdEncoder()
	if zErr != nil {
		return nil, fmt.Errorf("memory: zstd init: %w", zErr)
	}
	zstdBytes := enc.EncodeAll(p.payloadBytes, make([]byte, 0, len(p.payloadBytes)/2+64))
	pRow := &store.TracePayloadRow{
		Shard:       p.space,
		RawBytes:    int64(len(p.payloadBytes)),
		PayloadSHA:  p.payloadDigest,
		CreatedUnix: p.nowUnix,
	}
	if !p.useCLKA {
		pRow.PayloadZstd = zstdBytes
		return pRow, nil
	}
	var pID [32]byte
	pHashBytes, _ := hex.DecodeString(p.payloadDigest)
	copy(pID[:], pHashBytes)
	pCtx := s.buildLatticeSealContext(p.space, "trace_payload:"+string(p.eventKind), p.nowUnix)
	pEnv, pCK, plErr := s.lattice.SealFragmentGGM(ctx, lattice.GGMSealInput{
		Shard:       p.space,
		Level:       p.effLevel,
		Domain:      "trace",
		SealContext: pCtx,
		ContentID:   pID,
		Plaintext:   zstdBytes,
	})
	core.Zero32Array(&pCK)
	if plErr != nil {
		return nil, fmt.Errorf("memory: lattice seal trace payload: %w", plErr)
	}
	pMeta, pmErr := json.Marshal(pEnv)
	if pmErr != nil {
		return nil, pmErr
	}
	pRow.KeyedMeta = pMeta
	return pRow, nil
}

type normalizedTraceParams struct {
	space         string
	sessionID     string
	clientID      string
	traceUUID     string
	signerPub     string
	signerEpoch   uint64
	inDigest      string
	outDigest     string
	payloadDigest string
	payloadBytes  []byte
	cleanSummary  string
	effLevel      int
	tsMS          int64
	nowUnix       int64
	useCLKA       bool
}

func (s *Service) prepareNormalizedTraceParams(ctx context.Context, in *AppendTraceInput) (normalizedTraceParams, error) {
	var p normalizedTraceParams
	p.space = strings.TrimSpace(in.Space)
	if p.space == "" {
		p.space = "default"
	}
	if err := ValidateShardName(p.space, false); err != nil {
		return p, err
	}
	p.sessionID = strings.TrimSpace(in.SessionID)
	if p.sessionID == "" {
		return p, errors.New("memory: trace sessionId is required")
	}
	p.clientID = strings.TrimSpace(in.Client)
	if p.clientID == "" {
		p.clientID = "nektar"
	}
	if !protocol.ValidTraceEventKind(in.EventKind) {
		return p, fmt.Errorf("memory: invalid trace eventKind %q", in.EventKind)
	}
	if len(in.PayloadBytes) > MaxTracePayloadRawBytes {
		return p, fmt.Errorf("memory: trace payload (%d bytes) exceeds %d byte limit", len(in.PayloadBytes), MaxTracePayloadRawBytes)
	}
	var err error
	if p.inDigest, err = resolveDigestOrSHA256(in.InputDigest, in.InputBytes); err != nil {
		return p, err
	}
	if p.outDigest, err = resolveDigestOrSHA256(in.OutputDigest, in.OutputBytes); err != nil {
		return p, err
	}
	var summaryHadSecret, payloadHadSecret bool
	p.cleanSummary, summaryHadSecret = scrubTraceSummary(in.Summary)
	p.payloadBytes, p.payloadDigest, payloadHadSecret = scrubTracePayloadBytes(in.PayloadBytes)
	hasSecret := in.HasSecret || summaryHadSecret || payloadHadSecret
	p.effLevel = in.Level
	if hasSecret && p.effLevel < 80 {
		p.effLevel = 80
	} else if !in.Public && p.effLevel == 0 {
		p.effLevel = 25
	}
	if hasSecret {
		in.Public = false
	}
	p.useCLKA = !in.Public && s.lattice != nil
	p.tsMS = in.TimestampMS
	if p.tsMS <= 0 {
		p.tsMS = time.Now().UnixMilli()
	}
	p.nowUnix = max(p.tsMS/1000, 1)
	if p.traceUUID, err = protocol.NewTraceUUIDv7(); err != nil {
		return p, err
	}
	p.signerPub, p.signerEpoch = s.activeSignerIdentity(ctx)
	p.signerPub = strings.ToLower(strings.TrimSpace(p.signerPub))
	if p.signerPub == "" {
		return p, errors.New("memory: signing public key unavailable for trace")
	}
	return p, nil
}

func (s *Service) signAndBuildTraceRecord(
	ctx context.Context,
	in AppendTraceInput,
	tp normalizedTraceParams,
	prevTraceHash string,
	nextSessionSeq uint64,
) (store.FragmentRecord, *store.TracePayloadRow, string, error) {
	ct := protocol.CanonicalTransition{
		Version:        1,
		Class:          core.RecordClassTrace,
		ID:             tp.traceUUID,
		Space:          tp.space,
		SessionID:      tp.sessionID,
		SessionSeq:     nextSessionSeq,
		Client:         tp.clientID,
		EventKind:      in.EventKind,
		ToolName:       strings.TrimSpace(in.ToolName),
		PrevTraceHash:  prevTraceHash,
		InputDigest:    tp.inDigest,
		OutputDigest:   tp.outDigest,
		PayloadDigest:  tp.payloadDigest,
		DerivedFromIDs: append([]string(nil), in.DerivedFromIDs...),
		Summary:        tp.cleanSummary,
		TimestampMS:    tp.tsMS,
		SignerPub:      tp.signerPub,
	}
	sigDigest, dErr := protocol.UnsignedCanonicalTransitionDigest(ct)
	if dErr != nil {
		return store.FragmentRecord{}, nil, "", dErr
	}
	sigDER, sErr := s.port.SignDigest(ctx, sigDigest)
	if sErr != nil {
		return store.FragmentRecord{}, nil, "", fmt.Errorf("memory: sign CanonicalTransition: %w", sErr)
	}
	ct.SignatureHex = hex.EncodeToString(sigDER)

	canonCBOR, transHashBytes, hErr := protocol.ComputeCanonicalTransitionHash(ct)
	if hErr != nil {
		return store.FragmentRecord{}, nil, "", hErr
	}
	transHashHex := core.ToHex(transHashBytes)

	prov := core.Provenance{
		Source:      tp.clientID,
		Time:        tp.nowUnix,
		ModelID:     "nektar-trace/v1",
		SignerPub:   tp.signerPub,
		SignerEpoch: tp.signerEpoch,
	}
	provSig, pErr := s.port.SignDigest(ctx, core.ProvenanceDigest(canonCBOR, prov))
	if pErr != nil {
		return store.FragmentRecord{}, nil, "", fmt.Errorf("memory: sign trace provenance: %w", pErr)
	}
	prov.Signature = provSig
	hdpBytes := core.ComputeHDPV2(canonCBOR, prov)

	rec := store.FragmentRecord{
		Shard:          tp.space,
		HDP:            core.ToHex(hdpBytes),
		Provenance:     core.SerializeProvenance(prov),
		Level:          tp.effLevel,
		Class:          "trace",
		Public:         in.Public,
		CreatedAt:      tp.nowUnix,
		TransitionHash: transHashHex,
		RecordClass:    core.RecordClassTrace,
		SessionID:      tp.sessionID,
		TraceID:        tp.traceUUID,
		PrevTraceHash:  prevTraceHash,
		DerivedFromIDs: append([]string(nil), in.DerivedFromIDs...),
	}
	if err := s.sealTraceRecordBytes(ctx, &rec, in.EventKind, hdpBytes, canonCBOR, tp.useCLKA); err != nil {
		return store.FragmentRecord{}, nil, "", err
	}
	rec.Leaf = core.ToHex(protocol.ComputeTraceLeafEnvelope(hdpBytes, core.ComputeEH(rec.Ciphertext), transHashBytes))

	pRow, pRowErr := s.buildTracePayloadRow(ctx, tracePayloadBuildInput{
		space:         tp.space,
		effLevel:      tp.effLevel,
		eventKind:     in.EventKind,
		payloadBytes:  tp.payloadBytes,
		payloadDigest: tp.payloadDigest,
		nowUnix:       tp.nowUnix,
		useCLKA:       tp.useCLKA,
	})
	if pRowErr != nil {
		return store.FragmentRecord{}, nil, "", pRowErr
	}
	return rec, pRow, transHashHex, nil
}

// AppendTrace atomically serializes, signs, CLKA-seals (with disjoint "trace:<event>" HKDF context),
// and persists a 0x02-domain-separated ClassTrace transition inside the Space's SQLite `BEGIN IMMEDIATE`
// session queue so parallel PostToolUse hook bursts never fork PrevTraceHash.
func (s *Service) AppendTrace(ctx context.Context, in AppendTraceInput) (*AppendTraceResult, error) {
	if s == nil || s.db == nil || s.port == nil {
		return nil, errors.New("memory: service unavailable")
	}
	tp, err := s.prepareNormalizedTraceParams(ctx, &in)
	if err != nil {
		return nil, err
	}

	var builtSessionSeq uint64
	var builtTransHash string
	var payloadStored bool

	stored, dedup, err := s.db.AppendTraceTransitionAtomic(ctx, tp.space, tp.sessionID, func(prevTraceHash string, nextSessionSeq uint64) (store.FragmentRecord, *store.TracePayloadRow, error) {
		rec, pRow, transHashHex, bErr := s.signAndBuildTraceRecord(ctx, in, tp, prevTraceHash, nextSessionSeq)
		if bErr != nil {
			return store.FragmentRecord{}, nil, bErr
		}
		payloadStored = pRow != nil
		builtSessionSeq = nextSessionSeq
		builtTransHash = transHashHex
		return rec, pRow, nil
	})
	if err != nil {
		return nil, err
	}

	if !dedup && !IsSystemShard(tp.space) {
		if bus := s.EventBus(); bus != nil {
			bus.Publish("shard:"+tp.space, "fragment_committed", map[string]any{
				"shard": tp.space,
				"seq":   stored.Seq,
				"class": "trace",
			})
		}
	}
	return &AppendTraceResult{
		Space:          tp.space,
		Seq:            stored.Seq,
		TraceID:        stored.TraceID,
		SessionID:      stored.SessionID,
		SessionSeq:     builtSessionSeq,
		PrevTraceHash:  stored.PrevTraceHash,
		TransitionHash: builtTransHash,
		Leaf:           stored.Leaf,
		Level:          stored.Level,
		Encrypted:      stored.LatticeEpoch > 0,
		PayloadStored:  payloadStored,
		Dedup:          dedup,
	}, nil
}

func decodeTraceForPack(raw []byte) (protocol.CanonicalTransition, error) {
	ct, err := protocol.DecodeCanonicalTransitionCBOR(raw)
	if err != nil {
		return protocol.CanonicalTransition{}, err
	}
	if err := protocol.VerifyCanonicalTransition(ct); err != nil {
		return protocol.CanonicalTransition{}, err
	}
	return ct, nil
}

func (s *Service) unsealTraceRecord(ctx context.Context, r store.FragmentRecord, principal policy.Principal) ([]byte, error) {
	if len(r.KeyedMeta) == 0 {
		return nil, fmt.Errorf("memory: trace %s#%d missing keyedMeta", r.Shard, r.Seq)
	}
	var env lattice.SealedEnvelope
	if jErr := json.Unmarshal(r.KeyedMeta, &env); jErr != nil {
		return nil, fmt.Errorf("memory: trace %s#%d unmarshal keyedMeta: %w", r.Shard, r.Seq, jErr)
	}
	opened, oErr := s.openLatticeEnvelope(ctx, &env, openPlaintextOpts{
		principal:    principal,
		callerPub:    s.port.IdentityPubHex(),
		disallowBorg: true,
	})
	if oErr != nil {
		return nil, fmt.Errorf("memory: unseal trace %s#%d lattice envelope: %w", r.Shard, r.Seq, oErr)
	}
	hdpBytes, hErr := hex.DecodeString(strings.TrimSpace(r.HDP))
	if hErr != nil || len(hdpBytes) != 32 || !core.VerifyHDP(opened, r.Provenance, hdpBytes) {
		return nil, fmt.Errorf("memory: trace %s#%d HDP/provenance verification failed", r.Shard, r.Seq)
	}
	if prov, pErr := core.ParseProvenance(r.Provenance); pErr != nil || !s.IsKeyValidAt(prov.SignerPub, prov.Time) {
		return nil, fmt.Errorf("memory: trace %s#%d signer key invalid at timestamp", r.Shard, r.Seq)
	}
	return opened, nil
}

// OpenTraceTransition decrypts (if CLKA-sealed) and verifies a stored ClassTrace FragmentRecord.
func (s *Service) OpenTraceTransition(ctx context.Context, r store.FragmentRecord, principal policy.Principal) (protocol.CanonicalTransition, error) {
	if core.NormalizeRecordClass(r.RecordClass) != core.RecordClassTrace {
		return protocol.CanonicalTransition{}, fmt.Errorf("memory: %s#%d is not a trace fragment", r.Shard, r.Seq)
	}
	if principal.ID == "" {
		principal = ownerPrincipal()
	}
	if int(principal.Level) < r.Level {
		return protocol.CanonicalTransition{}, fmt.Errorf("memory: principal clearance L%d cannot open L%d trace %s#%d", principal.Level, r.Level, r.Shard, r.Seq)
	}
	raw := r.Data
	if len(raw) == 0 && r.LatticeEpoch > 0 {
		opened, err := s.unsealTraceRecord(ctx, r, principal)
		if err != nil {
			return protocol.CanonicalTransition{}, err
		}
		raw = opened
	}
	return decodeTraceForPack(raw)
}

// OpenTracePayload decrypts and Zstd-decompresses the optional side-payload for (shard, seq),
// verifying SHA-256 against PayloadSHA and enforcing MaxTraceDecompressedBytes.
func (s *Service) OpenTracePayload(ctx context.Context, shard string, seq int64, level int, principal policy.Principal) ([]byte, bool, error) {
	if s == nil || s.db == nil {
		return nil, false, errors.New("memory: service unavailable")
	}
	if principal.ID == "" {
		principal = ownerPrincipal()
	}
	if int(principal.Level) < level {
		return nil, false, fmt.Errorf("memory: principal clearance L%d cannot open L%d trace payload", principal.Level, level)
	}
	row, ok, err := s.db.GetTracePayload(shard, seq)
	if err != nil || !ok {
		return nil, false, err
	}
	zstdBytes := row.PayloadZstd
	if len(zstdBytes) == 0 && len(row.KeyedMeta) > 0 {
		var env lattice.SealedEnvelope
		if jErr := json.Unmarshal(row.KeyedMeta, &env); jErr != nil {
			return nil, false, jErr
		}
		opened, oErr := s.openLatticeEnvelope(ctx, &env, openPlaintextOpts{
			principal:    principal,
			disallowBorg: true,
		})
		if oErr != nil {
			return nil, false, oErr
		}
		zstdBytes = opened
	}
	dec, dErr := getTraceZstdDecoder()
	if dErr != nil {
		return nil, false, dErr
	}
	zr, rErr := zstd.NewReader(bytes.NewReader(zstdBytes), zstd.WithDecoderMaxMemory(MaxTraceDecompressedBytes))
	var raw []byte
	if rErr == nil {
		defer zr.Close()
		raw, rErr = io.ReadAll(io.LimitReader(zr, MaxTraceDecompressedBytes+1))
	} else {
		raw, rErr = dec.DecodeAll(zstdBytes, nil)
	}
	if rErr != nil {
		return nil, false, fmt.Errorf("memory: decompress trace payload: %w", rErr)
	}
	if len(raw) > MaxTraceDecompressedBytes {
		return nil, false, errors.New("memory: trace payload exceeds decompression safety cap")
	}
	if row.PayloadSHA != "" {
		sum := sha256.Sum256(raw)
		if !strings.EqualFold(hex.EncodeToString(sum[:]), row.PayloadSHA) {
			return nil, false, errors.New("memory: trace payload SHA-256 tamper detected")
		}
	}
	return raw, true, nil
}

func (s *Service) attachTraceViewPayload(ctx context.Context, r store.FragmentRecord, includePayloads bool, principal policy.Principal, tv *TraceView) error {
	if tv.Transition.PayloadDigest == "" {
		return nil
	}
	if !includePayloads {
		if _, found, _ := s.db.GetTracePayload(r.Shard, r.Seq); !found {
			tv.PayloadPruned = true
		}
		return nil
	}
	pBytes, found, pErr := s.OpenTracePayload(ctx, r.Shard, r.Seq, r.Level, principal)
	if pErr != nil {
		return pErr
	}
	if found {
		tv.Payload = string(pBytes)
	} else {
		tv.PayloadPruned = true
	}
	return nil
}

func (s *Service) hydrateTraceViews(ctx context.Context, recs []store.FragmentRecord, includePayloads bool, principal policy.Principal) ([]TraceView, error) {
	if principal.ID == "" {
		principal = ownerPrincipal()
	}
	out := make([]TraceView, 0, len(recs))
	for _, r := range recs {
		if int(principal.Level) < r.Level {
			continue
		}
		ct, err := s.OpenTraceTransition(ctx, r, principal)
		if err != nil {
			return nil, err
		}
		tv := TraceView{
			Seq:        r.Seq,
			Leaf:       r.Leaf,
			Level:      r.Level,
			AnchorTxID: r.AnchorTxID,
			Transition: ct,
		}
		if err := s.attachTraceViewPayload(ctx, r, includePayloads, principal, &tv); err != nil {
			return nil, err
		}
		out = append(out, tv)
	}
	return out, nil
}

// InspectNoteLineage walks SQLite `WITH RECURSIVE` trace_edges from Note (shard, seq) back through
// every upstream ClassTrace transition, decrypting and verifying the chain.
func (s *Service) InspectNoteLineage(ctx context.Context, shard string, seq int64, includePayloads bool, principal policy.Principal) ([]TraceView, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("memory: service unavailable")
	}
	recs, err := s.db.GetNoteLineage(shard, seq, 32)
	if err != nil {
		return nil, err
	}
	return s.hydrateTraceViews(ctx, recs, includePayloads, principal)
}

// InspectSessionTraces returns verified ClassTrace transitions for (shard, sessionID) in chronological order.
func (s *Service) InspectSessionTraces(ctx context.Context, shard, sessionID string, includePayloads bool, limit int, principal policy.Principal) ([]TraceView, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("memory: service unavailable")
	}
	recs, err := s.db.ListSessionTraces(shard, sessionID, limit)
	if err != nil {
		return nil, err
	}
	return s.hydrateTraceViews(ctx, recs, includePayloads, principal)
}

// ListSpaceTraceViews returns recent verified ClassTrace transitions in shard (newest first).
func (s *Service) ListSpaceTraceViews(ctx context.Context, shard string, includePayloads bool, limit int, principal policy.Principal) ([]TraceView, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("memory: service unavailable")
	}
	recs, err := s.db.ListSpaceTraces(shard, limit)
	if err != nil {
		return nil, err
	}
	return s.hydrateTraceViews(ctx, recs, includePayloads, principal)
}

// CompactTraces prunes old or oversized side-payloads in trace_payloads while keeping 100% of
// CanonicalTransition hash chains and Space Merkle proofs valid forever.
func (s *Service) CompactTraces(olderThan time.Duration, maxMB int64) (deletedRows int, freedBytes int64, err error) {
	if s == nil || s.db == nil {
		return 0, 0, errors.New("memory: service unavailable")
	}
	var cutoff int64
	if olderThan > 0 {
		cutoff = time.Now().Add(-olderThan).Unix()
	}
	maxBytes := int64(-1)
	if maxMB >= 0 {
		maxBytes = maxMB << 20
	}
	return s.db.CompactTracePayloads(cutoff, maxBytes)
}
