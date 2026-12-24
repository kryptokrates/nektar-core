package memengine

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/store"
	nwallet "github.com/kryptokrates/nektar-core/wallet"
)

const (
	blogsAuditStateKVKey   = "blogs_audit_state_v1"
	blogsAuditPostageKVKey = "blogs_audit_postage_v1"
)

// SetAuditPublish wires an overlay publisher (e.g. Hub or remote Spine `/submit`) so `blogs`
// funding trees, `blb\x01` batches, and `bla\x01` interval anchors propagate onto `tm_log_<stream>`.
func (s *Service) SetAuditPublish(fn func(ctx context.Context, topic string, beef []byte) error) {
	if s == nil {
		return
	}
	s.auditMu.Lock()
	s.auditPublish = fn
	s.auditMu.Unlock()
}

// SetAuditStream overrides the LightBSV `blogs` stream name used by AuditStream
// (for example, aligning with a Hub's advertised `DefaultBlogsStream()`).
func (s *Service) SetAuditStream(stream string) {
	if s == nil {
		return
	}
	norm := bstack.NormalizeBlogsStream(stream)
	var old *bstack.BlogsStreamProducer
	s.auditMu.Lock()
	if s.auditStreamName != norm {
		old = s.auditStream
		s.auditStreamName = norm
		s.auditStream = nil
	}
	s.auditMu.Unlock()
	if old != nil {
		cCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = old.Close(cCtx)
		cancel()
	}
}

// AuditStream lazily opens and returns the node's LightBSV `blogs` audit stream producer.
func (s *Service) AuditStream() (*bstack.BlogsStreamProducer, error) {
	if s == nil || s.port == nil || s.db == nil {
		return nil, errors.New("memory: chain port and store required for blogs audit stream")
	}
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	if s.auditStream != nil {
		return s.auditStream, nil
	}
	streamName := s.auditStreamName
	if streamName == "" {
		streamName = bstack.NormalizeBlogsStream("nektar")
	}
	prod, err := bstack.NewBlogsStreamProducer(bstack.BlogsStreamConfig{
		Stream:         streamName,
		IdentityPubHex: s.port.IdentityPubHex(),
		Wallet:         s.port.WalletInterface(),
		FundTree: func(ctx context.Context, fundLock *script.Script, count int) (*transaction.Transaction, *transaction.MerklePath, uint32, error) {
			if count <= 0 {
				count = bstack.DefaultBlogsTreeWidth
			}
			outs := bstack.BuildCarrierTreeOutputs(fundLock, count, bstack.DefaultBlogsFundingSats)
			spec := &nwallet.OutputTagSpec{
				Basket:             nwallet.BasketCarriers,
				Tags:               []string{"blogs", "slot"},
				CustomInstructions: fmt.Sprintf(`{"v":1,"kind":"blogs-slot","width":%d}`, count),
				ApplyToAll:         true,
			}
			tx, _, feeSats, spendSats, fErr := s.port.BuildFundedTxWithBasket(ctx, outs, "nektar blogs audit funding tree", []string{"blogs", "audit"}, spec)
			if fErr != nil {
				return nil, nil, 0, fErr
			}
			if _, fErr = s.port.Broadcast(ctx, tx, feeSats, spendSats); fErr != nil {
				return nil, nil, 0, fErr
			}
			var mp *transaction.MerklePath
			var h uint32
			if tx.MerklePath != nil {
				mp = tx.MerklePath
				h = mp.BlockHeight
			}
			return tx, mp, h, nil
		},
		SettleAnchor: func(ctx context.Context, tx *transaction.Transaction) (*transaction.MerklePath, uint32, error) {
			var inSats uint64
			for _, in := range tx.Inputs {
				if src := in.SourceTxOutput(); src != nil {
					inSats += src.Satoshis
				}
			}
			var outSats uint64
			for _, out := range tx.Outputs {
				if out != nil {
					outSats += out.Satoshis
				}
			}
			var feeSats uint64
			if inSats > outSats {
				feeSats = inSats - outSats
			}
			if _, bErr := s.port.Broadcast(ctx, tx, feeSats, inSats); bErr != nil {
				return nil, 0, bErr
			}
			if tx.MerklePath == nil {
				return nil, 0, errors.New("memory: blogs interval anchor awaits mined MerklePath")
			}
			return tx.MerklePath, tx.MerklePath.BlockHeight, nil
		},
		VerifyRoot: func(ctx context.Context, root *chainhash.Hash, height uint32) bool {
			if s.port.Tracker() == nil {
				return true
			}
			ok, vErr := s.port.Tracker().IsValidRootForHeight(ctx, root, height)
			return vErr == nil && ok
		},
		PublishTopic: func(ctx context.Context, topic string, beef []byte) error {
			s.auditMu.RLock()
			pubFn := s.auditPublish
			s.auditMu.RUnlock()
			if pubFn == nil {
				return nil
			}
			return pubFn(ctx, topic, beef)
		},
		LoadState: func() (bstack.PersistedBlogsStreamState, bool) {
			var st bstack.PersistedBlogsStreamState
			ok, lErr := s.db.GetJSON(blogsAuditStateKVKey, &st)
			return st, lErr == nil && ok
		},
		SaveState: func(st bstack.PersistedBlogsStreamState) error {
			return s.db.SetJSON(blogsAuditStateKVKey, st)
		},
		LoadPostage: func() (bstack.PersistedCarrierTrees, bool) {
			var st bstack.PersistedCarrierTrees
			ok, lErr := s.db.GetJSON(blogsAuditPostageKVKey, &st)
			return st, lErr == nil && ok
		},
		SavePostage: func(st bstack.PersistedCarrierTrees) error {
			return s.db.SetJSON(blogsAuditPostageKVKey, st)
		},
		LookupProofLocal:     s.port.ProofLocal,
		PostageFlushInterval: 100 * time.Millisecond,
		BatchWindow:          50 * time.Millisecond,
		MaxBatchLines:        256,
	})
	if err != nil {
		return nil, err
	}
	s.auditStream = prod
	return prod, nil
}

// HasAuditPublisher reports whether an external LightBSV `blogs` topic publisher is attached.
func (s *Service) HasAuditPublisher() bool {
	if s == nil {
		return false
	}
	s.auditMu.RLock()
	ok := s.auditPublish != nil
	s.auditMu.RUnlock()
	return ok
}

func (s *Service) hasAuditPublisher() bool { return s.HasAuditPublisher() }

// AppendAuditEvent appends a canonical JSONL audit record onto the node's LightBSV `blogs` stream
// (`blb\x01` carrier batch on `tm_log_nektar_nektarlogs`) and optionally flushes a mined `bla\x01`
// RFC 6962 interval anchor token (`flushAnchor == true`).
func (s *Service) AppendAuditEvent(ctx context.Context, payload any, flushAnchor bool) (*bstack.BlogsBatchResult, *bstack.BlogsAnchorResult, error) {
	if s != nil && s.port != nil && !flushAnchor && !s.hasAuditPublisher() {
		if netName := s.port.Network(); netName == "main" || netName == "testnet" {
			return nil, nil, nil
		}
	}
	prod, err := s.AuditStream()
	if err != nil {
		return nil, nil, err
	}
	batchRes, err := prod.AppendJSONLine(ctx, payload)
	if err != nil {
		return nil, nil, err
	}
	if !flushAnchor {
		return batchRes, nil, nil
	}
	anchorRes, err := prod.FlushAnchor(ctx)
	if err != nil {
		return batchRes, nil, err
	}
	return batchRes, anchorRes, nil
}

// EnqueueAuditEvent queues a canonical JSONL audit record into the node's bounded 50ms / 256-line
// LightBSV `blogs` batch buffer so HFT settlement paths never block on per-event carrier minting or SQLite writes.
func (s *Service) EnqueueAuditEvent(ctx context.Context, payload any) error {
	if s == nil || !s.hasAuditPublisher() {
		return nil
	}
	prod, err := s.AuditStream()
	if err != nil {
		return err
	}
	return prod.EnqueueJSONLine(ctx, payload)
}

func (s *Service) closeAuditStream() {
	if s == nil {
		return
	}
	s.auditMu.Lock()
	prod := s.auditStream
	s.auditStream = nil
	s.auditMu.Unlock()
	if prod != nil {
		cCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = prod.Close(cCtx)
		cancel()
	}
}

// CommitSystemAuditRecord commits a signed canonical JSON law/receipt record into a reserved
// Memory-as-Law shard (__policies__, __ontology__, or __receipts__), preserving per-fragment
// prev_leaf/chain_hash lineage and optional NektarAnchor.Append() singleton anchoring.
func (s *Service) CommitSystemAuditRecord(
	ctx context.Context,
	shard string,
	class string,
	payload any,
	autoAnchor bool,
) (*store.FragmentRecord, *store.BatchAnchor, error) {
	return s.CommitSystemAuditRecordAtLevel(ctx, shard, class, 0, payload, autoAnchor)
}

// CommitSystemAuditRecordAtLevel commits a signed canonical JSON law/receipt record at clearance
// level (0 = public law; >0 = CLKA-sealed classified law) into a reserved Memory-as-Law shard.
func (s *Service) CommitSystemAuditRecordAtLevel(
	ctx context.Context,
	shard string,
	class string,
	level int,
	payload any,
	autoAnchor bool,
) (*store.FragmentRecord, *store.BatchAnchor, error) {
	if s == nil || s.db == nil {
		return nil, nil, errors.New("memory: nil service or store")
	}
	if !IsSystemShard(shard) {
		return nil, nil, fmt.Errorf("memory: %q is not a reserved Memory-as-Law shard", shard)
	}
	if level < 0 || level > 100 {
		return nil, nil, fmt.Errorf("memory: system audit level %d out of [0, 100]", level)
	}
	if class == "" {
		class = "audit"
	}
	data, err := core.CanonicalJSON(payload)
	if err != nil {
		return nil, nil, fmt.Errorf("memory: canonicalize system shard payload: %w", err)
	}

	if s.port == nil {
		return nil, nil, errors.New("memory: signing port unavailable for system audit record")
	}
	signerPubHex, signerEpoch := s.activeSignerIdentity(ctx)
	if signerPubHex == "" {
		return nil, nil, errors.New("memory: signing public key unavailable for system audit record")
	}
	now := time.Now().Unix()
	prov := core.Provenance{
		Source:      "system:" + shard + ":" + class,
		Time:        now,
		ModelID:     s.modelID.Provider + "/" + s.modelID.Release,
		SignerPub:   signerPubHex,
		SignerEpoch: signerEpoch,
	}
	sigBytes, sErr := s.port.SignDigest(ctx, core.ProvenanceDigest(data, prov))
	if sErr != nil {
		return nil, nil, fmt.Errorf("memory: sign %s provenance: %w", shard, sErr)
	}
	prov.Signature = sigBytes
	provBytes := core.SerializeProvenance(prov)
	hdp := core.ComputeHDPV2(data, prov)
	hdpHex := core.ToHex(hdp)
	mpe, mErr := buildCommittedFragmentMPE(fragmentMPESpec{
		shard:       shard,
		hdpHex:      hdpHex,
		prov:        prov,
		level:       level,
		class:       class,
		dataHashHex: core.ToHex(core.SHA256(data)),
	})
	if mErr != nil || mpe == nil {
		return nil, nil, fmt.Errorf("memory: build %s MPE: %w", shard, mErr)
	}
	rec := store.FragmentRecord{
		Shard:      shard,
		HDP:        hdpHex,
		MPERoot:    mpe.RootHex,
		Data:       data,
		Provenance: provBytes,
		Level:      level,
		Class:      class,
		Public:     level == 0,
		BatchN:     -1,
		LeafIndex:  -1,
		CreatedAt:  now,
	}
	if level > 0 {
		if err := s.sealRememberFragment(ctx, RememberInput{
			Shard: shard,
			Level: level,
			Class: class,
		}, hdp, data, true, &rec); err != nil {
			return nil, nil, err
		}
	}
	leaf := core.ComputeLeaf(core.Fragment{
		Data:       rec.Data,
		Ciphertext: rec.Ciphertext,
		Provenance: prov,
		HDP:        hdp,
		MPERoot:    mpe.Root,
		Level:      level,
		Public:     level == 0,
	})
	rec.Leaf = core.ToHex(leaf)
	stored, dedup, err := s.db.AppendFragment(rec)
	if err != nil {
		return nil, nil, fmt.Errorf("memory: append %s fragment: %w", shard, err)
	}
	var batch *store.BatchAnchor
	if autoAnchor && s.port != nil {
		batch, err = s.AnchorShard(ctx, shard)
		if err != nil {
			return &stored, nil, err
		}
	} else if !dedup {
		s.notifyRemember(shard)
	}
	return &stored, batch, nil
}

// ListUserShards returns all non-system Rules / Space shards present in SQLite.
func (s *Service) ListUserShards() ([]string, error) {
	if s == nil || s.db == nil {
		return nil, nil
	}
	all, err := s.db.ListShards()
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(all))
	for _, sh := range all {
		if !IsSystemShard(sh) {
			out = append(out, sh)
		}
	}
	return out, nil
}
