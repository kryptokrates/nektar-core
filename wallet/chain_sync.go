package wallet

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/spv"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/lightwebinc/bcommon/chaintoken"
	"github.com/lightwebinc/bcommon/guard"
	"github.com/lightwebinc/bcommon/nodeapi"

	"github.com/kryptokrates/nektar-core/sysutil"
)

const blockHeaderBytesLen = 80

// ChainBlockHeader represents an 80-byte BSV block header decoded for SPV verification.
type ChainBlockHeader struct {
	Version      uint32
	PreviousHash string
	MerkleRoot   string
	Time         uint32
	Bits         uint32
	Nonce        uint32
	Height       uint32
	Hash         string
}

// TxChainStatus summarizes the chain status of one transaction ID.
type TxChainStatus struct {
	TxID   string
	Status string // "mined" | "known" | "not_found"
	Depth  int
	Height uint32
}

// chainSync bridges lightwebinc/bcommon chain views, header trackers, and broadcasters
// to the embedded BRC-100 wallet engine without any go-wallet-toolbox or GORM dependencies.
type chainSync struct {
	cfg            Config
	txCache        *txLRU
	loadTxFromDB   func(ctx context.Context, txid string) *transaction.Transaction
	loadBeefFromDB func(ctx context.Context, txid string) (*transaction.Beef, error)
}

func newChainSync(cfg Config, cache *txLRU) *chainSync {
	return &chainSync{
		cfg:     cfg,
		txCache: cache,
	}
}

func (s *chainSync) hasBroadcaster() bool {
	return s.cfg.Broadcast != nil || s.cfg.Broadcaster != nil
}

func (s *chainSync) maxDepth() int {
	if s.cfg.MaxUnprovenDepth > 0 {
		return s.cfg.MaxUnprovenDepth
	}
	return DefaultMaxUnprovenDepth
}

func (s *chainSync) dbLoader(ctx context.Context) func(string) *transaction.Transaction {
	if s.loadTxFromDB == nil {
		return nil
	}
	return func(txid string) *transaction.Transaction {
		return s.loadTxFromDB(ctx, txid)
	}
}

func (s *chainSync) CurrentHeight(ctx context.Context) (uint32, error) {
	if s.cfg.Tracker == nil {
		return 0, ErrNoChain
	}
	h, err := s.cfg.Tracker.CurrentHeight(ctx)
	if err != nil {
		return 0, err
	}
	if h == 0 && !s.cfg.InMemoryStore {
		return 0, fmt.Errorf("%w: chain tracker reported height 0", ErrNoChain)
	}
	return h, nil
}

func (s *chainSync) IsValidRootForHeight(ctx context.Context, root *chainhash.Hash, height uint32) (bool, error) {
	if s.cfg.Tracker == nil {
		return false, ErrNoChain
	}
	return s.cfg.Tracker.IsValidRootForHeight(ctx, root, height)
}

func parseRawBlockHeader80(raw []byte, height uint32) (*ChainBlockHeader, error) {
	if len(raw) != blockHeaderBytesLen {
		return nil, fmt.Errorf("wallet: block header %d invalid length %d", height, len(raw))
	}
	var prevHash, merkleRoot chainhash.Hash
	copy(prevHash[:], raw[4:36])
	copy(merkleRoot[:], raw[36:68])
	h1 := sha256.Sum256(raw)
	h2 := sha256.Sum256(h1[:])
	var blkHash chainhash.Hash
	copy(blkHash[:], h2[:])
	return &ChainBlockHeader{
		Version:      binary.LittleEndian.Uint32(raw[0:4]),
		PreviousHash: prevHash.String(),
		MerkleRoot:   merkleRoot.String(),
		Time:         binary.LittleEndian.Uint32(raw[68:72]),
		Bits:         binary.LittleEndian.Uint32(raw[72:76]),
		Nonce:        binary.LittleEndian.Uint32(raw[76:80]),
		Height:       height,
		Hash:         blkHash.String(),
	}, nil
}

func (s *chainSync) ChainHeaderByHeight(ctx context.Context, height uint32) (*ChainBlockHeader, error) {
	if s.cfg.HeaderBytes != nil {
		raw, err := s.cfg.HeaderBytes(ctx, height)
		switch {
		case err != nil:
			if !s.cfg.InMemoryStore {
				return nil, fmt.Errorf("wallet: fetch header %d: %w", height, err)
			}
		case len(raw) != blockHeaderBytesLen:
			if !s.cfg.InMemoryStore {
				return nil, fmt.Errorf("wallet: header %d invalid length %d", height, len(raw))
			}
		default:
			hdr, pErr := parseRawBlockHeader80(raw, height)
			if pErr != nil && !s.cfg.InMemoryStore {
				return nil, pErr
			}
			if hdr != nil {
				return hdr, nil
			}
		}
	}
	if s.cfg.InMemoryStore {
		return syntheticChainHeader(height), nil
	}
	return nil, fmt.Errorf("%w: no raw block header source configured for height %d", ErrNoChain, height)
}

func (s *chainSync) NLockTimeIsFinal(ctx context.Context, txOrLockTime any) (bool, error) {
	const locktimeThreshold = uint32(500_000_000)
	var lockTime uint32
	switch v := txOrLockTime.(type) {
	case *transaction.Transaction:
		if v == nil {
			return true, nil
		}
		allFinal := true
		for _, in := range v.Inputs {
			if in.SequenceNumber != 0xffffffff {
				allFinal = false
				break
			}
		}
		if allFinal {
			return true, nil
		}
		lockTime = v.LockTime
	case uint32:
		lockTime = v
	case int:
		if v <= 0 {
			return true, nil
		}
		lockTime = uint32(v)
	default:
		return true, nil
	}
	if lockTime == 0 {
		return true, nil
	}
	if lockTime >= locktimeThreshold {
		return s.isTimestampLockTimeFinal(ctx, lockTime)
	}
	h, err := s.CurrentHeight(ctx)
	if err != nil {
		return false, err
	}
	return lockTime <= h, nil
}

func (s *chainSync) isTimestampLockTimeFinal(ctx context.Context, lockTime uint32) (bool, error) {
	if s.cfg.MedianTimePast != nil {
		mtp, err := s.cfg.MedianTimePast(ctx)
		if err != nil {
			return false, fmt.Errorf("wallet: median time past: %w", err)
		}
		return lockTime < mtp, nil
	}
	if mp, ok := s.cfg.Tracker.(spv.MedianTimePastProvider); ok {
		mtp, err := mp.MedianTimePast(ctx)
		if err != nil {
			return false, fmt.Errorf("wallet: median time past: %w", err)
		}
		return lockTime < mtp, nil
	}
	if s.cfg.InMemoryStore {
		return int64(lockTime) < time.Now().Unix(), nil
	}
	return false, fmt.Errorf("%w: no MedianTimePast header source configured for timestamp lockTime %d", ErrNoChain, lockTime)
}

func syntheticChainHeader(height uint32) *ChainBlockHeader {
	var prev uint32
	if height > 0 {
		prev = height - 1
	}
	return &ChainBlockHeader{
		Version:      1,
		PreviousHash: syntheticHashHex("block", prev),
		MerkleRoot:   syntheticHashHex("root", height),
		Time:         uint32(time.Now().Unix()),
		Bits:         0x1d00ffff,
		Nonce:        height,
		Height:       height,
		Hash:         syntheticHashHex("block", height),
	}
}

func syntheticHashHex(tag string, height uint32) string {
	var buf [16]byte
	copy(buf[:], tag)
	binary.LittleEndian.PutUint32(buf[12:], height)
	sum := sha256.Sum256(buf[:])
	return hex.EncodeToString(sum[:])
}

func (s *chainSync) verifyProofCandidate(ctx context.Context, txid string, txHash *chainhash.Hash, mp *transaction.MerklePath, h uint32) (*transaction.MerklePath, uint32, bool, error) {
	if mp == nil {
		return nil, 0, false, nil
	}
	if h == 0 {
		h = mp.BlockHeight
	}
	if txHash != nil && !chaintoken.MinimalPath(mp, *txHash) {
		if m, err := chaintoken.Minimal(mp, *txHash); err == nil {
			mp = m
		}
	}
	root, err := mp.ComputeRoot(txHash)
	if err != nil || root == nil {
		return nil, 0, false, nil //nolint:nilerr // malformed proof treated as unverified
	}
	valid, vErr := s.IsValidRootForHeight(ctx, root, h)
	if vErr != nil {
		return nil, 0, false, fmt.Errorf("wallet: verify root for %s at height %d: %w", txid, h, vErr)
	}
	if !valid {
		return nil, 0, false, nil
	}
	return mp, h, true, nil
}

// lookupProof resolves a MerklePath for txid and ALWAYS verifies ComputeRoot + IsValidRootForHeight
// against the configured witnessed ChainTracker before returning ok=true.
func (s *chainSync) lookupProof(ctx context.Context, txid string) (*transaction.MerklePath, uint32, bool, error) {
	if s.cfg.Tracker == nil {
		return nil, 0, false, ErrNoChain
	}
	txHash, hErr := chainhash.NewHashFromHex(txid)
	if hErr != nil {
		return nil, 0, false, fmt.Errorf("wallet: invalid txid %q: %w", txid, hErr)
	}

	if mp, h, ok, err := s.lookupProofLocal(ctx, txid, txHash); ok || err != nil {
		return mp, h, ok, err
	}

	if s.cfg.ProofLookup != nil {
		mp, h, ok, err := s.cfg.ProofLookup(ctx, txid)
		if err != nil || !ok || mp == nil {
			return nil, 0, false, err
		}
		return s.verifyProofCandidate(ctx, txid, txHash, mp, h)
	}

	var lastErr error
	if s.cfg.Broadcaster != nil {
		mp, h, ok, bErr, stopFallback := s.lookupProofBroadcaster(ctx, txid, txHash)
		if ok || stopFallback {
			return mp, h, ok, bErr
		}
		if bErr != nil {
			lastErr = bErr
		}
	}
	if s.cfg.Chain != nil {
		mp, h, ok, cErr, clearLastErr := s.lookupProofChain(ctx, txid, txHash)
		if ok {
			return mp, h, true, nil
		}
		if clearLastErr {
			lastErr = nil
		} else if cErr != nil {
			lastErr = cErr
		}
	}
	return nil, 0, false, lastErr
}

func (s *chainSync) lookupProofLocal(ctx context.Context, txid string, txHash *chainhash.Hash) (*transaction.MerklePath, uint32, bool, error) {
	if s.txCache != nil {
		if cachedTx, ok := s.txCache.Get(txid); ok && cachedTx != nil && cachedTx.MerklePath != nil {
			vmp, vh, valid, vErr := s.verifyProofCandidate(ctx, txid, txHash, cachedTx.MerklePath, cachedTx.MerklePath.BlockHeight)
			if valid || vErr != nil {
				return vmp, vh, valid, vErr
			}
		}
	}
	if s.loadTxFromDB == nil {
		return nil, 0, false, nil
	}
	dbTx := s.loadTxFromDB(ctx, txid)
	if dbTx == nil || dbTx.MerklePath == nil {
		return nil, 0, false, nil
	}
	vmp, vh, valid, vErr := s.verifyProofCandidate(ctx, txid, txHash, dbTx.MerklePath, dbTx.MerklePath.BlockHeight)
	if vErr != nil {
		return nil, 0, false, vErr
	}
	if valid {
		if s.txCache != nil {
			s.txCache.Put(txid, dbTx)
		}
		return vmp, vh, true, nil
	}
	return nil, 0, false, nil
}

type mempoolAwareProofBroadcaster interface {
	ProofWithMempool(ctx context.Context, txid string) (mp *transaction.MerklePath, height uint32, state uint8, err error)
}

//nolint:revive // internal helper separating tracker/not-mined answers from fallback errors
func (s *chainSync) lookupProofBroadcaster(ctx context.Context, txid string, txHash *chainhash.Hash) (*transaction.MerklePath, uint32, bool, error, bool) {
	var (
		mp           *transaction.MerklePath
		h            uint32
		found        bool
		knownUnmined bool
		err          error
	)
	if mb, ok := s.cfg.Broadcaster.(mempoolAwareProofBroadcaster); ok {
		var st uint8
		mp, h, st, err = mb.ProofWithMempool(ctx, txid)
		found = st == 1
		knownUnmined = st == 2
	} else {
		mp, h, found, err = s.cfg.Broadcaster.Proof(ctx, txid)
	}
	if knownUnmined {
		// Broadcaster authoritatively confirmed the tx is live in mempool (not mined):
		// skip rate-limited WoC Chain.Proof fallback.
		return nil, 0, false, nil, true
	}
	if err != nil {
		if errors.Is(err, nodeapi.ErrNotMined) {
			return nil, 0, false, nil, true
		}
		return nil, 0, false, err, false
	}
	if !found || mp == nil {
		return nil, 0, false, nil, false
	}
	vmp, vh, ok, vErr := s.verifyProofCandidate(ctx, txid, txHash, mp, h)
	if vErr != nil {
		return nil, 0, false, vErr, true
	}
	return vmp, vh, ok, nil, false
}

//nolint:revive // internal helper separating authoritative not-mined from transport errors
func (s *chainSync) lookupProofChain(ctx context.Context, txid string, txHash *chainhash.Hash) (*transaction.MerklePath, uint32, bool, error, bool) {
	mp, h, err := s.cfg.Chain.Proof(ctx, txid)
	switch {
	case err == nil && mp != nil:
		vmp, vh, ok, vErr := s.verifyProofCandidate(ctx, txid, txHash, mp, h)
		if vErr != nil {
			return nil, 0, false, vErr, false
		}
		return vmp, vh, ok, nil, false
	case err == nil || errors.Is(err, nodeapi.ErrNotMined):
		return nil, 0, false, nil, true
	default:
		return nil, 0, false, err, false
	}
}

func (s *chainSync) GetBEEF(ctx context.Context, txID string, _ []string) (*transaction.Beef, error) {
	if s.loadBeefFromDB != nil {
		if b, err := s.loadBeefFromDB(ctx, txID); err == nil && b != nil {
			if tx := b.FindTransaction(txID); tx != nil {
				hydrateInputs(tx, b, s.txCache, s.dbLoader(ctx), 0, s.maxDepth())
				return b, nil
			}
		}
	}
	if s.cfg.WoC != nil {
		if b, ok := s.fetchWoCBEEF(ctx, txID); ok {
			return b, nil
		}
	}
	tx, err := s.fetchHydratedTx(ctx, txID, make(map[string]bool), 0)
	if err != nil {
		return nil, err
	}
	beef, err := transaction.NewBeefFromTransaction(tx)
	if err != nil {
		return nil, fmt.Errorf("wallet: assemble complete BEEF for %s: %w", txID, err)
	}
	return beef, nil
}

// fetchWoCBEEF attempts a single-request BEEF fetch from WhatsOnChain (`/tx/{txid}/beef`),
// avoiding recursive parent-by-parent HTTP walks and rate-limit bursts on external deposits.
func (s *chainSync) fetchWoCBEEF(ctx context.Context, txID string) (*transaction.Beef, bool) {
	if s.cfg.WoC == nil || len(txID) != 64 {
		return nil, false
	}
	netSeg := "test"
	if s.cfg.Mainnet {
		netSeg = "main"
	}
	if s.cfg.WoC.Network != "" {
		netSeg = s.cfg.WoC.Network
	}
	base := strings.TrimRight(s.cfg.WoC.Base, "/")
	if base == "" {
		base = fmt.Sprintf("https://api.whatsonchain.com/v1/bsv/%s", netSeg)
	}
	cli := s.cfg.WoC.Client
	if cli == nil {
		netName := "testnet"
		if s.cfg.Mainnet {
			netName = "main"
		}
		cli = sysutil.SafeHTTPClientForNetwork(netName, 12*time.Second)
	}
	resp, err := doWoCGetWithRetry(ctx, cli, base+"/tx/"+txID+"/beef", s.cfg.WoC.Key)
	if err != nil || resp == nil {
		return nil, false
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil || len(body) == 0 {
		return nil, false
	}
	rawBeef, err := hex.DecodeString(strings.TrimSpace(string(body)))
	if err != nil || len(rawBeef) == 0 {
		return nil, false
	}
	b, tx, _, err := guard.ParseBEEF(rawBeef, guard.DefaultBound)
	if err != nil || b == nil {
		return nil, false
	}
	if tx == nil {
		tx = b.FindTransaction(txID)
	}
	if tx == nil || !strings.EqualFold(tx.TxID().String(), txID) {
		return nil, false
	}
	hydrateInputs(tx, b, s.txCache, s.dbLoader(ctx), 0, s.maxDepth())
	return b, true
}

func (s *chainSync) fetchHydratedTx(ctx context.Context, txID string, visiting map[string]bool, depth int) (*transaction.Transaction, error) {
	if visiting[txID] {
		return nil, fmt.Errorf("wallet: cycle in tx ancestry at %s", txID)
	}
	if depth > s.maxDepth() {
		return nil, fmt.Errorf("%w: ancestor depth exceeds %d at %s", ErrDepthExceeded, s.maxDepth(), txID)
	}
	visiting[txID] = true
	defer delete(visiting, txID)

	tx, err := s.loadOrFetchTx(ctx, txID)
	if err != nil {
		return nil, err
	}
	if tx.MerklePath == nil && s.cfg.Tracker != nil {
		mp, _, found, lErr := s.lookupProof(ctx, txID)
		if lErr != nil {
			return nil, fmt.Errorf("wallet: lookup proof %s: %w", txID, lErr)
		}
		if found && mp != nil {
			tx.MerklePath = mp
		}
	}
	if tx.MerklePath != nil {
		if s.txCache != nil {
			s.txCache.Put(txID, tx)
		}
		return tx, nil
	}
	for i, in := range tx.Inputs {
		if in == nil || in.SourceTXID == nil {
			return nil, fmt.Errorf("wallet: tx %s input %d missing source txid", txID, i)
		}
		if in.SourceTransaction != nil && in.SourceTransaction.MerklePath != nil {
			continue
		}
		pid := in.SourceTXID.String()
		ptx, pErr := s.fetchHydratedTx(ctx, pid, visiting, depth+1)
		if pErr != nil {
			return nil, fmt.Errorf("wallet: hydrate parent %s of %s: %w", pid, txID, pErr)
		}
		in.SourceTransaction = ptx
	}
	if s.txCache != nil {
		s.txCache.Put(txID, tx)
	}
	return tx, nil
}

func (s *chainSync) loadOrFetchTx(ctx context.Context, txID string) (*transaction.Transaction, error) {
	if s.txCache != nil {
		if tx, ok := s.txCache.Get(txID); ok && tx != nil {
			return tx, nil
		}
	}
	if s.loadTxFromDB != nil {
		if tx := s.loadTxFromDB(ctx, txID); tx != nil {
			return tx, nil
		}
	}
	if s.cfg.Chain == nil {
		return nil, fmt.Errorf("wallet: tx %s not found locally and no chain client configured", txID)
	}
	raw, err := s.cfg.Chain.TxRaw(ctx, txID)
	if err != nil || len(raw) == 0 {
		return nil, fmt.Errorf("wallet: fetch tx %s: %w", txID, err)
	}
	parsed, err := guard.ParseTransaction(raw, guard.DefaultBound)
	if err != nil {
		return nil, fmt.Errorf("wallet: parse tx %s: %w", txID, err)
	}
	if parsed.TxID().String() != txID {
		return nil, fmt.Errorf("wallet: fetched txid mismatch: got %s want %s", parsed.TxID().String(), txID)
	}
	return parsed, nil
}

// GetStatusForTxIDs resolves chain status for txIDs without trusting RAM txCache.
func (s *chainSync) GetStatusForTxIDs(ctx context.Context, txIDs []string) ([]TxChainStatus, error) {
	if s.cfg.Tracker == nil {
		return nil, ErrNoChain
	}
	tip, err := s.CurrentHeight(ctx)
	if err != nil {
		return nil, fmt.Errorf("wallet: current height for status check: %w", err)
	}
	if s.cfg.Chain == nil && s.cfg.ProofLookup == nil && !s.cfg.InMemoryStore {
		return nil, fmt.Errorf("%w: no chain source configured for tx status", ErrNoChain)
	}

	type slot struct {
		st  TxChainStatus
		ok  bool
		err error
	}
	slots := make([]slot, len(txIDs))
	workers := min(16, max(1, len(txIDs)))
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup
	for idx, id := range txIDs {
		if ctx.Err() != nil {
			slots[idx] = slot{err: ctx.Err()}
			break
		}
		wg.Add(1)
		go func(i int, txID string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				slots[i] = slot{err: ctx.Err()}
				return
			}
			st, ok, sErr := s.statusForSingleTxID(ctx, tip, txID)
			slots[i] = slot{st: st, ok: ok, err: sErr}
		}(idx, id)
	}
	wg.Wait()

	out := make([]TxChainStatus, 0, len(txIDs))
	var firstErr error
	for _, sl := range slots {
		if sl.ok {
			out = append(out, sl.st)
		} else if sl.err != nil && firstErr == nil {
			firstErr = sl.err
		}
	}
	if len(out) == 0 && firstErr != nil {
		return nil, firstErr
	}
	return out, nil
}

func (s *chainSync) statusForSingleTxID(ctx context.Context, tip uint32, txID string) (TxChainStatus, bool, error) {
	mp, h, ok, pErr := s.lookupProof(ctx, txID)
	if pErr != nil {
		return TxChainStatus{}, false, pErr
	}
	if ok && mp != nil {
		if h == 0 {
			h = mp.BlockHeight
		}
		if tip < h {
			return TxChainStatus{}, false, fmt.Errorf("wallet: witnessed tip %d trails proof height %d for %s", tip, h, txID)
		}
		return TxChainStatus{
			TxID:   txID,
			Status: "mined",
			Depth:  int(tip-h) + 1,
			Height: h,
		}, true, nil
	}
	if s.cfg.Chain == nil {
		if s.cfg.InMemoryStore {
			return TxChainStatus{TxID: txID, Status: "not_found"}, true, nil
		}
		return TxChainStatus{}, false, fmt.Errorf("%w: cannot check mempool presence for %s without chain client", ErrNoChain, txID)
	}
	raw, rErr := s.cfg.Chain.TxRaw(ctx, txID)
	if rErr == nil && len(raw) > 0 {
		parsed, parseErr := guard.ParseTransaction(raw, guard.DefaultBound)
		if parseErr != nil || parsed.TxID().String() != txID {
			return TxChainStatus{}, false, fmt.Errorf("wallet: raw tx hash mismatch for %s", txID)
		}
		return TxChainStatus{TxID: txID, Status: "known", Depth: 0}, true, nil
	}
	if s.cfg.InMemoryStore {
		return TxChainStatus{TxID: txID, Status: "not_found"}, true, nil
	}
	if rErr != nil {
		return TxChainStatus{}, false, fmt.Errorf("wallet: status lookup %s unconfirmed by single host: %w", txID, rErr)
	}
	return TxChainStatus{}, false, fmt.Errorf("wallet: status lookup %s returned empty raw tx", txID)
}

func findMinedParentTx(pid string, cache *txLRU, loader func(string) *transaction.Transaction) *transaction.Transaction {
	if cache != nil {
		if ctx, ok := cache.Get(pid); ok && ctx != nil && ctx.MerklePath != nil {
			return ctx
		}
	}
	if loader == nil {
		return nil
	}
	ltx := loader(pid)
	if ltx == nil || ltx.MerklePath == nil {
		return nil
	}
	if cache != nil {
		cache.Put(pid, ltx)
	}
	return ltx
}

func resolveParentTx(pid string, beef *transaction.Beef, cache *txLRU, loader func(string) *transaction.Transaction) *transaction.Transaction {
	if beef != nil {
		if ptx := beef.FindTransaction(pid); ptx != nil {
			return ptx
		}
	}
	if cache != nil {
		if ptx, ok := cache.Get(pid); ok && ptx != nil {
			return ptx
		}
	}
	if loader != nil {
		return loader(pid)
	}
	return nil
}

func hydrateInputs(tx *transaction.Transaction, beef *transaction.Beef, cache *txLRU, loader func(string) *transaction.Transaction, depth, maxDepth int) {
	if maxDepth <= 0 {
		maxDepth = DefaultMaxUnprovenDepth
	}
	if tx == nil || depth > maxDepth {
		return
	}
	for _, in := range tx.Inputs {
		if in == nil || in.SourceTXID == nil {
			continue
		}
		pid := in.SourceTXID.String()
		if in.SourceTransaction != nil {
			if in.SourceTransaction.MerklePath != nil {
				continue
			}
			// Replace stale unmined parent pointer if a newly mined copy (with MerklePath)
			// now exists in cache or DB so AtomicBEEF prunes confirmed ancestry and resets depth.
			if fresh := findMinedParentTx(pid, cache, loader); fresh != nil {
				in.SourceTransaction = fresh
				continue
			}
			hydrateInputs(in.SourceTransaction, beef, cache, loader, depth+1, maxDepth)
			continue
		}
		ptx := resolveParentTx(pid, beef, cache, loader)
		if ptx == nil {
			continue
		}
		in.SourceTransaction = ptx
		if ptx.MerklePath == nil {
			hydrateInputs(ptx, beef, cache, loader, depth+1, maxDepth)
		}
	}
}

func normalizeHeaderBlockHash(hdr *ChainBlockHeader, h uint32, inMemory bool) (string, error) {
	if hdr != nil && len(hdr.Hash) == 64 {
		return hdr.Hash, nil
	}
	if inMemory {
		return syntheticHashHex("block", h), nil
	}
	return "", fmt.Errorf("wallet: missing verified block hash at height %d", h)
}

func rootsAgree(hdr *ChainBlockHeader, rootHex string, inMemory bool) bool {
	if inMemory || hdr == nil {
		return true
	}
	return strings.EqualFold(hdr.MerkleRoot, rootHex)
}
