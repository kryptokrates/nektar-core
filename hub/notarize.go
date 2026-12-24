package hub

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	lru "github.com/hashicorp/golang-lru/v2"
	"github.com/lightwebinc/bcommon/guard"
	"golang.org/x/time/rate"

	"github.com/kryptokrates/nektar-core/chain"
	"github.com/kryptokrates/nektar-core/contracts"
	"github.com/kryptokrates/nektar-core/core"
	nwallet "github.com/kryptokrates/nektar-core/wallet"

	"github.com/kryptokrates/nektar-core/merkle"
	"github.com/kryptokrates/nektar-core/protocol"
)

const (
	defaultNotarizeBatchWindow        = 20 * time.Second
	maxNotarizeBatchLeaves            = 512
	maxNotarizeProofCache             = 4096
	minSponsoredNotarizeSpendableSats = 280
)

var errNotarizerInsufficientFunds = errors.New("wallet: insufficient spendable funds")

// NotarizeRootRequest is the strict zero-plaintext request accepted by `POST /v1/notarize/root`.
// Any unknown JSON field is rejected fail-closed so user plaintext or Space metadata never enters the Hub.
type NotarizeRootRequest struct {
	SpaceMerkleRoot string `json:"spaceMerkleRoot"`
	SpaceBatchSize  uint64 `json:"spaceBatchSize"`
	SpaceBatchSig   string `json:"spaceBatchSig"`
	SubmitterPub    string `json:"submitterPub"`
}

// NotarizeRootResponse returns the Hub's 0x03-domain-separated NektarAnchor SPV proof and signed authorship.
type NotarizeRootResponse struct {
	OK            bool                        `json:"ok"`
	HubLeaf       string                      `json:"hubLeaf"`
	TxID          string                      `json:"txid"`
	HubProof      contracts.ProofBundle       `json:"hubProof"`
	HubAuthorship *contracts.AnchorAuthorship `json:"hubAuthorship"`
}

type pendingNotarizeItem struct {
	hubLeafHex   string
	hubLeafBytes []byte
	doneCh       chan notarizeItemResult
}

type notarizeItemResult struct {
	resp NotarizeRootResponse
	err  error
}

type hubSponsoredNotarizer struct {
	mu               sync.Mutex
	wg               sync.WaitGroup
	port             *chain.Port
	batchWindow      time.Duration
	reserveFloorSats uint64
	closed           bool
	pending          []*pendingNotarizeItem
	pendingByHx      map[string]*pendingNotarizeItem
	timer            *time.Timer
	proofCache       *lru.Cache[string, NotarizeRootResponse]
	callerLimit      *lru.Cache[string, *rate.Limiter]
	batchSeq         uint64
	lastAnchorTx     *transaction.Transaction
	lastAnchorState  *contracts.AnchorState
	lastAnchorTxID   string
	lastAnchorBEEF   []byte
}

func newHubSponsoredNotarizer(port *chain.Port, batchWindow time.Duration, reserveFloorSats uint64) *hubSponsoredNotarizer {
	if batchWindow <= 0 {
		batchWindow = defaultNotarizeBatchWindow
	}
	pc, _ := lru.New[string, NotarizeRootResponse](maxNotarizeProofCache)
	cl, _ := lru.New[string, *rate.Limiter](2048)
	return &hubSponsoredNotarizer{
		port:             port,
		batchWindow:      batchWindow,
		reserveFloorSats: reserveFloorSats,
		pendingByHx:      make(map[string]*pendingNotarizeItem),
		proofCache:       pc,
		callerLimit:      cl,
	}
}

// SetSponsoredNotarizerPort enables Zero-Wallet Sponsored Notarization (`POST /v1/notarize/root`)
// backed by port's BSV wallet and SpendGuard, coalescing 32-byte Space roots over batchWindow.
func (n *Node) SetSponsoredNotarizerPort(port *chain.Port, batchWindow time.Duration) {
	n.SetSponsoredNotarizerPortWithFloor(port, batchWindow, 0)
}

// SetSponsoredNotarizerPortWithFloor enables Zero-Wallet Sponsored Notarization while enforcing
// an explicit sponsor treasury reserve floor (fail-closed) in satoshis.
func (n *Node) SetSponsoredNotarizerPortWithFloor(port *chain.Port, batchWindow time.Duration, reserveFloorSats uint64) {
	if n == nil {
		return
	}
	n.mu.Lock()
	old := n.notarizer
	if port == nil {
		n.notarizer = nil
	} else {
		n.notarizer = newHubSponsoredNotarizer(port, batchWindow, reserveFloorSats)
	}
	n.mu.Unlock()
	if old != nil {
		old.Close()
	}
}

func (s *hubSponsoredNotarizer) Close() {
	if s == nil {
		return
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	if s.timer != nil {
		s.timer.Stop()
		s.timer = nil
	}
	items := s.pending
	s.pending = nil
	clear(s.pendingByHx)
	s.mu.Unlock()

	for _, it := range items {
		select {
		case it.doneCh <- notarizeItemResult{err: errors.New("hub notarizer shutting down")}:
		default:
		}
	}
	s.wg.Wait()
}

func (s *hubSponsoredNotarizer) allowCaller(callerKey string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.callerLimit == nil {
		return true
	}
	lim, ok := s.callerLimit.Get(callerKey)
	if !ok || lim == nil {
		// 20 sponsored batch roots per minute per BRC-104 identity (burst 10).
		lim = rate.NewLimiter(rate.Every(3*time.Second), 10)
		s.callerLimit.Add(callerKey, lim)
	}
	return lim.Allow()
}

func validateNotarizeRootRequest(body []byte) (NotarizeRootRequest, []byte, error) {
	var req NotarizeRootRequest
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return req, nil, fmt.Errorf("invalid notarize payload: %w", err)
	}
	req.SpaceMerkleRoot = strings.ToLower(strings.TrimSpace(req.SpaceMerkleRoot))
	req.SpaceBatchSig = strings.TrimSpace(req.SpaceBatchSig)
	req.SubmitterPub = strings.ToLower(strings.TrimSpace(req.SubmitterPub))
	if req.SpaceBatchSize == 0 || req.SpaceBatchSize > contracts.MaxMerkleBatchSize {
		return req, nil, errors.New("spaceBatchSize out of bounds")
	}
	digest, err := protocol.SponsoredSpaceBatchDigest(req.SpaceMerkleRoot, req.SpaceBatchSize)
	if err != nil {
		return req, nil, err
	}
	if err := core.FastVerifyStrictHex(req.SubmitterPub, req.SpaceBatchSig, digest); err != nil {
		return req, nil, fmt.Errorf("spaceBatchSig verification failed: %w", err)
	}
	hubLeafBytes, err := protocol.ComputeHubNotarizeLeaf(req.SpaceMerkleRoot, req.SubmitterPub)
	if err != nil {
		return req, nil, err
	}
	return req, hubLeafBytes, nil
}

func (s *hubSponsoredNotarizer) checkSpendableFunds(ctx context.Context) error {
	if s == nil || s.port == nil {
		return errors.New("hub notarizer: chain port unavailable")
	}
	bCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	spendable, err := s.port.BalanceChecked(bCtx)
	if err != nil {
		// Fail closed on balance probe failure so sponsored treasury reserve floors are never bypassed.
		return fmt.Errorf("%w: balance check failed: %w", errNotarizerInsufficientFunds, err)
	}
	minRequired := uint64(minSponsoredNotarizeSpendableSats)
	if s.reserveFloorSats > 0 {
		minRequired = s.reserveFloorSats + uint64(minSponsoredNotarizeSpendableSats)
	}
	if spendable < minRequired {
		return fmt.Errorf("%w: need at least %d sats (reserve floor %d), spendable %d sats",
			errNotarizerInsufficientFunds, minRequired, s.reserveFloorSats, spendable)
	}
	return nil
}

func (s *hubSponsoredNotarizer) enqueue(ctx context.Context, hubLeafBytes []byte) (NotarizeRootResponse, error) {
	hubLeafHex := core.ToHex(hubLeafBytes)
	s.mu.Lock()
	if s.proofCache != nil {
		if cached, ok := s.proofCache.Get(hubLeafHex); ok {
			s.mu.Unlock()
			return cached, nil
		}
	}
	s.mu.Unlock()

	// Fast-fail before queueing into the 20s batch window when the sponsor wallet is below the
	// minimum single-batch anchor cost so 0-sat clients fail over to secondary Hubs in <50ms.
	if fErr := s.checkSpendableFunds(ctx); fErr != nil {
		return NotarizeRootResponse{}, fErr
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return NotarizeRootResponse{}, errors.New("hub notarizer shutting down")
	}
	if s.proofCache != nil {
		if cached, ok := s.proofCache.Get(hubLeafHex); ok {
			s.mu.Unlock()
			return cached, nil
		}
	}
	item, exists := s.pendingByHx[hubLeafHex]
	shouldFlushNow := false
	if !exists {
		item = &pendingNotarizeItem{
			hubLeafHex:   hubLeafHex,
			hubLeafBytes: hubLeafBytes,
			doneCh:       make(chan notarizeItemResult, 1),
		}
		s.pending = append(s.pending, item)
		s.pendingByHx[hubLeafHex] = item
		if len(s.pending) >= maxNotarizeBatchLeaves {
			shouldFlushNow = true
			if s.timer != nil {
				s.timer.Stop()
				s.timer = nil
			}
		} else if s.timer == nil {
			s.wg.Add(1)
			s.timer = time.AfterFunc(s.batchWindow, func() {
				defer s.wg.Done()
				s.flushAsync()
			})
		}
	}
	waitCh := item.doneCh
	s.mu.Unlock()

	if shouldFlushNow {
		s.flushAsync()
	}

	select {
	case <-ctx.Done():
		return NotarizeRootResponse{}, ctx.Err()
	case res := <-waitCh:
		// Re-buffer so deduplicated concurrent waiters on the same hubLeaf also receive the result.
		select {
		case waitCh <- res:
		default:
		}
		return res.resp, res.err
	}
}

func (s *hubSponsoredNotarizer) flushAsync() {
	s.mu.Lock()
	if s.closed || len(s.pending) == 0 {
		s.timer = nil
		s.mu.Unlock()
		return
	}
	items := s.pending
	s.pending = nil
	clear(s.pendingByHx)
	s.timer = nil
	s.batchSeq++
	seq := s.batchSeq
	port := s.port
	prevTx := s.lastAnchorTx
	prevSt := s.lastAnchorState
	s.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	resps, nextTx, nextSt, nextTxID, nextBEEF, err := anchorHubNotarizeBatch(ctx, port, seq, items, prevTx, prevSt)
	for i, it := range items {
		var out notarizeItemResult
		if err != nil {
			out.err = err
		} else {
			out.resp = resps[i]
			s.mu.Lock()
			if s.proofCache != nil {
				s.proofCache.Add(it.hubLeafHex, resps[i])
			}
			s.mu.Unlock()
		}
		it.doneCh <- out
	}
	if err == nil && nextTx != nil && nextSt != nil {
		s.mu.Lock()
		s.lastAnchorTx = nextTx
		s.lastAnchorState = nextSt
		s.lastAnchorTxID = nextTxID
		s.lastAnchorBEEF = nextBEEF
		s.mu.Unlock()
	}
}

func finalizeHubAnchorBEEF(ctx context.Context, port *chain.Port, txid string, beef []byte, tx *transaction.Transaction) ([]byte, string, int64, error) {
	var hdrHex string
	var hdrTime int64
	if tx.MerklePath == nil && port.Network() == "memory" {
		if mp, _, ok := port.Proof(ctx, txid); ok && mp != nil {
			tx.MerklePath = mp
			beef = nil
		}
	}
	if len(beef) == 0 {
		var err error
		beef, err = chain.SafeAtomicBEEF(tx)
		if err != nil {
			return nil, "", 0, err
		}
	}
	if _, parsedTx, _, pErr := guard.ParseBEEF(beef, guard.DefaultBound); pErr == nil && parsedTx != nil && parsedTx.MerklePath != nil {
		if bumpRoot, rErr := parsedTx.MerklePath.ComputeRoot(parsedTx.TxID()); rErr == nil && bumpRoot != nil {
			if raw80, hUnix, _, hErr := port.BlockHeaderForRoot(ctx, parsedTx.MerklePath.BlockHeight, bumpRoot); hErr == nil && len(raw80) == 80 {
				hdrHex = hex.EncodeToString(raw80)
				hdrTime = hUnix
			}
		}
	}
	return beef, hdrHex, hdrTime, nil
}

func anchorHubNotarizeBatch(
	ctx context.Context,
	port *chain.Port,
	seq uint64,
	items []*pendingNotarizeItem,
	prevTx *transaction.Transaction,
	prevSt *contracts.AnchorState,
) ([]NotarizeRootResponse, *transaction.Transaction, *contracts.AnchorState, string, []byte, error) {
	if port == nil {
		return nil, nil, nil, "", nil, errors.New("hub notarizer: chain port unavailable")
	}
	leaves := make([][]byte, len(items))
	for i, it := range items {
		leaves[i] = it.hubLeafBytes
	}
	tree, err := merkle.BuildTree(leaves)
	if err != nil {
		return nil, nil, nil, "", nil, err
	}
	ownerPubBytes := port.Signer().IdentityKey().Compressed()
	if signPub, sErr := port.SigningPubKey(ctx); sErr == nil && signPub != nil {
		ownerPubBytes = signPub.Compressed()
	}
	ownerPubHex := strings.ToLower(hex.EncodeToString(ownerPubBytes))
	ownerPKH := core.Hash160(ownerPubBytes)
	if fpkh, fErr := port.FundPKH(ctx); fErr == nil && len(fpkh) == 20 {
		ownerPKH = fpkh
	}
	shardID := core.ShardIDFromPubkey(ownerPubBytes)
	nVal := uint64(0)
	prevRp := core.Zero32Bytes()
	prevStateQ := core.Zero32Bytes()
	mmr, _ := merkle.NewMMR(nil)
	method := "genesis"
	useAppend := prevTx != nil && prevSt != nil && prevSt.Shard == shardID && port.CanSignCovenantPKH(ctx, prevSt.OwnerPKH)
	if useAppend {
		nVal = prevSt.N + 1
		prevRp = prevSt.Rp
		prevStateQ = prevSt.StateHash
		method = "append"
	}
	rp := core.ChainRp(prevRp, tree.Root, uint64(len(leaves)))
	_, _ = mmr.Append(tree.Root)
	mmrRoot := mmr.Root()
	stateQ := core.ChainStateQ(prevStateQ, tree.Root, core.Zero32Bytes(), mmrRoot)

	st := contracts.AnchorState{
		Shard:     shardID,
		OwnerPub:  ownerPubHex,
		OwnerPKH:  ownerPKH,
		N:         nVal,
		Size:      uint64(len(leaves)),
		R:         tree.Root,
		Rp:        rp,
		StateHash: stateQ,
		MmrRoot:   mmrRoot,
		Tag:       core.TagRPrime,
		Metanet:   true,
	}
	lockScript, err := contracts.EncodeAnchorLockingScript(st)
	if err != nil {
		return nil, nil, nil, "", nil, err
	}
	spec := &nwallet.OutputTagSpec{
		Basket: nwallet.BasketAnchors,
		Tags:   []string{"anchor", "hub:notarize", fmt.Sprintf("seq:%d", seq)},
	}
	meta := nwallet.ActionAnchorShard("__hub_notarize__", int64(nVal), len(leaves))
	var (
		tx    *transaction.Transaction
		beef  []byte
		fee   uint64
		spend uint64
	)
	if useAppend {
		nextSt, nErr := contracts.NextAnchorState(*prevSt, tree.Root, uint64(len(leaves)), core.Zero32Bytes(), mmrRoot)
		if nErr == nil {
			if appendScript, eErr := contracts.EncodeAnchorLockingScript(nextSt); eErr == nil {
				appendSpec := &nwallet.OutputTagSpec{
					Basket: nwallet.BasketAnchors,
					Tags:   []string{"anchor", "hub:notarize", fmt.Sprintf("seq:%d", seq)},
				}
				appendMeta := nwallet.ActionAnchorAppend("__hub_notarize__", int64(nextSt.N), len(leaves))
				cRes, cErr := port.BuildCovenantSpendTx(ctx, chain.CovenantSpendRequest{
					InputTx:               prevTx,
					InputVout:             0,
					Outputs:               []*transaction.TransactionOutput{chain.AnchorOutput(appendScript)},
					UnlockingScriptLength: 5600,
					FuelFromWallet:        true,
					Description:           appendMeta.Description,
					Labels:                appendMeta.Labels,
					OutputSpec:            appendSpec,
					BuildUnlock: func(spendTx *transaction.Transaction, changePKH []byte, changeSats uint64) (*script.Script, error) {
						return contracts.BuildAnchorAppendUnlock(
							ctx, spendTx, 0, prevTx.Outputs[0], tree.Root, uint64(len(leaves)),
							core.Zero32Bytes(), mmrRoot,
							changePKH, changeSats, port.SignCovenantSighash,
						)
					},
				})
				if cErr == nil && cRes != nil && cRes.Tx != nil {
					tx, beef, fee, spend = cRes.Tx, cRes.BEEF, cRes.FeeSats, cRes.SpendSats
					st = nextSt
					rp = nextSt.Rp
					stateQ = nextSt.StateHash
					lockScript = appendScript
				} else {
					useAppend = false
				}
			} else {
				useAppend = false
			}
		} else {
			useAppend = false
		}
		if !useAppend {
			// Fallback to fresh genesis if prior UTXO is no longer spendable.
			st.N = 0
			st.Rp = core.ChainRp(core.Zero32Bytes(), tree.Root, uint64(len(leaves)))
			st.StateHash = core.ChainStateQ(core.Zero32Bytes(), tree.Root, core.Zero32Bytes(), mmrRoot)
			rp = st.Rp
			stateQ = st.StateHash
			method = "genesis"
			lockScript, err = contracts.EncodeAnchorLockingScript(st)
			if err != nil {
				return nil, nil, nil, "", nil, err
			}
		}
	}
	if !useAppend {
		tx, beef, fee, spend, err = port.BuildFundedTxWithBasket(ctx, []*transaction.TransactionOutput{chain.AnchorOutput(lockScript)}, meta.Description, meta.Labels, spec)
		if err != nil {
			return nil, nil, nil, "", nil, err
		}
	}
	txid, err := port.Broadcast(ctx, tx, fee, spend)
	if err != nil {
		return nil, nil, nil, "", nil, err
	}
	beef, hdrHex, hdrTime, err := finalizeHubAnchorBEEF(ctx, port, txid, beef, tx)
	if err != nil {
		return nil, nil, nil, "", nil, err
	}
	nowUnix := max(time.Now().Unix(), int64(1))
	auth, err := contracts.SignBatchAuthorship(contracts.BatchAuthorshipSpec{
		TxID:          txid,
		Method:        method,
		Shard:         shardID,
		N:             st.N,
		TimestampUnix: nowUnix,
		RHex:          core.ToHex(tree.Root),
		RpHex:         core.ToHex(rp),
		StateHashHex:  core.ToHex(stateQ),
	}, ownerPubHex, func(d []byte) ([]byte, error) {
		return port.SignDigest(ctx, d)
	})
	if err != nil {
		return nil, nil, nil, "", nil, err
	}

	link := contracts.AnchorLink{
		TxID:           txid,
		OutputIndex:    0,
		N:              st.N,
		Size:           uint64(len(leaves)),
		R:              core.ToHex(tree.Root),
		Rp:             core.ToHex(rp),
		StateHash:      core.ToHex(stateQ),
		MmrRoot:        core.ToHex(mmrRoot),
		BlockHeaderHex: hdrHex,
		HeaderTimeUnix: hdrTime,
		AnchorBEEF:     beef,
	}
	resps, err := buildHubNotarizeResponses(items, leaves, shardID, link, auth)
	if err != nil {
		return nil, nil, nil, "", nil, err
	}
	stCopy := st
	return resps, tx, &stCopy, txid, beef, nil
}

func buildHubNotarizeResponses(
	items []*pendingNotarizeItem,
	leaves [][]byte,
	shardID string,
	link contracts.AnchorLink,
	auth *contracts.AnchorAuthorship,
) ([]NotarizeRootResponse, error) {
	out := make([]NotarizeRootResponse, len(items))
	for i, it := range items {
		mp, pErr := merkle.ComputeMerkleProof(leaves, i)
		if pErr != nil {
			return nil, pErr
		}
		pathHex := make([]string, len(mp.Siblings))
		for j, sib := range mp.Siblings {
			pathHex[j] = core.ToHex(sib)
		}
		cpAuth := *auth
		out[i] = NotarizeRootResponse{
			OK:      true,
			HubLeaf: it.hubLeafHex,
			TxID:    link.TxID,
			HubProof: contracts.ProofBundle{
				Version:    1,
				Shard:      shardID,
				N:          0,
				Size:       uint64(len(leaves)),
				Leaf:       it.hubLeafHex,
				LeafIndex:  i,
				Path:       pathHex,
				Anchor:     link,
				ChainTail:  []contracts.AnchorLink{link},
				AnchorBEEF: link.AnchorBEEF,
			},
			HubAuthorship: &cpAuth,
		}
	}
	return out, nil
}

func (n *Node) activeNotarizer() *hubSponsoredNotarizer {
	if n == nil {
		return nil
	}
	n.mu.RLock()
	notarizer := n.notarizer
	n.mu.RUnlock()
	return notarizer
}

func (n *Node) handleNotarizeRoot(w http.ResponseWriter, r *http.Request) {
	notarizer := n.activeNotarizer()
	if notarizer == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "sponsored notarization not enabled on this Hub"})
		return
	}
	if n.submitLimiter != nil && !n.submitLimiter.AllowRequest(r) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "sponsored notarization IP rate limit exceeded"})
		return
	}
	callerPub, hasBRC104 := n.BRC104Caller(r)
	if n.auth104 != nil && !hasBRC104 {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "BRC-104 mutual authentication required"})
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 8<<10))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	req, hubLeafBytes, err := validateNotarizeRootRequest(body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	rateKey := callerPub
	if rateKey == "" {
		rateKey = req.SubmitterPub
	}
	if !notarizer.allowCaller(rateKey) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "sponsored notarization rate limit exceeded"})
		return
	}
	resp, err := notarizer.enqueue(r.Context(), hubLeafBytes)
	if err != nil {
		if errors.Is(err, errNotarizerInsufficientFunds) {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{
				"code":  "ERR_SPONSOR_INSUFFICIENT_FUNDS",
				"error": err.Error(),
			})
			return
		}
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (n *Node) handleGetNotarizeProof(w http.ResponseWriter, r *http.Request) {
	notarizer := n.activeNotarizer()
	if notarizer == nil || notarizer.proofCache == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	leafHex := strings.ToLower(strings.TrimSpace(r.PathValue("hubLeaf")))
	notarizer.mu.Lock()
	resp, ok := notarizer.proofCache.Get(leafHex)
	notarizer.mu.Unlock()
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "proof not found or still pending batch flush"})
		return
	}
	writeJSON(w, http.StatusOK, resp)
}
