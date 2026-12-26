package memengine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	authhttp "github.com/bsv-blockchain/go-sdk/auth/clients/authhttp"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/guard"

	verifycore "github.com/kryptokrates/nektar-core/archive"
	"github.com/kryptokrates/nektar-core/contracts"
	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/store"

	"github.com/kryptokrates/nektar-core/merkle"
	"github.com/kryptokrates/nektar-core/protocol"
	"github.com/kryptokrates/nektar-core/sysutil"
)

// SponsoredBatchEnvelope is persisted inside BatchAnchorMeta.SponsoredEnvelope whenever a 0-sat Space batch
// is notarized on BSV through a Zero-Wallet Sponsored Notarization Hub (`POST /v1/notarize/root`).
type SponsoredBatchEnvelope struct {
	ShardID        string                      `json:"shardId,omitempty"`
	BatchN         uint64                      `json:"batchN"`
	SpaceBatchSize uint64                      `json:"spaceBatchSize"`
	SpaceBatchSig  string                      `json:"spaceBatchSig"`
	SubmitterPub   string                      `json:"submitterPub"`
	HubLeaf        string                      `json:"hubLeaf"`
	HubProof       contracts.ProofBundle       `json:"hubProof"`
	HubAuthorship  *contracts.AnchorAuthorship `json:"hubAuthorship"`
}

type sponsorNotarizeReqWire struct {
	SpaceMerkleRoot string `json:"spaceMerkleRoot"`
	SpaceBatchSize  uint64 `json:"spaceBatchSize"`
	SpaceBatchSig   string `json:"spaceBatchSig"`
	SubmitterPub    string `json:"submitterPub"`
}

type sponsorNotarizeRespWire struct {
	OK            bool                        `json:"ok"`
	HubLeaf       string                      `json:"hubLeaf"`
	TxID          string                      `json:"txid"`
	HubProof      contracts.ProofBundle       `json:"hubProof"`
	HubAuthorship *contracts.AnchorAuthorship `json:"hubAuthorship"`
}

func normalizeSponsorRelayList(raw []string) []string {
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, entry := range raw {
		for part := range strings.SplitSeq(entry, ",") {
			u := strings.TrimRight(strings.TrimSpace(part), "/")
			if u == "" || strings.EqualFold(u, "off") || strings.EqualFold(u, "none") {
				continue
			}
			key := strings.ToLower(u)
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, u)
		}
	}
	return out
}

// SetSponsorNotarizeRelay configures one or more comma-separated Zero-Wallet Sponsored Notarization
// Hub origins (e.g. `https://overlay.nektar.run,https://overlay2.nektar.run` or an `httptest` URL)
// used automatically in order when a user Space has 0 spendable satoshis.
func (s *Service) SetSponsorNotarizeRelay(baseURL string, hc *http.Client) {
	if s == nil {
		return
	}
	s.SetSponsorNotarizeRelays([]string{baseURL}, hc)
}

// SetSponsorNotarizeRelays configures an ordered failover list of Zero-Wallet Sponsored Notarization
// Hub origins. If the primary Hub is unreachable, rate-limited, or out of funds (HTTP 402/429/5xx),
// AnchorShard automatically fails over to the next Hub in order.
func (s *Service) SetSponsorNotarizeRelays(urls []string, hc *http.Client) {
	if s == nil {
		return
	}
	norm := normalizeSponsorRelayList(urls)
	s.sponsorMu.Lock()
	s.sponsorNotarizeURLs = norm
	s.sponsorHTTP = hc
	s.sponsorMu.Unlock()
}

func (s *Service) activeSponsorRelays() ([]string, *http.Client) {
	if s == nil || s.isOffline() {
		return nil, nil
	}
	s.sponsorMu.RLock()
	urls := append([]string(nil), s.sponsorNotarizeURLs...)
	hc := s.sponsorHTTP
	s.sponsorMu.RUnlock()
	if len(urls) == 0 {
		if env := strings.TrimSpace(os.Getenv("NEKTAR_NOTARIZE_URL")); env != "" && !strings.EqualFold(env, "off") && !strings.EqualFold(env, "none") {
			urls = normalizeSponsorRelayList([]string{env})
		}
	}
	return urls, hc
}

func (s *Service) activeSponsorRelay() (string, *http.Client) {
	urls, hc := s.activeSponsorRelays()
	if len(urls) == 0 {
		return "", hc
	}
	return urls[0], hc
}

func decodeSponsoredBatchEnvelope(batchMetaJSON []byte) (*SponsoredBatchEnvelope, bool) {
	if len(batchMetaJSON) == 0 {
		return nil, false
	}
	var meta store.BatchAnchorMeta
	if json.Unmarshal(batchMetaJSON, &meta) != nil || len(meta.SponsoredEnvelope) == 0 {
		return nil, false
	}
	var env SponsoredBatchEnvelope
	if json.Unmarshal(meta.SponsoredEnvelope, &env) != nil || env.SpaceBatchSize == 0 || env.SpaceBatchSig == "" {
		return nil, false
	}
	return &env, true
}

func (s *Service) shouldSponsorZeroWalletSpace(shard string) bool {
	if IsSystemShard(shard) || s == nil || s.port == nil {
		return false
	}
	urls, _ := s.activeSponsorRelays()
	if len(urls) == 0 {
		return false
	}
	return s.port.BalanceSats() == 0
}

func isInsufficientFundsAnchorErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "insufficient") || strings.Contains(msg, "no spendable") || strings.Contains(msg, "not enough funds")
}

type sponsorHTTPError struct {
	StatusCode int
	Body       string
}

func (e *sponsorHTTPError) Error() string {
	return fmt.Sprintf("sponsor notarize HTTP %d: %s", e.StatusCode, e.Body)
}

type noPayBRC104Wallet struct {
	sdkwallet.Interface
}

func (n noPayBRC104Wallet) CreateAction(_ context.Context, _ sdkwallet.CreateActionArgs, _ string) (*sdkwallet.CreateActionResult, error) {
	return nil, errors.New("sponsor notarize refuses HTTP 402 payment requests on 0-sat sponsored notarization")
}

func (n noPayBRC104Wallet) SignAction(_ context.Context, _ sdkwallet.SignActionArgs, _ string) (*sdkwallet.SignActionResult, error) {
	return nil, errors.New("sponsor notarize refuses HTTP 402 sign-action requests on 0-sat sponsored notarization")
}

func (s *Service) postSponsorNotarizeBRC104(ctx context.Context, targetURL string, hc *http.Client, payload []byte) ([]byte, error) {
	if s.isOffline() {
		return nil, core.ErrOfflineMode
	}
	if hc == nil {
		netName := "main"
		if s.port != nil && s.port.Network() != "" {
			netName = s.port.Network()
		}
		hc = sysutil.SafeHTTPClientForNetwork(netName, 35*time.Second)
	}
	if s.port == nil || s.port.WalletInterface() == nil {
		return nil, errors.New("sponsor notarize: BRC-100 identity wallet unavailable")
	}
	af := authhttp.New(noPayBRC104Wallet{Interface: s.port.WalletInterface()}, authhttp.WithHttpClient(hc), authhttp.WithoutLogging())
	resp, err := af.Fetch(ctx, targetURL, &authhttp.SimplifiedFetchRequestOptions{
		Method:  http.MethodPost,
		Headers: map[string]string{"content-type": "application/json"},
		Body:    payload,
	})
	if err != nil {
		return nil, err
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, &sponsorHTTPError{StatusCode: resp.StatusCode, Body: strings.TrimSpace(string(raw))}
	}
	return raw, nil
}

type sponsorBatchIn struct {
	shard          string
	shardID        string
	nextN          int64
	nowUnix        int64
	leaves         [][]byte
	seqs           []int64
	root           []byte
	rp             []byte
	nextStateQ     []byte
	mmrRoot        []byte
	maxAdjSeq      uint64
	baseMetaStruct store.BatchAnchorMeta
}

func (s *Service) anchorShardViaSponsorRelay(ctx context.Context, in sponsorBatchIn) (*store.BatchAnchor, error) {
	relays, hc := s.activeSponsorRelays()
	if len(relays) == 0 {
		return nil, errors.New("sponsor notarize: relay URL not configured")
	}
	submitterPub, _ := s.activeSignerIdentity(ctx)
	submitterPub = strings.ToLower(strings.TrimSpace(submitterPub))
	if submitterPub == "" {
		return nil, errors.New("sponsor notarize: active signer identity unavailable")
	}
	rootHex := core.ToHex(in.root)
	batchSize := uint64(len(in.leaves))
	digest, err := protocol.SponsoredSpaceBatchDigest(rootHex, batchSize)
	if err != nil {
		return nil, err
	}
	sigBytes, err := s.port.SignDigest(ctx, digest)
	if err != nil {
		return nil, fmt.Errorf("sponsor notarize sign batch digest: %w", err)
	}
	sigHex := core.ToHex(sigBytes)

	reqBody, err := json.Marshal(sponsorNotarizeReqWire{
		SpaceMerkleRoot: rootHex,
		SpaceBatchSize:  batchSize,
		SpaceBatchSig:   sigHex,
		SubmitterPub:    submitterPub,
	})
	if err != nil {
		return nil, err
	}

	mp0, err := merkle.ComputeMerkleProof(in.leaves, 0)
	if err != nil {
		return nil, err
	}
	sibs0 := make([]string, len(mp0.Siblings))
	for i, sib := range mp0.Siblings {
		sibs0[i] = core.ToHex(sib)
	}

	var (
		parsed      sponsorNotarizeRespWire
		anchorState string
		attemptErrs []string
		succeeded   bool
	)
	for _, baseURL := range relays {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		respBytes, pErr := s.postSponsorNotarizeBRC104(ctx, baseURL+"/v1/notarize/root", hc, reqBody)
		if pErr != nil {
			var httpErr *sponsorHTTPError
			if (errors.As(pErr, &httpErr) && httpErr.StatusCode == http.StatusBadRequest) ||
				strings.Contains(pErr.Error(), "request failed with status: 400") {
				return nil, fmt.Errorf("%s: %w", baseURL, pErr)
			}
			attemptErrs = append(attemptErrs, fmt.Sprintf("%s: %v", baseURL, pErr))
			continue
		}
		var cand sponsorNotarizeRespWire
		if jErr := json.Unmarshal(respBytes, &cand); jErr != nil {
			attemptErrs = append(attemptErrs, fmt.Sprintf("%s: decode response: %v", baseURL, jErr))
			continue
		}
		probeCNP := &verifycore.CompositeNotarizationProof{
			Version:         1,
			SpaceLeaf:       core.ToHex(in.leaves[0]),
			SpaceLeafIndex:  0,
			SpaceBatchSize:  batchSize,
			SpacePath:       sibs0,
			SpaceMerkleRoot: rootHex,
			SpaceBatchSig:   sigHex,
			SubmitterPub:    submitterPub,
			HubProof:        cand.HubProof,
			HubAuthorship:   cand.HubAuthorship,
		}
		st, vErr := s.verifyCompositeProofLocal(ctx, probeCNP)
		if vErr != nil {
			attemptErrs = append(attemptErrs, fmt.Sprintf("%s: invalid proof: %v", baseURL, vErr))
			continue
		}
		parsed = cand
		anchorState = st
		succeeded = true
		break
	}
	if !succeeded {
		return nil, fmt.Errorf("sponsor notarize failed across %d hub(s): %s", len(relays), strings.Join(attemptErrs, "; "))
	}

	envRaw, err := json.Marshal(SponsoredBatchEnvelope{
		ShardID:        in.shardID,
		BatchN:         uint64(max(in.nextN, int64(0))), //nolint:gosec // clamped >= 0
		SpaceBatchSize: batchSize,
		SpaceBatchSig:  sigHex,
		SubmitterPub:   submitterPub,
		HubLeaf:        parsed.HubLeaf,
		HubProof:       parsed.HubProof,
		HubAuthorship:  parsed.HubAuthorship,
	})
	if err != nil {
		return nil, err
	}
	in.baseMetaStruct.SponsoredEnvelope = envRaw
	batchMetaJSON, err := s.finalizeSignedBatchMetaJSON(ctx, in.baseMetaStruct, batchAuthSignInput{
		shard: in.shard, shardID: in.shardID, nextN: in.nextN, nowUnix: in.nowUnix,
		batchSize: len(in.leaves), root: in.root, rp: in.rp, nextStateQ: in.nextStateQ,
	})
	if err != nil {
		return nil, err
	}
	batch := store.BatchAnchor{
		Shard:         in.shard,
		ShardID:       in.shardID,
		N:             in.nextN,
		Size:          len(in.leaves),
		RootHex:       rootHex,
		ChainedHex:    core.ToHex(in.rp),
		StateHash:     core.ToHex(in.nextStateQ),
		MmrRoot:       core.ToHex(in.mmrRoot),
		BatchMetaJSON: batchMetaJSON,
		TxID:          parsed.HubProof.Anchor.TxID,
		Beef:          parsed.HubProof.AnchorBEEF,
		Settled:       anchorState == "mined",
		CreatedAt:     in.nowUnix,
	}
	unlockCommit := s.lockShard(in.shard)
	defer unlockCommit()
	if err := s.db.RecordBatchAnchor(batch, in.seqs); err != nil {
		return nil, err
	}
	markSeq := in.maxAdjSeq
	if markSeq == 0 {
		if _, latestSeq, aErr := s.db.LatestAdjudicationPostStateRoot(in.shard); aErr == nil && latestSeq > 0 {
			markSeq = latestSeq
		}
	}
	if markSeq > 0 {
		if mErr := s.db.MarkAdjudicationTransitionsAnchored(in.shard, markSeq, batch.N, batch.TxID); mErr != nil {
			return nil, fmt.Errorf("memory: mark adjudication transitions anchored: %w", mErr)
		}
	}
	s.emitAnchorTransition(ctx, in.shard, batch)
	s.recordAnchorTag(ctx, in.shard, batch)
	s.invalidateProjectionCache()
	return &batch, nil
}

func (s *Service) verifyCompositeProofLocal(ctx context.Context, cnp *verifycore.CompositeNotarizationProof) (string, error) {
	opts := verifycore.CompositeVerifyOptions{
		// Freshly broadcast Hub NektarAnchor transactions are 0-conf until mined (~10 min on BSV).
		// VerifyCompositeNotarizationProof still enforces full Merkle, 0x03 domain separation, Rúnar
		// script, ChainTail, and HubAuthorship verification and records Settled=false ("unsettled")
		// until RefreshAnchorProofs upgrades the batch to "mined".
		AllowUnsettled: true,
	}
	if s.port != nil {
		opts.Tracker = s.port.Tracker()
		if s.port.SettleDepth() > 0 {
			opts.MinDepth = s.port.SettleDepth()
		}
	}
	st, err := verifycore.VerifyCompositeNotarizationProof(ctx, cnp, opts)
	if err != nil && s.port != nil && s.port.Network() == "memory" {
		// Ephemeral memory-mode Hub and client use independent RAM testchains; structural SPV check
		// verifies 100% of Merkle paths, 0x03 domain tags, NektarAnchor Rúnar script, and signatures.
		return verifycore.VerifyCompositeNotarizationProof(ctx, cnp, verifycore.CompositeVerifyOptions{OfflineStructural: true})
	}
	return st, err
}

func (s *Service) verifySponsoredTargetForRecall(
	ctx context.Context,
	rec store.FragmentRecord,
	pathHex []string,
	target *store.BatchAnchor,
	env *SponsoredBatchEnvelope,
) (*contracts.ProofBundle, *contracts.VerifyResult) {
	cnp := buildCompositeProofFromSponsoredTarget(rec, pathHex, target, env)
	cpProof := cnp.HubProof
	aState, vErr := s.verifyCompositeProofLocal(ctx, cnp)
	if vErr != nil {
		return &cpProof, &contracts.VerifyResult{OK: false, AnchorState: "invalid", Reason: vErr.Error()}
	}
	var bh uint32
	if target != nil && target.BlockHeight > 0 {
		bh = uint32(target.BlockHeight) //nolint:gosec // checked > 0
	}
	hdrTime := cpProof.Anchor.HeaderTimeUnix
	if aState == "mined" && hdrTime == 0 && s.port != nil && bh > 0 && len(cpProof.AnchorBEEF) > 0 {
		if _, tx, _, pErr := guard.ParseBEEF(cpProof.AnchorBEEF, guard.DefaultBound); pErr == nil && tx != nil && tx.MerklePath != nil {
			if root, rErr := tx.MerklePath.ComputeRoot(tx.TxID()); rErr == nil && root != nil {
				if _, ts, _, hErr := s.port.BlockHeaderForRoot(ctx, bh, root); hErr == nil && ts > 0 {
					hdrTime = ts
				}
			}
		}
	}
	return &cpProof, &contracts.VerifyResult{
		OK:               aState == "mined",
		Settled:          aState == "mined",
		AncestryVerified: true,
		AnchorState:      aState,
		BlockHeight:      bh,
		HeaderTimeUnix:   hdrTime,
		Reason:           map[bool]string{true: "", false: "Unsettled"}[aState == "mined"],
	}
}

func buildCompositeProofFromSponsoredTarget(rec store.FragmentRecord, pathHex []string, target *store.BatchAnchor, env *SponsoredBatchEnvelope) *verifycore.CompositeNotarizationProof {
	hubProof := env.HubProof
	if target != nil && len(target.Beef) > 0 {
		if upgraded, err := verifycore.UpgradeHubProofBEEF(&env.HubProof, target.Beef); err == nil {
			hubProof = upgraded
		}
	}
	return &verifycore.CompositeNotarizationProof{
		Version:         1,
		SpaceLeaf:       rec.Leaf,
		SpaceLeafIndex:  rec.LeafIndex,
		SpaceBatchSize:  env.SpaceBatchSize,
		SpacePath:       pathHex,
		SpaceMerkleRoot: target.RootHex,
		SpaceBatchSig:   env.SpaceBatchSig,
		SubmitterPub:    env.SubmitterPub,
		HubProof:        hubProof,
		HubAuthorship:   env.HubAuthorship,
	}
}

func (s *Service) buildSponsoredCompositeProofForFragment(f store.FragmentRecord) (*verifycore.CompositeNotarizationProof, bool) {
	if s == nil || s.db == nil || f.BatchN < 0 {
		return nil, false
	}
	anchors, err := s.db.ListAnchors(f.Shard)
	if err != nil {
		return nil, false
	}
	var target *store.BatchAnchor
	for i := range anchors {
		if anchors[i].N == f.BatchN {
			target = &anchors[i]
			break
		}
	}
	if target == nil {
		return nil, false
	}
	env, ok := decodeSponsoredBatchEnvelope(target.BatchMetaJSON)
	if !ok {
		return nil, false
	}
	leafHashes, err := s.db.ListBatchLeafHashes(f.Shard, f.BatchN)
	if err != nil || len(leafHashes) == 0 {
		return nil, false
	}
	leaves := make([][]byte, len(leafHashes))
	for i, lh := range leafHashes {
		b, dErr := decodeHex32Checked(lh)
		if dErr != nil {
			return nil, false
		}
		leaves[i] = b
	}
	mp, err := merkle.ComputeMerkleProof(leaves, f.LeafIndex)
	if err != nil {
		return nil, false
	}
	pathHex := make([]string, len(mp.Siblings))
	for i, sib := range mp.Siblings {
		pathHex[i] = core.ToHex(sib)
	}
	return buildCompositeProofFromSponsoredTarget(f, pathHex, target, env), true
}

func decodeHex32Checked(hx string) ([]byte, error) {
	b := decodeHex32(strings.TrimSpace(hx))
	if len(b) != 32 {
		return nil, errors.New("expected 32-byte hex")
	}
	return b, nil
}

func firstNonEmptyStr(vals ...string) string {
	return sysutil.FirstNonEmpty(vals...)
}
