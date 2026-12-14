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

	"github.com/kryptokrates/nektar-core/contracts"
	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/store"
	verifycore "github.com/kryptokrates/nektar-core/archive"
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

// SetSponsorNotarizeRelay configures the Zero-Wallet Sponsored Notarization Hub origin (e.g. `https://hub.nektar.run`
// or an `httptest` Hub URL) used automatically when a user Space has 0 spendable satoshis.
func (s *Service) SetSponsorNotarizeRelay(baseURL string, hc *http.Client) {
	if s == nil {
		return
	}
	s.sponsorMu.Lock()
	s.sponsorNotarizeURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	s.sponsorHTTP = hc
	s.sponsorMu.Unlock()
}

func (s *Service) activeSponsorRelay() (string, *http.Client) {
	if s == nil {
		return "", nil
	}
	s.sponsorMu.RLock()
	u := s.sponsorNotarizeURL
	hc := s.sponsorHTTP
	s.sponsorMu.RUnlock()
	if u == "" {
		u = strings.TrimRight(strings.TrimSpace(os.Getenv("NEKTAR_NOTARIZE_URL")), "/")
	}
	return u, hc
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

func filterNonSponsoredLocalAnchors(anchors []store.BatchAnchor) []store.BatchAnchor {
	var local []store.BatchAnchor
	for _, a := range anchors {
		if _, sponsored := decodeSponsoredBatchEnvelope(a.BatchMetaJSON); !sponsored {
			local = append(local, a)
		}
	}
	return local
}

func (s *Service) shouldSponsorZeroWalletSpace(shard string) bool {
	if IsSystemShard(shard) || s == nil || s.port == nil {
		return false
	}
	u, _ := s.activeSponsorRelay()
	if u == "" {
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

func (s *Service) postSponsorNotarizeBRC104(ctx context.Context, targetURL string, hc *http.Client, payload []byte) ([]byte, error) {
	if hc == nil {
		netName := "main"
		if s.port != nil && s.port.Network() != "" {
			netName = s.port.Network()
		}
		hc = core.SafeHTTPClientForNetwork(netName, 35*time.Second)
	}
	if s.port == nil || s.port.WalletInterface() == nil {
		return nil, errors.New("sponsor notarize: BRC-100 identity wallet unavailable")
	}
	af := authhttp.New(s.port.WalletInterface(), authhttp.WithHttpClient(hc), authhttp.WithoutLogging())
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
		return nil, fmt.Errorf("sponsor notarize HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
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
	baseMetaStruct store.BatchAnchorMeta
}

func (s *Service) anchorShardViaSponsorRelay(ctx context.Context, in sponsorBatchIn) (*store.BatchAnchor, error) {
	baseURL, hc := s.activeSponsorRelay()
	if baseURL == "" {
		return nil, errors.New("sponsor notarize: relay URL not configured")
	}
	submitterPub, _ := s.activeSignerIdentity(ctx)
	submitterPub = strings.ToLower(strings.TrimSpace(submitterPub))
	if submitterPub == "" {
		return nil, errors.New("sponsor notarize: active signer identity unavailable")
	}
	rootHex := core.ToHex(in.root)
	batchSize := uint64(len(in.leaves))
	digest, err := core.SponsoredSpaceBatchDigest(rootHex, batchSize)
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
	respBytes, err := s.postSponsorNotarizeBRC104(ctx, baseURL+"/v1/notarize/root", hc, reqBody)
	if err != nil {
		return nil, err
	}
	var parsed sponsorNotarizeRespWire
	if err := json.Unmarshal(respBytes, &parsed); err != nil {
		return nil, fmt.Errorf("sponsor notarize decode response: %w", err)
	}

	// Verify leaf 0's CompositeNotarizationProof locally BEFORE trusting or recording the Hub's proof!
	mp0, err := core.ComputeMerkleProof(in.leaves, 0)
	if err != nil {
		return nil, err
	}
	sibs0 := make([]string, len(mp0.Siblings))
	for i, sib := range mp0.Siblings {
		sibs0[i] = core.ToHex(sib)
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
		HubProof:        parsed.HubProof,
		HubAuthorship:   parsed.HubAuthorship,
	}
	anchorState, vErr := s.verifyCompositeProofLocal(ctx, probeCNP)
	if vErr != nil {
		return nil, fmt.Errorf("sponsor notarize returned invalid proof: %w", vErr)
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
	if err := s.db.RecordBatchAnchor(batch, in.seqs); err != nil {
		return nil, err
	}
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
	cpProof := env.HubProof
	aState, vErr := s.verifyCompositeProofLocal(ctx, cnp)
	if vErr != nil {
		return &cpProof, &contracts.VerifyResult{OK: false, AnchorState: "invalid", Reason: vErr.Error()}
	}
	return &cpProof, &contracts.VerifyResult{
		OK:               aState == "mined",
		Settled:          aState == "mined",
		AncestryVerified: true,
		AnchorState:      aState,
		HeaderTimeUnix:   env.HubProof.Anchor.HeaderTimeUnix,
		Reason:           map[bool]string{true: "", false: "Unsettled"}[aState == "mined"],
	}
}

func buildCompositeProofFromSponsoredTarget(rec store.FragmentRecord, pathHex []string, target *store.BatchAnchor, env *SponsoredBatchEnvelope) *verifycore.CompositeNotarizationProof {
	return &verifycore.CompositeNotarizationProof{
		Version:         1,
		SpaceLeaf:       rec.Leaf,
		SpaceLeafIndex:  rec.LeafIndex,
		SpaceBatchSize:  env.SpaceBatchSize,
		SpacePath:       pathHex,
		SpaceMerkleRoot: target.RootHex,
		SpaceBatchSig:   env.SpaceBatchSig,
		SubmitterPub:    env.SubmitterPub,
		HubProof:        env.HubProof,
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
	mp, err := core.ComputeMerkleProof(leaves, f.LeafIndex)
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
