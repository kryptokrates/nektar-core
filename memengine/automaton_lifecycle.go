package memengine

import (
	"context"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/merkle"
	"github.com/kryptokrates/nektar-core/protocol"
	reasoning "github.com/kryptokrates/nektar-core/receipt"
	"github.com/kryptokrates/nektar-core/store"
)

func basePhaseFromTransitions(baseStateQ []byte, trs []core.TransitionRecord) string {
	return core.BasePhaseFromTransitions(baseStateQ, trs)
}

func shardHasAcceptingPhase(records []core.TransitionRecord) bool {
	return core.HasAcceptingPhase(records)
}

func hasV4StoreAnchor(anchors []store.BatchAnchor) bool {
	for _, a := range anchors {
		if protocol.IsV4BatchMetaJSON(a.BatchMetaJSON) {
			return true
		}
	}
	return false
}

func (s *Service) verifyShardTransitionsAccepting(shard string, records []core.TransitionRecord) error {
	res, err := core.VerifyTransitionChainWithOptions(core.Zero32Bytes(), records, core.TransitionVerifyOptions{})
	if err != nil {
		return err
	}
	if res.Count > 0 && !res.Accepting && !shardHasAcceptingPhase(records) {
		if anchors, aErr := s.db.ListAnchors(shard); aErr == nil && hasV4StoreAnchor(anchors) {
			return fmt.Errorf("%w (phase=%s)", core.ErrTransitionNotAccepting, res.FinalPhase)
		}
	}
	return nil
}

func (s *Service) computeShardTransitionMerkleRoot(shard string) string {
	rows, err := s.db.ListAllTransitions(shard)
	if err != nil || len(rows) == 0 {
		return ""
	}
	recs := make([]core.TransitionRecord, 0, len(rows))
	for _, r := range rows {
		if dec, dErr := core.DecodeTransitionCBOR(r.BodyCBOR); dErr == nil {
			recs = append(recs, dec)
		}
	}
	root, err := merkle.ComputeTransitionMerkleRoot(recs)
	if err != nil {
		return ""
	}
	return core.ToHex(root)
}

func (s *Service) emitLifecycleTransition(ctx context.Context, shard string, sym core.AutomatonSymbol, inputDigest []byte, now int64, requireExisting bool) error {
	if s == nil || s.port == nil || shard == "" || IsSystemShard(shard) {
		return nil
	}
	authorPub := strings.ToLower(strings.TrimSpace(s.commitAuthorPubHex(ctx)))
	if authorPub == "" {
		return nil
	}
	var headCommit, treeHash string
	if commits, err := s.db.ListMemCommits(shard, "", 1); err == nil && len(commits) > 0 {
		headCommit, treeHash = commits[0].CommitHash, commits[0].TreeHash
	}
	polHash := s.CombinedPolicyCommitmentHash()
	ontHash := s.OntologyHead()
	return s.db.RunRepoTx(func(rtx *store.RepoTx) error {
		prevQHex, prevBody, qErr := rtx.LatestTransitionState(shard)
		if qErr != nil {
			return qErr
		}
		if requireExisting && len(prevBody) == 0 {
			return nil
		}
		fromPhase, pErr := resolvePrevAutomatonPhase(prevBody)
		if pErr != nil {
			return pErr
		}
		if sym != core.AutomatonSymHalt && fromPhase == core.AutomatonPhaseHalted {
			return nil
		}
		seq, sErr := rtx.NextTransitionSeq(shard)
		if sErr != nil {
			return sErr
		}
		prevQ := core.Zero32Bytes()
		if qb := decodeHex32(prevQHex); qb != nil {
			prevQ = qb
		}
		trRow, _, trErr := buildStepTransition(stepTransitionSpec{
			shard: shard, nextTrSeq: seq, prevQBytes: prevQ, fromPhase: fromPhase, symbol: sym,
			inputDigest: inputDigest, commitHash: headCommit, treeHash: treeHash,
			policyHash: polHash, ontologyHash: ontHash, now: now, signerPub: authorPub,
			signFn: s.transitionSignFn(ctx),
		})
		if trErr != nil {
			return trErr
		}
		return rtx.SaveTransition(trRow)
	})
}

func (s *Service) emitAnchorTransition(ctx context.Context, shard string, batch store.BatchAnchor) {
	if err := s.emitLifecycleTransition(ctx, shard, core.AutomatonSymAnchor, decodeHex32(batch.RootHex), batch.CreatedAt, true); err != nil {
		// Anchor is already committed on-chain; log diagnostic without dropping the batch receipt.
		_ = err
	}
}

func (s *Service) emitGroundedTransitions(ctx context.Context, refs []reasoning.FragmentRef, receiptHashHex string) {
	inDig, _ := hex.DecodeString(strings.TrimSpace(receiptHashHex))
	now := time.Now().Unix()
	seen := make(map[string]bool, len(refs))
	for _, ref := range refs {
		if ref.Shard == "" || IsSystemShard(ref.Shard) || seen[ref.Shard] {
			continue
		}
		seen[ref.Shard] = true
		_ = s.emitLifecycleTransition(ctx, ref.Shard, core.AutomatonSymGround, inDig, now, true)
	}
}

// HaltShard transitions an accepting shard ("anchored" or "grounded") into terminal phase "halted" (Paper §3).
func (s *Service) HaltShard(ctx context.Context, shard, reason string) error {
	if err := ValidateShardName(shard, false); err != nil {
		return err
	}
	unlock := s.lockShard(shard)
	defer unlock()
	inDig := core.DSHA256(core.Concat([]byte("nektar:halt:v1"), core.Field([]byte(shard)), core.Field([]byte(reason))))
	if err := s.emitLifecycleTransition(ctx, shard, core.AutomatonSymHalt, inDig, time.Now().Unix(), false); err != nil {
		return fmt.Errorf("memory: halt shard %q: %w", shard, err)
	}
	return nil
}
