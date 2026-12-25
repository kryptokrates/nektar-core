package memrepo

import (
	"fmt"
	"strings"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/merkle"
	"github.com/kryptokrates/nektar-core/protocol"
	"github.com/kryptokrates/nektar-core/store"
)

func verifyCapsuleMetanetEdges(cap *MemoryCapsule, opts CapsuleVerifyOpts, rep *CapsuleVerifyReport) bool {
	originByHDP, originByShardSeq := make(map[string]PacketOriginEntry, len(cap.Origins)), make(map[string]PacketOriginEntry, len(cap.Origins))
	for _, orig := range cap.Origins {
		if orig.OriginHDP != "" {
			originByHDP[strings.ToLower(strings.TrimSpace(orig.OriginHDP))] = orig
		}
		if orig.OriginShard != "" && orig.OriginSeq > 0 {
			originByShardSeq[fmt.Sprintf("%s#%d", strings.ToLower(strings.TrimSpace(orig.OriginShard)), orig.OriginSeq)] = orig
		}
		if err := core.VerifyMetanetOriginNodeID(orig.NodePub, orig.MetanetNodeID, orig.OriginAnchorTxID, orig.OriginLeaf, orig.OriginHDP); err != nil {
			rep.OK, rep.Reason = false, fmt.Sprintf("origin seq=%d: %v", orig.OriginSeq, err)
			return false
		}
	}
	for i, p := range cap.Parents {
		bundledKey := fmt.Sprintf("%s#%d", strings.ToLower(strings.TrimSpace(p.OriginShard)), p.OriginSeq)
		err := core.VerifyAuthoritativeMetanetEdge(core.MetanetParentEdgePayload{
			Kind: p.Kind, OriginShard: p.OriginShard, OriginSeq: p.OriginSeq,
			TargetHDP: p.TargetHDP, TargetLeaf: p.TargetLeaf,
			ParentNodePub: p.ParentNodePub, ChildNodePub: p.ChildNodePub, ChildOriginHDP: p.ChildOriginHDP,
		}, p.ParentEdgeSigHex, originByShardSeq[bundledKey].NodePub, originByHDP[strings.ToLower(strings.TrimSpace(p.ChildOriginHDP))].NodePub, opts.AllowLegacyUnsignedParentEdges)
		if err != nil {
			rep.OK, rep.Reason = false, fmt.Sprintf("parent edge[%d]: %v", i, err)
			return false
		}
	}
	return true
}

func verifyNoForgottenFragmentResurrection(cap *MemoryCapsule, rep *CapsuleVerifyReport) bool {
	forgottenSeq, forgottenHDP := make(map[int64]bool), make(map[string]bool)
	for _, f := range cap.Fragments {
		if f.Forgotten {
			forgottenSeq[f.Seq] = f.Seq > 0
			if h := strings.ToLower(strings.TrimSpace(f.HDP)); h != "" {
				forgottenHDP[h] = true
			}
		}
	}
	for _, f := range cap.Fragments {
		if !f.Forgotten && ((f.Seq > 0 && forgottenSeq[f.Seq]) || forgottenHDP[strings.ToLower(strings.TrimSpace(f.HDP))]) {
			rep.OK, rep.Reason = false, fmt.Sprintf("tombstone anti-resurrection failed on seq=%d", f.Seq)
			return false
		}
	}
	return true
}

func verifyCapsuleAutomaton(cap *MemoryCapsule, rep *CapsuleVerifyReport) bool {
	if !verifyNoForgottenFragmentResurrection(cap, rep) {
		return false
	}
	basePhase := core.AutomatonPhase(strings.TrimSpace(cap.BasePhase))
	if qIdx, ok := core.AutomatonPhaseIndex(basePhase); ok && (qIdx == core.DFAStateHalted || qIdx == core.DFAStateForgottenTombstone) && len(cap.Transitions) > 0 {
		rep.OK, rep.Reason = false, fmt.Sprintf("merkle automaton transition replay failed: basePhase=%q is an absorbing sink", basePhase)
		return false
	}
	if len(cap.Transitions) == 0 {
		return true
	}
	dfa := core.CanonicalAutomatonDFA()
	for i, tr := range cap.Transitions {
		if _, ok := dfa.EvalPhase(core.AutomatonPhase(tr.FromPhase), core.AutomatonSymbol(tr.Symbol)); !ok {
			rep.OK, rep.Reason = false, fmt.Sprintf("compiled DFA rejected transition[%d] (%s, %s)", i, tr.FromPhase, tr.Symbol)
			return false
		}
	}
	baseQ := cap.BaseStateQ
	if len(baseQ) == 0 {
		baseQ = core.Zero32Bytes()
	}
	isFull := cap.BaseAnchorN < 0 && len(cap.BaseStateQ) == 0 && cap.BaseCommit == ""
	res, err := core.VerifyTransitionChainWithOptions(baseQ, cap.Transitions, core.TransitionVerifyOptions{BasePhase: basePhase})
	if err != nil {
		rep.OK, rep.Reason = false, fmt.Sprintf("merkle automaton transition replay failed: %v", err)
		return false
	}
	if isFull && capsuleHasV4AnchorMeta(cap.Anchors) && capsuleAllAnchored(cap.Fragments) && !core.HasAcceptingPhase(cap.Transitions) {
		rep.OK, rep.Reason = false, fmt.Sprintf("merkle automaton transition replay failed: %v: phase=%q", core.ErrTransitionNotAccepting, res.FinalPhase)
		return false
	}
	if isFull {
		for _, a := range cap.Anchors {
			if mErr := protocol.VerifyV4BatchMetaTransitionRoot(a.BatchMetaJSON, cap.Transitions); mErr != nil {
				rep.OK, rep.Reason = false, fmt.Sprintf("anchor batch n=%d: %v", a.N, mErr)
				return false
			}
		}
	}
	rep.TransitionsVerified, rep.HeadPhase, rep.Accepting = res.Count, string(res.FinalPhase), res.Accepting
	if mr, mErr := merkle.ComputeTransitionMerkleRoot(cap.Transitions); mErr == nil {
		rep.TransitionMerkleRoot = core.ToHex(mr)
	}
	return true
}

func capsuleAllAnchored(frags []store.FragmentRecord) bool {
	for _, f := range frags {
		if f.BatchN < 0 {
			return false
		}
	}
	return len(frags) > 0
}

func capsuleHasV4AnchorMeta(anchors []store.BatchAnchor) bool {
	for _, a := range anchors {
		if protocol.IsV4BatchMetaJSON(a.BatchMetaJSON) {
			return true
		}
	}
	return false
}
