package memrepo

import (
	"fmt"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/merkle"
	"github.com/kryptokrates/nektar-core/protocol"
	"github.com/kryptokrates/nektar-core/store"
)

func verifyCapsuleAutomaton(cap *MemoryCapsule, rep *CapsuleVerifyReport) bool {
	if len(cap.Transitions) == 0 {
		return true
	}
	baseQ := cap.BaseStateQ
	if len(baseQ) == 0 {
		baseQ = core.Zero32Bytes()
	}
	isFull := cap.BaseAnchorN < 0 && len(cap.BaseStateQ) == 0 && cap.BaseCommit == ""
	res, err := core.VerifyTransitionChainWithOptions(baseQ, cap.Transitions, core.TransitionVerifyOptions{
		BasePhase: core.AutomatonPhase(cap.BasePhase),
	})
	if err != nil {
		rep.OK = false
		rep.Reason = fmt.Sprintf("merkle automaton transition replay failed: %v", err)
		return false
	}
	if isFull && capsuleHasV4AnchorMeta(cap.Anchors) && capsuleAllAnchored(cap.Fragments) && !core.HasAcceptingPhase(cap.Transitions) {
		rep.OK = false
		rep.Reason = fmt.Sprintf("merkle automaton transition replay failed: %v: phase=%q", core.ErrTransitionNotAccepting, res.FinalPhase)
		return false
	}
	if isFull {
		for _, a := range cap.Anchors {
			if mErr := protocol.VerifyV4BatchMetaTransitionRoot(a.BatchMetaJSON, cap.Transitions); mErr != nil {
				rep.OK = false
				rep.Reason = fmt.Sprintf("anchor batch n=%d: %v", a.N, mErr)
				return false
			}
		}
	}
	rep.TransitionsVerified = res.Count
	rep.HeadPhase = string(res.FinalPhase)
	rep.Accepting = res.Accepting
	if mr, mErr := merkle.ComputeTransitionMerkleRoot(cap.Transitions); mErr == nil {
		rep.TransitionMerkleRoot = core.ToHex(mr)
	}
	return true
}

func capsuleAllAnchored(frags []store.FragmentRecord) bool {
	if len(frags) == 0 {
		return false
	}
	for _, f := range frags {
		if f.BatchN < 0 {
			return false
		}
	}
	return true
}

func capsuleHasV4AnchorMeta(anchors []store.BatchAnchor) bool {
	for _, a := range anchors {
		if protocol.IsV4BatchMetaJSON(a.BatchMetaJSON) {
			return true
		}
	}
	return false
}
