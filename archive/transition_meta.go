package archive

import (
	"fmt"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/protocol"
)

func archiveHasV4AnchorMeta(anchors []ArchiveAnchorProof) bool {
	for _, a := range anchors {
		if protocol.IsV4BatchMetaJSON(a.BatchMetaJSON) {
			return true
		}
	}
	return false
}

func archiveAllAnchored(frags []ArchiveFragmentProof) bool {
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

func verifyArchiveTransitionMerkleRoots(anchors []ArchiveAnchorProof, transitions []core.TransitionRecord) error {
	for _, a := range anchors {
		if err := protocol.VerifyV4BatchMetaTransitionRoot(a.BatchMetaJSON, transitions); err != nil {
			return fmt.Errorf("anchor batch n=%d: %w", a.N, err)
		}
	}
	return nil
}
