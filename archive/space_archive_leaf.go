package archive

import (
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/kryptokrates/nektar-core/core"

	"github.com/kryptokrates/nektar-core/protocol"
)

func verifyArchiveTraceLeaf(f ArchiveFragmentProof, data, hdpBytes []byte, rep *ArchiveVerifyReport) (string, bool) {
	transBytes, tErr := hex.DecodeString(strings.TrimSpace(f.TransitionHash))
	if tErr != nil || len(transBytes) != 32 {
		failArchive(rep, fmt.Sprintf("trace seq=%d missing 32-byte transitionHash", f.Seq))
		return "", false
	}
	if len(data) > 0 {
		if err := protocol.VerifyTraceRecordPayload(data, f.Class, transBytes); err != nil {
			failArchive(rep, fmt.Sprintf("trace seq=%d %v", f.Seq, err))
			return "", false
		}
	}
	wantLeaf := core.ToHex(protocol.ComputeTraceLeafEnvelope(hdpBytes, core.ComputeEH(f.Ciphertext), transBytes))
	if !strings.EqualFold(f.Leaf, wantLeaf) {
		failArchive(rep, fmt.Sprintf("trace seq=%d 0x02 leaf commitment mismatch", f.Seq))
		return "", false
	}
	return wantLeaf, true
}

func verifyArchiveNoteLeaf(f ArchiveFragmentProof, hdpBytes []byte, rep *ArchiveVerifyReport) (string, bool) {
	mpeBytes, mErr := hex.DecodeString(strings.TrimSpace(f.MPERoot))
	if mErr != nil || len(mpeBytes) != 32 {
		failArchive(rep, fmt.Sprintf("note seq=%d missing 32-byte MPE root", f.Seq))
		return "", false
	}
	var contentBytes, commitBytes, transBytes, deltaBytes []byte
	if s := strings.TrimSpace(f.ContentSHA256); s != "" {
		b, cErr := hex.DecodeString(s)
		if cErr != nil || len(b) != 32 {
			failArchive(rep, fmt.Sprintf("note seq=%d invalid contentSha256", f.Seq))
			return "", false
		}
		contentBytes = b
	}
	if cb, cErr := hex.DecodeString(strings.TrimSpace(f.CommitHash)); cErr == nil && len(cb) == 32 {
		commitBytes = cb
	}
	if tb, tErr := hex.DecodeString(strings.TrimSpace(f.TransitionHash)); tErr == nil && len(tb) == 32 {
		transBytes = tb
	}
	if s := strings.TrimSpace(f.DeltaPatchHash); s != "" {
		db, dErr := hex.DecodeString(s)
		if dErr != nil || len(db) != 32 {
			failArchive(rep, fmt.Sprintf("note seq=%d invalid 32-byte deltaPatchHash", f.Seq))
			return "", false
		}
		deltaBytes = db
	}
	wantLeaf := core.ToHex(core.ComputeLeaf(core.Fragment{
		HDP:            hdpBytes,
		Ciphertext:     f.Ciphertext,
		MPERoot:        mpeBytes,
		ContentSHA256:  contentBytes,
		CommitHash:     commitBytes,
		TransitionHash: transBytes,
		RecordClass:    f.RecordClass,
		Level:          f.Level,
		Public:         f.Public,
		Tainted:        f.Tainted,
		Distilled:      f.Distilled,
		DeltaPatchHash: deltaBytes,
	}))
	if !strings.EqualFold(f.Leaf, wantLeaf) {
		failArchive(rep, fmt.Sprintf("note seq=%d leaf commitment mismatch", f.Seq))
		return "", false
	}
	return wantLeaf, true
}

func verifyArchiveFragmentLeaf(f ArchiveFragmentProof, ref string, data []byte, rep *ArchiveVerifyReport) (string, bool) {
	hdpBytes, err := hex.DecodeString(strings.TrimSpace(f.HDP))
	if err != nil || len(hdpBytes) != 32 {
		failArchive(rep, fmt.Sprintf("record seq=%d invalid 32-byte HDP", f.Seq))
		return "", false
	}
	if (f.BorgGroup == "" && f.LatticeEpoch == 0) || strings.TrimSpace(ref) != "" || len(f.Data) > 0 {
		if len(f.Provenance) == 0 || !core.VerifyHDP(data, f.Provenance, hdpBytes) {
			failArchive(rep, fmt.Sprintf("record seq=%d content/provenance tampering detected", f.Seq))
			return "", false
		}
	}
	if core.NormalizeRecordClass(f.RecordClass) == core.RecordClassTrace {
		return verifyArchiveTraceLeaf(f, data, hdpBytes, rep)
	}
	return verifyArchiveNoteLeaf(f, hdpBytes, rep)
}
