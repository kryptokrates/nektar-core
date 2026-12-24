package memrepo

import (
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/store"

	"github.com/kryptokrates/nektar-core/protocol"
)

func verifyCapsuleTraceCommitment(f store.FragmentRecord, hdpBytes []byte, rep *CapsuleVerifyReport) (string, bool) {
	transBytes, tErr := hex.DecodeString(strings.TrimSpace(f.TransitionHash))
	if tErr != nil || len(transBytes) != 32 {
		rep.OK = false
		rep.Reason = fmt.Sprintf("trace fragment seq=%d missing 32-byte transitionHash", f.Seq)
		return "", false
	}
	if len(f.Data) > 0 {
		if vErr := protocol.VerifyTraceRecordPayload(f.Data, f.Class, transBytes); vErr != nil {
			rep.OK = false
			rep.Reason = fmt.Sprintf("trace fragment seq=%d %v", f.Seq, vErr)
			return "", false
		}
	} else if len(f.Ciphertext) > 0 && f.LatticeEpoch == 0 && f.BorgGroup == "" {
		if vErr := protocol.VerifyTraceRecordPayload(f.Ciphertext, f.Class, transBytes); vErr != nil {
			rep.OK = false
			rep.Reason = fmt.Sprintf("trace fragment seq=%d %v", f.Seq, vErr)
			return "", false
		}
	}
	wantLeaf := core.ToHex(protocol.ComputeTraceLeafEnvelope(hdpBytes, core.ComputeEH(f.Ciphertext), transBytes))
	if !strings.EqualFold(f.Leaf, wantLeaf) {
		rep.OK = false
		rep.Reason = fmt.Sprintf("trace fragment seq=%d 0x02 leaf commitment mismatch", f.Seq)
		return "", false
	}
	return wantLeaf, true
}

func verifyFragmentCommitment(f store.FragmentRecord, rep *CapsuleVerifyReport) (string, bool) {
	hdpBytes, hErr := hex.DecodeString(strings.TrimSpace(f.HDP))
	if hErr != nil || len(hdpBytes) != 32 {
		rep.OK = false
		rep.Reason = fmt.Sprintf("fragment seq=%d invalid 32-byte HDP", f.Seq)
		return "", false
	}
	if f.BorgGroup == "" && f.LatticeEpoch == 0 {
		if len(f.Provenance) == 0 {
			rep.OK = false
			rep.Reason = fmt.Sprintf("fragment seq=%d missing provenance bytes", f.Seq)
			return "", false
		}
		if !core.VerifyHDP(f.Data, f.Provenance, hdpBytes) {
			rep.OK = false
			rep.Reason = fmt.Sprintf("fragment seq=%d plaintext/provenance HDP tamper detected", f.Seq)
			return "", false
		}
	} else if len(f.Data) > 0 {
		rep.OK = false
		rep.Reason = fmt.Sprintf("fragment seq=%d plaintext injection on encrypted fragment", f.Seq)
		return "", false
	}
	if core.NormalizeRecordClass(f.RecordClass) == core.RecordClassTrace {
		return verifyCapsuleTraceCommitment(f, hdpBytes, rep)
	}
	mpeBytes, mErr := hex.DecodeString(strings.TrimSpace(f.MPERoot))
	if mErr != nil || len(mpeBytes) != 32 {
		rep.OK = false
		rep.Reason = fmt.Sprintf("fragment seq=%d missing 32-byte L1 MPE root", f.Seq)
		return "", false
	}
	var contentBytes, commitBytes, transBytes, deltaBytes []byte
	for _, chk := range []struct {
		raw  string
		name string
		dst  *[]byte
	}{
		{f.ContentSHA256, "contentSha256", &contentBytes},
		{f.CommitHash, "commitHash", &commitBytes},
		{f.TransitionHash, "transitionHash", &transBytes},
		{f.DeltaPatchHash, "deltaPatchHash", &deltaBytes},
	} {
		if s := strings.TrimSpace(chk.raw); s != "" {
			b, bErr := hex.DecodeString(s)
			if bErr != nil || len(b) != 32 {
				rep.OK = false
				rep.Reason = fmt.Sprintf("fragment seq=%d invalid 32-byte %s", f.Seq, chk.name)
				return "", false
			}
			*chk.dst = b
		}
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
		OriginHash:     OriginHashBytes(f.OriginJSON),
	}))
	if !strings.EqualFold(f.Leaf, wantLeaf) {
		rep.OK = false
		rep.Reason = fmt.Sprintf("fragment seq=%d leaf commitment mismatch", f.Seq)
		return "", false
	}
	return wantLeaf, true
}
