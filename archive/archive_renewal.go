package archive

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/lightwebinc/bcommon/guard"

	"github.com/kryptokrates/nektar-core/core"

	"github.com/kryptokrates/nektar-core/protocol"
)

const (
	// ArchiveRenewalFormatV1 identifies an RFC-4998-style long-horizon evidence renewal wrapper (.zip).
	ArchiveRenewalFormatV1 = "nektar-renewal/v1"
	// ArchiveRenewalPath stores the signed renewal metadata inside a renewed .zip archive.
	ArchiveRenewalPath = ".nektar/renewals.json"
	// ArchivePriorZipPath preserves the original archive bytes intact inside a renewed .zip archive.
	ArchivePriorZipPath = ".nektar/prior-archive.zip"

	maxArchiveRenewalDepth = 16
)

// ArchiveRenewalRecord binds an intact prior Space `.zip` archive to a fresh signer key and optional
// BSV anchor (RFC 4998 evidence-renewal pattern) so long-horizon records survive key/algorithm aging.
type ArchiveRenewalRecord struct {
	Version            int    `json:"v"`
	Format             string `json:"format"`
	PriorArchiveSHA256 string `json:"priorArchiveSha256"`
	PriorFormat        string `json:"priorFormat,omitempty"`
	RenewedAtUnix      int64  `json:"renewedAt"`
	Reason             string `json:"reason,omitempty"`
	NotBeforeHeight    uint32 `json:"notBeforeHeight,omitempty"`
	NotBeforeBlockHash string `json:"notBeforeBlockHash,omitempty"`
	NewAnchorTxID      string `json:"newAnchorTxid,omitempty"`
	NewAnchorBeef      []byte `json:"newAnchorBeef,omitempty"`
	RFC3161TokenB64    string `json:"rfc3161TokenB64,omitempty"` // reserved optional civil-time TSA token
	SignerPub          string `json:"signerPub"`
	Signature          string `json:"signature"`
}

// ArchiveRenewalDigest computes the canonical digest signed by ArchiveRenewalRecord.SignerPub.
func ArchiveRenewalDigest(rec ArchiveRenewalRecord) ([]byte, error) {
	rec.Signature = ""
	raw, err := core.CanonicalJSON(rec)
	if err != nil {
		return nil, err
	}
	return core.DSHA256(core.Concat(core.TagArchiveRenewalV1, raw)), nil
}

// BuildRenewedSpaceArchive wraps an existing Nektar `.zip` archive intact inside a new signed
// evidence-renewal `.zip` envelope (`.nektar/renewals.json` + `.nektar/prior-archive.zip`).
func BuildRenewedSpaceArchive(priorZip []byte, rec ArchiveRenewalRecord) ([]byte, error) {
	if len(priorZip) == 0 || !IsNektarArchiveZIP(priorZip) {
		return nil, errors.New("archive renewal: prior payload is not a valid Nektar .zip archive")
	}
	if rec.Version == 0 {
		rec.Version = 1
	}
	if strings.TrimSpace(rec.Format) == "" {
		rec.Format = ArchiveRenewalFormatV1
	}
	if rec.Format != ArchiveRenewalFormatV1 || rec.Version != 1 {
		return nil, fmt.Errorf("archive renewal: unsupported format %q (v=%d)", rec.Format, rec.Version)
	}
	if strings.TrimSpace(rec.Reason) == "" {
		rec.Reason = protocol.ReanchorEvidenceRenewal
	}
	priorSum := sha256.Sum256(priorZip)
	wantHash := hex.EncodeToString(priorSum[:])
	if !strings.EqualFold(strings.TrimSpace(rec.PriorArchiveSHA256), wantHash) {
		return nil, fmt.Errorf("archive renewal: priorArchiveSha256 mismatch (want %s)", wantHash)
	}
	if err := verifyArchiveRenewalSignature(rec); err != nil {
		return nil, err
	}
	recJSON, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, entry := range []struct {
		name string
		data []byte
	}{
		{name: ArchiveRenewalPath, data: recJSON},
		{name: ArchivePriorZipPath, data: priorZip},
	} {
		w, wErr := zw.Create(entry.name)
		if wErr != nil {
			_ = zw.Close()
			return nil, wErr
		}
		if _, wErr = w.Write(entry.data); wErr != nil {
			_ = zw.Close()
			return nil, wErr
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func verifyArchiveRenewalSignature(rec ArchiveRenewalRecord) error {
	pub := strings.ToLower(strings.TrimSpace(rec.SignerPub))
	sig := strings.TrimSpace(rec.Signature)
	if pub == "" || sig == "" {
		return errors.New("archive renewal: missing signerPub or signature")
	}
	dig, err := ArchiveRenewalDigest(rec)
	if err != nil {
		return fmt.Errorf("archive renewal: digest: %w", err)
	}
	if err := core.FastVerifyStrictHex(pub, sig, dig); err != nil {
		return fmt.Errorf("archive renewal: invalid signature: %w", err)
	}
	return nil
}

func verifyRenewalOuterAnchor(
	ctx context.Context,
	rec ArchiveRenewalRecord,
	opts ArchiveVerifyOptions,
	rep *ArchiveVerifyReport,
) (int64, bool) {
	if len(rec.NewAnchorBeef) == 0 {
		return 0, true
	}
	_, tx, txHash, err := guard.ParseBEEF(rec.NewAnchorBeef, guard.DefaultBound)
	if err != nil || tx == nil || txHash == nil {
		failArchive(rep, "renewal envelope has invalid BSV anchor BEEF")
		return 0, false
	}
	if rec.NewAnchorTxID != "" && !strings.EqualFold(txHash.String(), strings.TrimSpace(rec.NewAnchorTxID)) {
		failArchive(rep, "renewal anchor txid mismatch vs BEEF")
		return 0, false
	}
	if tx.MerklePath == nil {
		return 0, true
	}
	root, rErr := tx.MerklePath.ComputeRoot(tx.TxID())
	if rErr != nil || root == nil {
		failArchive(rep, "renewal anchor has invalid BUMP")
		return 0, false
	}
	if !opts.OfflineStructural && opts.Tracker != nil {
		valid, vErr := opts.Tracker.IsValidRootForHeight(ctx, root, tx.MerklePath.BlockHeight)
		if vErr != nil {
			failArchive(rep, fmt.Sprintf("renewal anchor header lookup failed: %v", vErr))
			return 0, false
		}
		if !valid {
			rep.ReorgedAnchors++
			rep.Finality = "reorged_orphaned"
			failArchive(rep, "renewal anchor BUMP root rejected by PoW headers (orphaned/reorged branch)")
			return 0, false
		}
	}
	settled := int64(tx.MerklePath.BlockHeight)
	if rec.NotBeforeHeight > 0 && int64(rec.NotBeforeHeight) > settled {
		failArchive(rep, fmt.Sprintf("impossible renewal time bound: notBeforeHeight %d > settled block %d", rec.NotBeforeHeight, settled))
		return 0, false
	}
	return settled, true
}

func verifyRenewedArchive(
	ctx context.Context,
	files map[string][]byte,
	opts ArchiveVerifyOptions,
	depth int,
	rep *ArchiveVerifyReport,
) (*ArchiveVerifyReport, error) {
	if depth >= maxArchiveRenewalDepth {
		return failArchive(rep, fmt.Sprintf("archive renewal nesting depth exceeds %d", maxArchiveRenewalDepth)), nil
	}
	var rec ArchiveRenewalRecord
	if err := json.Unmarshal(files[ArchiveRenewalPath], &rec); err != nil {
		return failArchive(rep, "invalid .nektar/renewals.json: "+err.Error()), nil //nolint:nilerr // verification failure is returned in ArchiveVerifyReport
	}
	if rec.Version != 1 || rec.Format != ArchiveRenewalFormatV1 {
		return failArchive(rep, fmt.Sprintf("unsupported renewal envelope %q v=%d", rec.Format, rec.Version)), nil
	}
	if err := verifyArchiveRenewalSignature(rec); err != nil {
		return failArchive(rep, err.Error()), nil //nolint:nilerr // verification failure is returned in ArchiveVerifyReport
	}
	priorZip, ok := files[ArchivePriorZipPath]
	if !ok || len(priorZip) == 0 {
		return failArchive(rep, "missing .nektar/prior-archive.zip in renewal envelope"), nil
	}
	priorSum := sha256.Sum256(priorZip)
	if !strings.EqualFold(strings.TrimSpace(rec.PriorArchiveSHA256), hex.EncodeToString(priorSum[:])) {
		return failArchive(rep, "renewal priorArchiveSha256 mismatch (inner archive tampered)"), nil
	}

	outerSettledHeight, okOuter := verifyRenewalOuterAnchor(ctx, rec, opts, rep)
	if !okOuter {
		return rep, nil
	}

	innerRep, err := verifySpaceArchiveDepth(ctx, priorZip, opts, depth+1)
	if err != nil {
		return nil, err
	}
	if !innerRep.OK {
		return innerRep, nil
	}
	innerRep.RenewalsVerified++
	if outerSettledHeight > innerRep.AnchoredMaxHeight {
		innerRep.AnchoredMaxHeight = outerSettledHeight
		innerRep.AnchorsVerified++
		innerRep.SettledAnchors++
	}
	if rec.NotBeforeHeight > 0 && (innerRep.NotBeforeMinHeight == 0 || rec.NotBeforeHeight < innerRep.NotBeforeMinHeight) {
		innerRep.NotBeforeMinHeight = rec.NotBeforeHeight
	}
	finalizeArchiveVerdictAndFinality(innerRep, opts)
	innerRep.Reason = fmt.Sprintf("%s (%d evidence renewal(s) verified)", innerRep.Reason, innerRep.RenewalsVerified)
	return innerRep, nil
}

// recordFragmentTimeBounds extracts any signed NotBefore lower time bound from f.Provenance
// and fails closed if NotBeforeHeight exceeds the fragment's settled BSV anchor block height.
func recordFragmentTimeBounds(f ArchiveFragmentProof, heightByN map[int64]int64, rep *ArchiveVerifyReport) bool {
	if len(f.Provenance) == 0 {
		return true
	}
	prov, err := core.ParseProvenance(f.Provenance)
	if err != nil || prov.NotBeforeHeight == 0 {
		return true
	}
	if rep.NotBeforeMinHeight == 0 || prov.NotBeforeHeight < rep.NotBeforeMinHeight {
		rep.NotBeforeMinHeight = prov.NotBeforeHeight
	}
	if bh := heightByN[f.BatchN]; bh > 0 && int64(prov.NotBeforeHeight) > bh {
		failArchive(rep, fmt.Sprintf("impossible time bound: record seq=%d references block #%d after anchor block #%d", f.Seq, prov.NotBeforeHeight, bh))
		return false
	}
	return true
}

func recordArchiveSettledHeight(bh int64, rep *ArchiveVerifyReport) {
	if bh > rep.AnchoredMaxHeight {
		rep.AnchoredMaxHeight = bh
	}
}

func finalizeArchiveVerdictAndFinality(rep *ArchiveVerifyReport, opts ArchiveVerifyOptions) {
	if rep.ReorgedAnchors > 0 {
		rep.OK = false
		rep.Verdict = "red"
		rep.Finality = "reorged_orphaned"
		return
	}
	switch {
	case rep.AnchorsVerified == 0 && (rep.NotesVerified > 0 || rep.TracesVerified > 0):
		rep.Verdict = "amber"
		rep.Finality = "local_signed"
		rep.LatencyNote = "Locally signed only; awaiting 5-minute undo grace window and/or 20-second Hub timestamping batch (not yet settled on BSV)."
		rep.Reason = "Signed and unchanged · not yet anchored on BSV."
	case rep.AnchorsVerified > 0 && rep.SettledAnchors == 0:
		rep.Verdict = "amber"
		rep.Finality = "mempool_accepted"
		rep.LatencyNote = "Anchor transaction is broadcast without a block Merkle proof yet; awaiting BSV block confirmation."
		rep.Reason = "Signed and broadcast · awaiting BSV block settlement."
	case rep.AnchorsVerified > 0 && rep.SettledAnchors < rep.AnchorsVerified:
		rep.Verdict = "amber"
		rep.Finality = "mempool_accepted"
		rep.LatencyNote = fmt.Sprintf("%d of %d anchor(s) block-settled; remaining batch(es) awaiting BSV block confirmation.", rep.SettledAnchors, rep.AnchorsVerified)
		rep.Reason = "Verified: partial BSV block settlement (remaining anchors in mempool)."
	case rep.SettledAnchors > 0:
		rep.Verdict = "green"
		rep.Finality = "block_settled"
		if opts.OfflineStructural || opts.Tracker == nil {
			rep.LatencyNote = "Block Merkle proofs verified structurally offline (headers not re-checked against live PoW quorum)."
		}
		rep.Reason = "Verified: every note, manifest signature, and BSV proof matches."
	default:
		rep.Verdict = "green"
		rep.Finality = "local_signed"
		rep.Reason = "Verified: every note, manifest signature, and BSV proof matches."
	}
}
