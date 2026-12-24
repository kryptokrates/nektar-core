package memengine

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/lightwebinc/bcommon/guard"

	verifycore "github.com/kryptokrates/nektar-core/archive"
	"github.com/kryptokrates/nektar-core/contracts"
	"github.com/kryptokrates/nektar-core/core"
	policy "github.com/kryptokrates/nektar-core/guard"
	"github.com/kryptokrates/nektar-core/store"

	"github.com/kryptokrates/nektar-core/merkle"
	"github.com/kryptokrates/nektar-core/protocol"
)

// ShardChainReport summarizes local hash-chain, leaf-hash, automaton-transition, and anchor-chain integrity for one shard.
type ShardChainReport struct {
	Shard           string `json:"shard"`
	OK              bool   `json:"ok"`
	FragmentCount   int    `json:"fragmentCount"`
	VerifiedCount   int    `json:"verifiedCount"`
	TransitionCount      int    `json:"transitionCount,omitempty"`
	HeadStateQ           string `json:"headStateQ,omitempty"`
	HeadPhase            string `json:"headPhase,omitempty"`
	Accepting            bool   `json:"accepting,omitempty"`
	TransitionMerkleRoot string `json:"transitionMerkleRoot,omitempty"`
	HeadMmrRoot          string `json:"headMmrRoot,omitempty"`
	BrokenSeq       int64  `json:"brokenSeq,omitempty"`
	Reason          string `json:"reason,omitempty"`
	HeadChainHash   string `json:"headChainHash,omitempty"`
	AnchorCount     int    `json:"anchorCount"`
	AnchorsOK       bool   `json:"anchorsOk"`
}

// VerifyShardChain walks every fragment, transition, and anchor in shard in ascending order and verifies:
//  1. Unbroken seq continuity (catches silent SQLite deletion/insertion/reordering before anchoring),
//  2. PrevLeaf and ChainHash linkage via store.ComputeFragmentChainHash,
//  3. Unified L1-bound core.ComputeLeaf recomputation (binding HDP, H(E), MPERoot, ContentSHA256, CommitHash, TransitionHash)
//     and framed v2 HDP verification on non-forgotten plaintext fragments (plus plaintext-injection detection on CLKA rows),
//  4. Canonical CBOR Merkle Automaton transition chain continuity (prev_q -> next_q),
//  5. Strict NektarAnchor singleton UTXO spend lineage (tx_{n-1}:0 -> tx_n:0), R' chaining, StateHash (Q_n), and MMR root continuity.
func verifyChainTraceLeaf(f store.FragmentRecord, hdpBytes []byte) (string, bool) {
	transBytes, tErr := hex.DecodeString(strings.TrimSpace(f.TransitionHash))
	if tErr != nil || len(transBytes) != 32 {
		return fmt.Sprintf("missing 32-byte trace transitionHash at seq %d", f.Seq), false
	}
	if len(f.Data) > 0 {
		if err := protocol.VerifyTraceRecordPayload(f.Data, f.Class, transBytes); err != nil {
			return fmt.Sprintf("%v at seq %d", err, f.Seq), false
		}
	} else if len(f.Ciphertext) > 0 && f.LatticeEpoch == 0 && f.BorgGroup == "" {
		if err := protocol.VerifyTraceRecordPayload(f.Ciphertext, f.Class, transBytes); err != nil {
			return fmt.Sprintf("%v at seq %d", err, f.Seq), false
		}
	}
	recomputedLeaf := core.ToHex(protocol.ComputeTraceLeafEnvelope(hdpBytes, core.ComputeEH(f.Ciphertext), transBytes))
	if recomputedLeaf != f.Leaf {
		return fmt.Sprintf("trace 0x02 leaf hash tamper detected at seq %d", f.Seq), false
	}
	return "", true
}

func (s *Service) VerifyShardChain(shard string) (*ShardChainReport, error) {
	return s.VerifyShardChainAuthorized(shard, ownerPrincipal())
}

func verifyFragmentLeafCommitment(f store.FragmentRecord) (string, bool) {
	hdpBytes, hErr := hex.DecodeString(f.HDP)
	if hErr != nil || len(hdpBytes) != 32 {
		return fmt.Sprintf("invalid 32-byte HDP hex at seq %d", f.Seq), false
	}
	if f.LatticeEpoch > 0 && len(f.Data) > 0 {
		return fmt.Sprintf("unexpected plaintext data injected into CLKA-encrypted fragment at seq %d", f.Seq), false
	}
	if f.BorgGroup == "" && f.LatticeEpoch == 0 && len(f.Data) > 0 {
		if len(f.Provenance) == 0 || !core.VerifyHDP(f.Data, f.Provenance, hdpBytes) {
			return fmt.Sprintf("plaintext/provenance HDP tamper detected at seq %d", f.Seq), false
		}
	}
	if core.NormalizeRecordClass(f.RecordClass) == core.RecordClassTrace {
		return verifyChainTraceLeaf(f, hdpBytes)
	}
	mpeBytes, mErr := hex.DecodeString(strings.TrimSpace(f.MPERoot))
	if mErr != nil || len(mpeBytes) != 32 {
		return fmt.Sprintf("missing 32-byte L1 MPE root at seq %d", f.Seq), false
	}
	var contentBytes, commitBytes, transBytes []byte
	if s := strings.TrimSpace(f.ContentSHA256); s != "" {
		b, cErr := hex.DecodeString(s)
		if cErr != nil || len(b) != 32 {
			return fmt.Sprintf("invalid 32-byte contentSha256 at seq %d", f.Seq), false
		}
		contentBytes = b
	}
	if s := strings.TrimSpace(f.CommitHash); s != "" {
		cb, cErr := hex.DecodeString(s)
		if cErr != nil || len(cb) != 32 {
			return fmt.Sprintf("invalid 32-byte commitHash at seq %d", f.Seq), false
		}
		commitBytes = cb
	}
	if s := strings.TrimSpace(f.TransitionHash); s != "" {
		tb, tErr := hex.DecodeString(s)
		if tErr != nil || len(tb) != 32 {
			return fmt.Sprintf("invalid 32-byte transitionHash at seq %d", f.Seq), false
		}
		transBytes = tb
	}
	var deltaBytes []byte
	if s := strings.TrimSpace(f.DeltaPatchHash); s != "" {
		db, dErr := hex.DecodeString(s)
		if dErr != nil || len(db) != 32 {
			return fmt.Sprintf("invalid 32-byte deltaPatchHash at seq %d", f.Seq), false
		}
		deltaBytes = db
	}
	recomputedLeaf := core.ToHex(core.ComputeLeaf(core.Fragment{
		Data:           f.Data,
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
	if recomputedLeaf != f.Leaf {
		return fmt.Sprintf("leaf hash tamper detected at seq %d", f.Seq), false
	}
	return "", true
}

func verifyShardFragments(frags []store.FragmentRecord, rep *ShardChainReport) bool {
	var prevLeaf, prevChain string
	var expectedSeq int64 = 1
	for _, f := range frags {
		if f.Seq != expectedSeq {
			rep.OK = false
			rep.BrokenSeq = expectedSeq
			rep.Reason = fmt.Sprintf("sequence gap or reorder: expected seq %d, found %d", expectedSeq, f.Seq)
			return false
		}
		if f.ChainHash == "" {
			rep.OK = false
			rep.BrokenSeq = f.Seq
			rep.Reason = fmt.Sprintf("missing chain_hash at seq %d", f.Seq)
			return false
		}
		if f.Seq > 1 && f.PrevLeaf != prevLeaf {
			rep.OK = false
			rep.BrokenSeq = f.Seq
			rep.Reason = fmt.Sprintf("prev_leaf broken at seq %d: got %s want %s", f.Seq, f.PrevLeaf, prevLeaf)
			return false
		}
		wantChain := store.ComputeFragmentChainHash(prevChain, f.Leaf)
		if f.ChainHash != wantChain {
			rep.OK = false
			rep.BrokenSeq = f.Seq
			rep.Reason = fmt.Sprintf("chain_hash mismatch at seq %d: got %s want %s", f.Seq, f.ChainHash, wantChain)
			return false
		}
		prevChain = f.ChainHash

		// Verify local plaintext/ciphertext unified L1-bound leaf commitment on non-forgotten rows
		// AND on retracted anchored encrypted rows whose Ciphertext is preserved under §11.
		if !f.Forgotten || (f.BatchN >= 0 && len(f.Ciphertext) > 0) {
			if reason, ok := verifyFragmentLeafCommitment(f); !ok {
				rep.OK = false
				rep.BrokenSeq = f.Seq
				rep.Reason = reason
				return false
			}
		}

		prevLeaf = f.Leaf
		rep.VerifiedCount++
		expectedSeq++
	}
	rep.HeadChainHash = prevChain
	return true
}

func verifyShardTransitions(transitions []store.TransitionRow, rep *ShardChainReport) ([]core.TransitionRecord, bool) {
	if len(transitions) == 0 {
		return nil, true
	}
	rep.TransitionCount = len(transitions)
	decoded := make([]core.TransitionRecord, 0, len(transitions))
	for _, tr := range transitions {
		dec, dErr := core.DecodeTransitionCBOR(tr.BodyCBOR)
		if dErr != nil {
			rep.OK = false
			rep.BrokenSeq = tr.Seq
			rep.Reason = fmt.Sprintf("corrupt transition CBOR at seq %d: %v", tr.Seq, dErr)
			return nil, false
		}
		if !strings.EqualFold(core.ToHex(dec.Hash), tr.Hash) ||
			!strings.EqualFold(core.ToHex(dec.PrevStateQ), tr.PrevQ) ||
			!strings.EqualFold(core.ToHex(dec.NextStateQ), tr.NextQ) {
			rep.OK = false
			rep.BrokenSeq = tr.Seq
			rep.Reason = fmt.Sprintf("transition column/CBOR mismatch at seq %d", tr.Seq)
			return nil, false
		}
		decoded = append(decoded, dec)
	}
	res, err := core.VerifyTransitionChainWithOptions(core.Zero32Bytes(), decoded, core.TransitionVerifyOptions{})
	if err != nil {
		rep.OK = false
		rep.Reason = fmt.Sprintf("automaton transition chain invalid: %v", err)
		return nil, false
	}
	rep.HeadStateQ = core.ToHex(res.FinalQ)
	rep.HeadPhase = string(res.FinalPhase)
	rep.Accepting = res.Accepting
	if mr, mErr := merkle.ComputeTransitionMerkleRoot(decoded); mErr == nil {
		rep.TransitionMerkleRoot = core.ToHex(mr)
	}
	return decoded, true
}

type anchorChainCursor struct {
	prevRp           []byte
	prevStateQ       []byte
	mmr              *merkle.MMR
	prevAnchorTx     *transaction.Transaction
	prevWasSponsored bool
	prevWasLegacy    bool
	genesisShard     string
	genesisOwnerPub  string
}

func verifySingleAnchor(i int, total int, a store.BatchAnchor, cur *anchorChainCursor, rep *ShardChainReport) bool {
	failAnchor := func(reason string) bool {
		rep.OK = false
		rep.AnchorsOK = false
		rep.Reason = reason
		return false
	}
	if a.N != int64(i) {
		return failAnchor(fmt.Sprintf("anchor batch gap at n=%d (found n=%d)", i, a.N))
	}
	rBytes, err1 := hex.DecodeString(a.RootHex)
	rpBytes, err2 := hex.DecodeString(a.ChainedHex)
	if err1 != nil || err2 != nil || len(rBytes) != 32 || len(rpBytes) != 32 {
		return failAnchor(fmt.Sprintf("invalid anchor R/Rp hex at n=%d", a.N))
	}
	wantRp := core.ChainRp(cur.prevRp, rBytes, uint64(a.Size))
	if !core.EqualBytes(rpBytes, wantRp) {
		return failAnchor(fmt.Sprintf("anchor Rp chain mismatch at n=%d", a.N))
	}
	if _, mErr := cur.mmr.Append(rBytes); mErr != nil {
		return failAnchor(fmt.Sprintf("anchor MMR append error at n=%d: %v", a.N, mErr))
	}
	wantMmr := cur.mmr.Root()

	// 1. Zero-Wallet Sponsored Hub Notarization batch: verify composite Hub proof structurally,
	// verify R'/MMR/Q_n continuity, and reset direct UTXO lineage cursor cleanly.
	if isSponsored, _, _, sErr := verifycore.VerifySponsoredBatchAnchor(context.Background(), a.RootHex, a.TxID, a.Size, a.BatchMetaJSON, a.Beef, verifycore.CompositeVerifyOptions{
		OfflineStructural: true,
		AllowUnsettled:    true,
	}); isSponsored {
		if sErr != nil {
			return failAnchor(fmt.Sprintf("anchor n=%d sponsored verification failed: %v", a.N, sErr))
		}
		var nextQ []byte
		if len(a.BatchMetaJSON) > 0 {
			metaHash, ok := store.RecomputeBatchMetaHash(a.BatchMetaJSON)
			if !ok {
				return failAnchor(fmt.Sprintf("anchor n=%d malformed BatchMetaJSON", a.N))
			}
			nextQ = core.ChainStateQ(cur.prevStateQ, rBytes, metaHash, wantMmr)
			if a.StateHash != "" && !strings.EqualFold(core.ToHex(nextQ), a.StateHash) {
				return failAnchor(fmt.Sprintf("anchor n=%d sponsored StateHash Q_n mismatch", a.N))
			}
		} else if sq := decodeHex32(a.StateHash); len(sq) == 32 {
			nextQ = sq
		} else {
			nextQ = cur.prevStateQ
		}
		cur.prevAnchorTx = nil
		cur.prevWasSponsored = true
		cur.prevWasLegacy = false
		cur.prevRp = rpBytes
		cur.prevStateQ = nextQ
		rep.HeadMmrRoot = core.ToHex(wantMmr)
		if len(nextQ) == 32 {
			rep.HeadStateQ = core.ToHex(nextQ)
		}
		return true
	}

	if len(a.Beef) == 0 {
		return failAnchor(fmt.Sprintf("anchor n=%d missing AtomicBEEF for UTXO lineage check", a.N))
	}
	curBeef, curTx, txHash, pErr := guard.ParseBEEF(a.Beef, guard.DefaultBound)
	if pErr != nil || curTx == nil || txHash == nil || txHash.String() != a.TxID {
		return failAnchor(fmt.Sprintf("anchor n=%d invalid BEEF or txid mismatch", a.N))
	}
	if len(curTx.Outputs) == 0 || curTx.Outputs[0].LockingScript == nil {
		return failAnchor(fmt.Sprintf("anchor n=%d missing NektarAnchor output 0", a.N))
	}
	if !contracts.IsSpendableNektarAnchorScript(*curTx.Outputs[0].LockingScript) {
		// Pre-v4 non-spendable historical anchor (e.g., legacy OP_RETURN / older artifact revision):
		// still verify R', MMR, and Q_n continuity, and mark legacy boundary so a subsequent v4 upgrade re-seeds cleanly.
		var nextQ []byte
		if len(a.BatchMetaJSON) > 0 {
			metaHash, ok := store.RecomputeBatchMetaHash(a.BatchMetaJSON)
			if !ok {
				return failAnchor(fmt.Sprintf("anchor n=%d malformed BatchMetaJSON", a.N))
			}
			nextQ = core.ChainStateQ(cur.prevStateQ, rBytes, metaHash, wantMmr)
			if a.StateHash != "" && !strings.EqualFold(core.ToHex(nextQ), a.StateHash) {
				return failAnchor(fmt.Sprintf("anchor n=%d legacy StateHash Q_n mismatch", a.N))
			}
		} else if sq := decodeHex32(a.StateHash); len(sq) == 32 {
			nextQ = sq
		} else {
			nextQ = cur.prevStateQ
		}
		_ = total
		cur.prevAnchorTx = nil
		cur.prevWasLegacy = true
		cur.prevWasSponsored = false
		cur.prevRp = rpBytes
		cur.prevStateQ = nextQ
		rep.HeadMmrRoot = core.ToHex(wantMmr)
		if len(nextQ) == 32 {
			rep.HeadStateQ = core.ToHex(nextQ)
		}
		return true
	}

	st, dErr := contracts.DecodeNektarAnchor(*curTx.Outputs[0].LockingScript)
	if dErr != nil {
		return failAnchor(fmt.Sprintf("anchor n=%d invalid spendable META NektarAnchor: %v", a.N, dErr))
	}
	if st.N != uint64(a.N) || st.Size != uint64(a.Size) ||
		!core.EqualBytes(st.R, rBytes) || !core.EqualBytes(st.Rp, rpBytes) ||
		!core.EqualBytes(st.MmrRoot, wantMmr) {
		return failAnchor(fmt.Sprintf("anchor n=%d locking script state mismatches persisted batch anchor or MMR root", a.N))
	}
	if a.StateHash != "" && !strings.EqualFold(core.ToHex(st.StateHash), a.StateHash) {
		return failAnchor(fmt.Sprintf("anchor n=%d on-chain StateHash Q_n mismatches persisted anchor", a.N))
	}
	var meta protocol.BatchAnchorMeta
	if len(a.BatchMetaJSON) > 0 {
		_ = json.Unmarshal(a.BatchMetaJSON, &meta)
		metaHash, ok := store.RecomputeBatchMetaHash(a.BatchMetaJSON)
		if !ok {
			return failAnchor(fmt.Sprintf("anchor n=%d malformed BatchMetaJSON", a.N))
		}
		wantQ := core.ChainStateQ(cur.prevStateQ, rBytes, metaHash, wantMmr)
		if !core.EqualBytes(st.StateHash, wantQ) {
			return failAnchor(fmt.Sprintf("anchor n=%d StateHash Q_n recomputation mismatch", a.N))
		}
	}
	if cur.genesisShard == "" {
		cur.genesisShard = st.Shard
		cur.genesisOwnerPub = st.OwnerPub
	} else if st.Shard != cur.genesisShard || st.OwnerPub != cur.genesisOwnerPub {
		return failAnchor(fmt.Sprintf("anchor n=%d mutated immutable genesis shard/ownerPub", a.N))
	}
	if cur.prevAnchorTx != nil {
		if meta.ReanchorReason == protocol.ReanchorCustodyHandoff {
			prevSt, pErr := contracts.DecodeNektarAnchor(*cur.prevAnchorTx.Outputs[0].LockingScript)
			if pErr != nil || bytes.Equal(prevSt.OwnerPKH, st.OwnerPKH) {
				return failAnchor(fmt.Sprintf("anchor n=%d custody_handoff refused: ownerPKH unchanged", a.N))
			}
			if meta.AuthorSigHex != "" && meta.AuthorPubHex != "" {
				auth := contracts.AnchorAuthorship{
					Method:        "batch",
					Shard:         st.Shard,
					N:             st.N,
					TimestampUnix: meta.AuthorTimeUnix,
					OwnerPubHex:   meta.AuthorPubHex,
					SigDERHex:     meta.AuthorSigHex,
					RHex:          meta.RootHex,
					RpHex:         meta.RpHex,
					StateHashHex:  meta.StateHash,
				}
				if aErr := contracts.VerifyAnchorAuthorship(auth); aErr != nil {
					return failAnchor(fmt.Sprintf("anchor n=%d custody_handoff authorship invalid: %v", a.N, aErr))
				}
			}
		} else if lErr := contracts.VerifyAnchorUTXOLineageWithBEEF(cur.prevAnchorTx, curTx, curBeef); lErr != nil {
			return failAnchor(fmt.Sprintf("anchor n=%d UTXO spend lineage broken: %v", a.N, lErr))
		}
	} else if i > 0 && !cur.prevWasSponsored && !cur.prevWasLegacy {
		return failAnchor(fmt.Sprintf("anchor n=%d missing predecessor UTXO spend lineage", a.N))
	}
	cur.prevAnchorTx = curTx
	cur.prevWasSponsored = false
	cur.prevWasLegacy = false
	cur.prevRp = rpBytes
	cur.prevStateQ = append([]byte(nil), st.StateHash...)
	rep.HeadMmrRoot = core.ToHex(wantMmr)
	if len(st.StateHash) == 32 {
		rep.HeadStateQ = core.ToHex(st.StateHash)
	}
	return true
}

// VerifyShardChainAuthorized enforces system-shard denial for non-operators before verifying shard integrity.
func (s *Service) VerifyShardChainAuthorized(shard string, principal policy.Principal) (*ShardChainReport, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("memory: store not initialized")
	}
	if err := ValidateShardName(shard, isOperatorPrincipal(principal)); err != nil {
		return nil, err
	}
	frags, err := s.db.ListFragments(shard)
	if err != nil {
		return nil, err
	}
	rep := &ShardChainReport{
		Shard:         shard,
		OK:            true,
		FragmentCount: len(frags),
		AnchorsOK:     true,
	}

	if !verifyShardFragments(frags, rep) {
		return rep, nil
	}

	// Verify Merkle Automaton transitions chain if present.
	transitions, tErr := s.db.ListAllTransitions(shard)
	if tErr != nil {
		return nil, fmt.Errorf("memory: list transitions for %s: %w", shard, tErr)
	}
	decodedTrs, trOK := verifyShardTransitions(transitions, rep)
	if !trOK {
		return rep, nil
	}
	if adjRows, aErr := s.db.ListAdjudicationTransitionRows(shard); aErr != nil {
		return nil, fmt.Errorf("memory: list adjudication transitions for %s: %w", shard, aErr)
	} else if len(adjRows) > 0 {
		adjChain := make([]protocol.AdjudicationTransition, 0, len(adjRows))
		for _, row := range adjRows {
			var tr protocol.AdjudicationTransition
			if uErr := json.Unmarshal(row.BodyJSON, &tr); uErr != nil {
				rep.OK = false
				rep.BrokenSeq = int64(row.Seq) // #nosec G115 -- monotonic SQLite row seq
				rep.Reason = fmt.Sprintf("corrupt adjudication transition JSON at seq %d: %v", row.Seq, uErr)
				return rep, nil
			}
			adjChain = append(adjChain, tr)
		}
		if _, vErr := protocol.VerifyAdjudicationChain(adjChain, ""); vErr != nil {
			rep.OK = false
			rep.Reason = fmt.Sprintf("adjudication transition chain invalid: %v", vErr)
			return rep, nil
		}
	}

	anchors, err := s.db.ListAnchors(shard)
	if err != nil {
		return nil, err
	}
	rep.AnchorCount = len(anchors)
	mmr, _ := merkle.NewMMR(nil)
	cur := &anchorChainCursor{
		prevRp:     core.Zero32Bytes(),
		prevStateQ: core.Zero32Bytes(),
		mmr:        mmr,
	}
	for i, a := range anchors {
		if !verifySingleAnchor(i, len(anchors), a, cur, rep) {
			return rep, nil
		}
		if len(decodedTrs) > 0 {
			if mErr := protocol.VerifyV4BatchMetaTransitionRoot(a.BatchMetaJSON, decodedTrs); mErr != nil {
				rep.OK, rep.AnchorsOK = false, false
				rep.Reason = fmt.Sprintf("anchor n=%d %v", a.N, mErr)
				return rep, nil
			}
		}
	}
	if len(decodedTrs) > 0 && hasV4StoreAnchor(anchors) && !shardHasAcceptingPhase(decodedTrs) {
		rep.OK = false
		rep.Reason = fmt.Sprintf("v4-anchored shard %s automaton trace has no accepting state in F (phase=%s)", shard, rep.HeadPhase)
		return rep, nil
	}

	return rep, nil
}

// VerifyAllShardsIntegrity verifies every non-system shard in the local store.
func (s *Service) VerifyAllShardsIntegrity() ([]ShardChainReport, error) {
	shards, err := s.ListUserShards()
	if err != nil {
		return nil, err
	}
	out := make([]ShardChainReport, 0, len(shards))
	for _, sh := range shards {
		r, err := s.VerifyShardChain(sh)
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	return out, nil
}

// FragmentFieldProof is an L1-bound selective-disclosure Merkle Proof Entity (MPE) proving chosen
// metadata fields of a fragment (e.g. source, time, modelId, class, level, hdp, path, chirpUrl)
// directly against its BSV NektarAnchor UTXO ProofBundle without revealing plaintext.
type FragmentFieldProof struct {
	Shard               string                           `json:"shard"`
	Seq                 int64                            `json:"seq"`
	Leaf                string                           `json:"leaf"`
	HDP                 string                           `json:"hdp"`
	CiphertextHash      string                           `json:"ciphertextHash"`
	ContentSHA256       string                           `json:"contentSha256,omitempty"`
	CommitHash          string                           `json:"commitHash,omitempty"`
	TransitionHash      string                           `json:"transitionHash,omitempty"`
	RecordClass         string                           `json:"recordClass,omitempty"`
	Level               int                              `json:"level,omitempty"`
	Public              bool                             `json:"public,omitempty"`
	Tainted             bool                             `json:"tainted,omitempty"`
	Distilled           bool                             `json:"distilled,omitempty"`
	DeltaPatchHash      string                           `json:"deltaPatchHash,omitempty"`
	FieldsRoot          string                           `json:"fieldsRoot"`
	Anchored            bool                             `json:"anchored"`
	Proof               *merkle.SelectiveDisclosureProof `json:"proof"`
	DisclosedClaims     []DisclosedClaimOpening          `json:"disclosedClaims,omitempty"`
	DisclosedAssertions []DisclosedAssertionOpening      `json:"disclosedAssertions,omitempty"`
	ProofBundle         *contracts.ProofBundle           `json:"proofBundle"`
}

// ProveFragmentFields builds an L1-bound MPE proof over fragment (shard, seq) metadata and discloses
// ONLY the requested fields, strictly requiring an anchored NektarAnchor UTXO ProofBundle.
func (s *Service) ProveFragmentFields(ctx context.Context, shard string, seq int64, fields []string) (*FragmentFieldProof, error) {
	return s.ProveFragmentFieldsAuthorized(ctx, shard, seq, fields, ownerPrincipal())
}

func (s *Service) reconstructCommittedMPEForRecord(f store.FragmentRecord, prov core.Provenance, plain []byte, dataHash string) (*merkle.MPE, []protocol.AtomicClaim, error) {
	isEncrypted := f.LatticeEpoch > 0 || f.BorgGroup != ""
	hdpBytes, _ := hex.DecodeString(strings.TrimSpace(f.HDP))
	claims := s.reconstructFragmentAtomicClaims(f, plain)
	baseSpec := fragmentMPESpec{
		shard:       f.Shard,
		hdpHex:      f.HDP,
		hdpBytes:    hdpBytes,
		prov:        prov,
		level:       f.Level,
		class:       f.Class,
		relPath:     f.Path,
		mediaType:   f.MediaType,
		chirpURL:    f.ChirpURL,
		dataHashHex: dataHash,
		claims:      claims,
		encrypted:   isEncrypted,
		data:        plain,
	}
	mpe, err := buildCommittedFragmentMPE(baseSpec)
	if err != nil {
		return nil, nil, err
	}
	if f.MPERoot != "" && !strings.EqualFold(mpe.RootHex, f.MPERoot) {
		legacyClaims := make([]protocol.AtomicClaim, len(claims))
		hadAssertions := false
		for i, c := range claims {
			if c.Assertion != nil {
				hadAssertions = true
			}
			c.Assertion = nil
			legacyClaims[i] = c
		}
		if hadAssertions {
			baseSpec.claims = legacyClaims
			if legacyMPE, lErr := buildCommittedFragmentMPE(baseSpec); lErr == nil && strings.EqualFold(legacyMPE.RootHex, f.MPERoot) {
				return legacyMPE, legacyClaims, nil
			}
		}
	}
	return mpe, claims, nil
}

// ProveFragmentFieldsAuthorized enforces system-shard denial and Cedar read authorization before proving fields.
func (s *Service) ProveFragmentFieldsAuthorized(ctx context.Context, shard string, seq int64, fields []string, principal policy.Principal) (*FragmentFieldProof, error) {
	return s.proveFragmentFieldsWithOptionalAuthorized(ctx, shard, seq, fields, nil, principal)
}

func (s *Service) proveFragmentFieldsWithOptionalAuthorized(ctx context.Context, shard string, seq int64, fields []string, optionalFields []string, principal policy.Principal) (*FragmentFieldProof, error) {
	isOp := isOperatorPrincipal(principal)
	if err := ValidateShardName(shard, isOp); err != nil {
		return nil, err
	}
	f, err := s.db.GetFragment(shard, seq)
	if err != nil {
		return nil, err
	}
	if !isOp {
		if dec, aErr := s.AuthorizeAction(principal, "read", policy.Resource{
			Type:  "Fragment",
			ID:    fmt.Sprintf("%s#%d", f.Shard, f.Seq),
			Level: int64(f.Level),
			Shard: f.Shard,
			Class: f.Class,
		}); aErr != nil || !dec.Allow {
			if aErr != nil {
				return nil, fmt.Errorf("memory: cedar prove-fields policy error: %w", aErr)
			}
			return nil, fmt.Errorf("memory: cedar policy denied prove-fields on %s#%d", f.Shard, f.Seq)
		}
	}
	if f.Forgotten {
		return nil, errors.New("memory: cannot prove fields of a forgotten fragment")
	}
	if f.MPERoot == "" {
		return nil, errors.New("memory: fragment lacks an L1-committed MPE root")
	}
	if f.BatchN < 0 {
		return nil, errors.New("memory: fragment must be anchored in a NektarAnchor UTXO before proving fields")
	}
	prov, err := core.ParseProvenance(f.Provenance)
	if err != nil {
		return nil, fmt.Errorf("memory: parse provenance: %w", err)
	}
	var plain []byte
	if len(f.Data) > 0 {
		plain = f.Data
	} else if f.LatticeEpoch > 0 || f.BorgGroup != "" {
		if pt, ok := s.openFragmentPlaintext(ctx, f, openPlaintextOpts{
			principal: principal,
			callerPub: s.port.IdentityPubHex(),
		}); ok {
			plain = pt
		}
	}
	dataHash := ""
	switch {
	case f.ContentSHA256 != "":
		dataHash = f.ContentSHA256
	case len(plain) > 0:
		dataHash = hex.EncodeToString(core.SHA256(plain))
	}

	mpe, claims, err := s.reconstructCommittedMPEForRecord(f, prov, plain, dataHash)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(mpe.RootHex, f.MPERoot) {
		return nil, fmt.Errorf("memory: committed MPE root mismatch (%s != %s)", mpe.RootHex, f.MPERoot)
	}
	proveKeys := append([]string(nil), fields...)
	for _, optKey := range optionalFields {
		if _, ok := mpe.Values[optKey]; ok {
			proveKeys = append(proveKeys, optKey)
		}
	}
	sdp, err := mpe.ProveFields(proveKeys)
	if err != nil {
		return nil, err
	}
	disclosed, disclosedAsserts := buildDisclosedClaimAndAssertionOpenings(f, plain, claims, sdp.Fields)
	pb, vr, pErr := s.Prove(ctx, shard, seq)
	if pErr != nil {
		return nil, fmt.Errorf("memory: anchor UTXO proof unavailable for %s#%d: %w", shard, seq, pErr)
	}
	if pb == nil {
		return nil, fmt.Errorf("memory: anchor UTXO proof unavailable for %s#%d", shard, seq)
	}
	if vr != nil && !vr.OK && vr.Reason != "Unsettled" && vr.Reason != "InsufficientDepth" && vr.Reason != "TrackerUnavailable" {
		return nil, fmt.Errorf("memory: anchor UTXO proof failed (%s: %s)", vr.Reason, vr.Detail)
	}
	return &FragmentFieldProof{
		Shard:               f.Shard,
		Seq:                 f.Seq,
		Leaf:                f.Leaf,
		HDP:                 f.HDP,
		CiphertextHash:      hex.EncodeToString(core.ComputeEH(f.Ciphertext)),
		ContentSHA256:       f.ContentSHA256,
		CommitHash:          f.CommitHash,
		TransitionHash:      f.TransitionHash,
		RecordClass:         f.RecordClass,
		Level:               f.Level,
		Public:              f.Public,
		Tainted:             f.Tainted,
		Distilled:           f.Distilled,
		DeltaPatchHash:      f.DeltaPatchHash,
		FieldsRoot:          mpe.RootHex,
		Anchored:            true,
		Proof:               sdp,
		DisclosedClaims:     disclosed,
		DisclosedAssertions: disclosedAsserts,
		ProofBundle:         pb,
	}, nil
}

func buildDisclosedClaimAndAssertionOpenings(
	f store.FragmentRecord,
	plain []byte,
	claims []protocol.AtomicClaim,
	fields []merkle.DisclosedField,
) ([]DisclosedClaimOpening, []DisclosedAssertionOpening) {
	if len(claims) == 0 {
		return nil, nil
	}
	isEncrypted := f.LatticeEpoch > 0 || f.BorgGroup != ""
	hdpBytes, _ := hex.DecodeString(strings.TrimSpace(f.HDP))
	claimByKey := make(map[string]protocol.AtomicClaim, len(claims))
	assertByKey := make(map[string]protocol.CanonicalAssertion, len(claims))
	for _, c := range claims {
		claimByKey[protocol.MPEClaimKey(c.Index)] = c
		if c.Assertion != nil {
			assertByKey[protocol.MPEAssertionKey(c.Index)] = *c.Assertion
		}
	}
	blindHex := func(idx int) string {
		if !isEncrypted || len(plain) == 0 || len(hdpBytes) != 32 {
			return ""
		}
		tok := protocol.DeriveClaimBlindingToken(plain, hdpBytes, idx)
		return hex.EncodeToString(tok[:])
	}
	var disclosed []DisclosedClaimOpening
	var disclosedAsserts []DisclosedAssertionOpening
	for _, df := range fields {
		if c, ok := claimByKey[df.Key]; ok {
			disclosed = append(disclosed, DisclosedClaimOpening{
				Claim:            c,
				BlindingTokenHex: blindHex(c.Index),
			})
		} else if ca, okA := assertByKey[df.Key]; okA {
			disclosedAsserts = append(disclosedAsserts, DisclosedAssertionOpening{
				Assertion:        ca,
				BlindingTokenHex: blindHex(ca.Index),
			})
		}
	}
	return disclosed, disclosedAsserts
}
