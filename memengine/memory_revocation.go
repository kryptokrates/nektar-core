package memengine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	verifycore "github.com/kryptokrates/nektar-core/archive"
	"github.com/kryptokrates/nektar-core/contracts"
	"github.com/kryptokrates/nektar-core/store"

	"github.com/kryptokrates/nektar-core/merkle"
)

type revocationMetaEntry struct {
	Reason          string `json:"reason"`
	Timestamp       int64  `json:"timestamp"`
	RotatedAt       int64  `json:"rotatedAt,omitempty"`
	CompromisedFrom int64  `json:"compromisedFrom,omitempty"` // 0 = retroactive full compromise; >0 = compromised starting at this unix second
}

type revocationFragmentPayload struct {
	Kind              string `json:"kind"`
	KeyID             string `json:"keyId"`
	KeySMTDigest      string `json:"keySmtDigest"`
	ValueDigest       string `json:"valueDigest"`
	RevocationSMTRoot string `json:"revocationSmtRoot"`
	Reason            string `json:"reason"`
	Timestamp         int64  `json:"timestamp"`
	RotatedAt         int64  `json:"rotatedAt"`
	CompromisedFrom   int64  `json:"compromisedFrom"`
}

// RevocationKeyDigest maps an arbitrary public key or credential identifier hex/string
// to its canonical 32-byte 256-bit Sparse Merkle Tree key `SHA256("nektar:smt:key:v1:" || lower(id))` (§19).
func RevocationKeyDigest(keyID string) [32]byte { return verifycore.RevocationKeyDigest(keyID) }

func replayRevocationChain(db *store.DB, stopAtRoot string) (*merkle.SparseMerkleTree, map[string]revocationMetaEntry, bool) {
	smt := merkle.NewSparseMerkleTree()
	meta := make(map[string]revocationMetaEntry)
	if db == nil {
		return smt, meta, false
	}
	frags, err := db.ListFragments(RevocationsShard)
	if err != nil {
		return smt, meta, false
	}
	pin := strings.ToLower(strings.TrimSpace(stopAtRoot))
	for _, rec := range frags {
		var p revocationFragmentPayload
		if json.Unmarshal(rec.Data, &p) != nil || p.Kind != "key_revocation" {
			continue
		}
		kd, errK := hex.DecodeString(p.KeySMTDigest)
		vb, errV := hex.DecodeString(p.ValueDigest)
		if errK != nil || errV != nil || len(kd) != 32 || len(vb) != 32 {
			continue
		}
		var ka, va [32]byte
		copy(ka[:], kd)
		copy(va[:], vb)
		smt.Update(ka, va)
		if cleanKey := strings.ToLower(strings.TrimSpace(p.KeyID)); cleanKey != "" {
			meta[cleanKey] = revocationMetaEntry{
				Reason:          p.Reason,
				Timestamp:       p.Timestamp,
				RotatedAt:       p.RotatedAt,
				CompromisedFrom: p.CompromisedFrom,
			}
		}
		if pin != "" && (strings.EqualFold(smt.RootHex(), pin) || strings.EqualFold(p.RevocationSMTRoot, pin)) {
			return smt, meta, true
		}
	}
	return smt, meta, pin == ""
}

func hydrateRevocationSMT(db *store.DB) *merkle.SparseMerkleTree {
	smt, _, _ := replayRevocationChain(db, "")
	return smt
}

// RevocationSMTRoot returns the current 64-hex root of the node's 256-bit key-revocation Sparse Merkle Tree (§19).
func (s *Service) RevocationSMTRoot() string {
	if s == nil {
		return merkle.DefaultEmptySMTRootHex()
	}
	s.revMu.RLock()
	defer s.revMu.RUnlock()
	if s.revocationSMT == nil {
		return merkle.DefaultEmptySMTRootHex()
	}
	return s.revocationSMT.RootHex()
}

// IsKeyRevoked reports whether keyID (compressed secp256k1 pubkey hex, BabyJubjub authority pubkey hex,
// or holder pubkey identifier) has been revoked in the §19 Sparse Merkle Tree.
func (s *Service) IsKeyRevoked(keyID string) bool {
	if s == nil || strings.TrimSpace(keyID) == "" {
		return false
	}
	kd := RevocationKeyDigest(keyID)
	s.revMu.RLock()
	defer s.revMu.RUnlock()
	if s.revocationSMT == nil {
		return false
	}
	_, revoked := s.revocationSMT.Get(kd)
	return revoked
}

// ProveKeyRevocation returns a 256-bit Sparse Merkle inclusion (`Included == true`) or non-inclusion
// (`Included == false`) proof for keyID together with the corresponding SMT root hex (§19).
func (s *Service) ProveKeyRevocation(keyID string) (*merkle.SMTProof, string) {
	kd := RevocationKeyDigest(keyID)
	s.revMu.RLock()
	defer s.revMu.RUnlock()
	if s.revocationSMT == nil {
		empty := merkle.NewSparseMerkleTree()
		return empty.Prove(kd), empty.RootHex()
	}
	return s.revocationSMT.Prove(kd), s.revocationSMT.RootHex()
}

// RevokeKey records keyID as cryptographically revoked in the 256-bit Sparse Merkle Tree (§19),
// persists the updated SMT map, and appends a signed revocation vertex to __revocations__.
func (s *Service) RevokeKey(ctx context.Context, keyID string, reason string) (string, error) {
	return s.revokeKeyAt(ctx, keyID, reason, time.Now().Unix(), 0, 0)
}

// RevokeKeyCompromisedFrom revokes keyID starting at compromisedFromUnix (0 = full retroactive compromise;
// >0 = signatures prior to compromisedFromUnix remain historically valid under pinned prior RevocationSMTRoot).
func (s *Service) RevokeKeyCompromisedFrom(ctx context.Context, keyID, reason string, compromisedFromUnix int64) (string, error) {
	return s.revokeKeyAt(ctx, keyID, reason, time.Now().Unix(), 0, compromisedFromUnix)
}

func (s *Service) revokeKeyAt(ctx context.Context, keyID, reason string, now, rotatedAt, compromisedFrom int64) (string, error) {
	clean := strings.ToLower(strings.TrimSpace(keyID))
	if clean == "" {
		return "", errors.New("memory: keyID is required for RevokeKey")
	}
	if now <= 0 {
		now = time.Now().Unix()
	}
	kd := RevocationKeyDigest(clean)
	val := sha256.Sum256(fmt.Appendf(nil, "revoked:%s:%d:%s", clean, now, reason))

	tmpSMT := hydrateRevocationSMT(s.db)
	tmpSMT.Update(kd, val)
	newRoot := tmpSMT.RootHex()

	// Commit signed __revocations__ fragment as sole source of truth (zero mutable KV shadow state).
	if _, _, err := s.CommitSystemAuditRecord(ctx, RevocationsShard, "key-revocation", map[string]any{
		"kind":              "key_revocation",
		"keyId":             clean,
		"keySmtDigest":      hex.EncodeToString(kd[:]),
		"valueDigest":       hex.EncodeToString(val[:]),
		"revocationSmtRoot": newRoot,
		"reason":            reason,
		"timestamp":         now,
		"rotatedAt":         rotatedAt,
		"compromisedFrom":   compromisedFrom,
	}, false); err != nil {
		return "", err
	}

	s.revMu.Lock()
	if s.revocationSMT == nil {
		s.revocationSMT = merkle.NewSparseMerkleTree()
	}
	s.revocationSMT.Update(kd, val)
	newRoot = s.revocationSMT.RootHex()
	s.revMu.Unlock()
	return newRoot, nil
}

// IsKeyValidAt checks whether keyID was valid at signedAtUnix (§19 Eq. 1118):
//   - Compromise revocations invalidate the key fail-closed.
//   - Scheduled key rotations (`AppendRotationCert`) allow historical signatures with signedAtUnix <= rotatedAt
//     while rejecting post-rotation signatures (`signedAtUnix > rotatedAt`).
//   - Incoming rotated keys with DeprecationHorizonSec > 0 enforce cert.Timestamp <= signedAtUnix <= cert.Timestamp + delta_i.
func (s *Service) isRevokedKeyAllowedHistorical(cleanKey string, signedAtUnix int64) bool {
	if s.db == nil || signedAtUnix <= 0 {
		return false
	}
	_, metaMap, _ := replayRevocationChain(s.db, "")
	entry, hasMeta := metaMap[cleanKey]
	if !hasMeta {
		return false
	}
	if entry.RotatedAt > 0 && strings.HasPrefix(entry.Reason, "rotated-epoch-") {
		return signedAtUnix <= entry.RotatedAt
	}
	if entry.CompromisedFrom > 0 {
		return signedAtUnix < entry.CompromisedFrom
	}
	return false
}

func (s *Service) isIncomingKeyWithinHorizon(cleanKey string, signedAtUnix int64) bool {
	if s.db == nil || signedAtUnix <= 0 {
		return true
	}
	frags, err := s.db.ListFragments(IdentityShard)
	if err != nil {
		return false
	}
	for _, f := range frags {
		if f.Forgotten || len(f.Data) == 0 {
			continue
		}
		var rec struct {
			Kind string                 `json:"kind"`
			Cert contracts.RotationCert `json:"cert"`
		}
		if json.Unmarshal(f.Data, &rec) != nil || rec.Kind != "rotation_cert" || !strings.EqualFold(rec.Cert.NewPubHex, cleanKey) {
			continue
		}
		if signedAtUnix < rec.Cert.Timestamp {
			return false
		}
		if rec.Cert.DeprecationHorizonSec > 0 && signedAtUnix > rec.Cert.Timestamp+rec.Cert.DeprecationHorizonSec {
			return false
		}
	}
	return true
}

func (s *Service) IsKeyValidAt(keyID string, signedAtUnix int64) bool {
	return s.IsKeyValidAtUnderRoot(keyID, signedAtUnix, "")
}

// IsKeyValidAtUnderRoot checks whether keyID was valid at signedAtUnix against a historical pinned
// RevocationSMTRoot (when non-empty and known locally), enabling 10-year deterministic `atAnchor` replay
// even after subsequent key rotations!
func (s *Service) IsKeyValidAtUnderRoot(keyID string, signedAtUnix int64, pinnedSMTRoot string) bool {
	clean := strings.ToLower(strings.TrimSpace(keyID))
	if s == nil || clean == "" {
		return false
	}
	pin := strings.ToLower(strings.TrimSpace(pinnedSMTRoot))
	if pin != "" && s.db != nil {
		if strings.EqualFold(pin, merkle.DefaultEmptySMTRootHex()) {
			return s.isIncomingKeyWithinHorizon(clean, signedAtUnix)
		}
		snapSMT, snapMeta, okSnap := replayRevocationChain(s.db, pin)
		if okSnap {
			kd := RevocationKeyDigest(clean)
			if _, revoked := snapSMT.Get(kd); revoked {
				entry, hasMeta := snapMeta[clean]
				if !hasMeta {
					return false
				}
				if entry.RotatedAt > 0 && strings.HasPrefix(entry.Reason, "rotated-epoch-") {
					if signedAtUnix > entry.RotatedAt {
						return false
					}
				} else if entry.CompromisedFrom <= 0 || signedAtUnix >= entry.CompromisedFrom {
					return false
				}
			}
			return s.isIncomingKeyWithinHorizon(clean, signedAtUnix)
		}
	}
	if s.IsKeyRevoked(clean) && !s.isRevokedKeyAllowedHistorical(clean, signedAtUnix) {
		return false
	}
	return s.isIncomingKeyWithinHorizon(clean, signedAtUnix)
}

// AppendRotationCert verifies a dual-signed §19 RotationCert C_U^(i) against any prior chain in __identity__,
// commits it to __identity__, deprecates cert.PrevPubHex in the 256-bit SMT at cert.Timestamp, and optionally anchors __identity__.
func (s *Service) AppendRotationCert(ctx context.Context, genesisPubHex string, cert contracts.RotationCert, autoAnchor bool) (*store.BatchAnchor, error) {
	existing, err := s.RotationCertChain(genesisPubHex)
	if err != nil {
		return nil, err
	}
	candidate := append(append([]contracts.RotationCert(nil), existing...), cert)
	if _, err := contracts.VerifyRotationCertChain(genesisPubHex, candidate); err != nil {
		return nil, err
	}
	_, _, err = s.CommitSystemAuditRecord(ctx, IdentityShard, "rotation-cert", map[string]any{
		"kind":          "rotation_cert",
		"genesisPubHex": strings.ToLower(strings.TrimSpace(genesisPubHex)),
		"cert":          cert,
	}, false)
	if err != nil {
		return nil, err
	}
	if _, err := s.revokeKeyAt(ctx, cert.PrevPubHex, fmt.Sprintf("rotated-epoch-%d", cert.Epoch), time.Now().Unix(), cert.Timestamp, 0); err != nil {
		return nil, err
	}
	if autoAnchor {
		return s.AnchorShard(ctx, IdentityShard)
	}
	return nil, nil
}

// SignerEpochForPub returns the §19 key-rotation epoch e_i for pubHex from __identity__ (0 = genesis / unrotated).
func (s *Service) SignerEpochForPub(pubHex string) uint64 {
	clean := strings.ToLower(strings.TrimSpace(pubHex))
	if s == nil || s.db == nil || clean == "" {
		return 0
	}
	frags, err := s.db.ListFragments(IdentityShard)
	if err != nil {
		return 0
	}
	var maxEpoch uint64
	for _, f := range frags {
		if f.Forgotten || len(f.Data) == 0 {
			continue
		}
		var rec struct {
			Kind string                 `json:"kind"`
			Cert contracts.RotationCert `json:"cert"`
		}
		if json.Unmarshal(f.Data, &rec) == nil && rec.Kind == "rotation_cert" && strings.EqualFold(rec.Cert.NewPubHex, clean) {
			if rec.Cert.Epoch > maxEpoch {
				maxEpoch = rec.Cert.Epoch
			}
		}
	}
	return maxEpoch
}

func (s *Service) activeSignerIdentity(ctx context.Context) (string, uint64) {
	if s == nil || (s.port == nil && s.remoteSigner == nil) {
		return "", 0
	}
	pubHex := strings.ToLower(strings.TrimSpace(s.commitAuthorPubHex(ctx)))
	return pubHex, s.SignerEpochForPub(pubHex)
}

// RotationCertChain loads the ordered §19 RotationCert chain rooted at genesisPubHex from __identity__.
func (s *Service) RotationCertChain(genesisPubHex string) ([]contracts.RotationCert, error) {
	certs, _, err := s.RotationCertChainWithSeqs(genesisPubHex)
	return certs, err
}

// RotationCertChainWithSeqs loads the ordered §19 RotationCert chain and corresponding __identity__ fragment seqs.
func (s *Service) RotationCertChainWithSeqs(genesisPubHex string) ([]contracts.RotationCert, []int64, error) {
	wantGen := strings.ToLower(strings.TrimSpace(genesisPubHex))
	frags, err := s.db.ListFragments(IdentityShard)
	if err != nil {
		return nil, nil, err
	}
	var out []contracts.RotationCert
	var seqs []int64
	for _, f := range frags {
		if f.Forgotten || len(f.Data) == 0 {
			continue
		}
		var rec struct {
			Kind          string                 `json:"kind"`
			GenesisPubHex string                 `json:"genesisPubHex"`
			Cert          contracts.RotationCert `json:"cert"`
		}
		if json.Unmarshal(f.Data, &rec) == nil && rec.Kind == "rotation_cert" && strings.EqualFold(rec.GenesisPubHex, wantGen) {
			if f.AnchorTxID != "" && rec.Cert.AnchorTxID == "" {
				rec.Cert.AnchorTxID = f.AnchorTxID
			}
			out = append(out, rec.Cert)
			seqs = append(seqs, f.Seq)
		}
	}
	return out, seqs, nil
}

// ResolveGenesisForSigner discovers whether activePubHex is the tip of an __identity__ RotationCert chain
// and returns (genesisPubHex, chain, __identity__ fragment seqs). If unrotated, returns ("", nil, nil).
func (s *Service) ResolveGenesisForSigner(activePubHex string) (string, []contracts.RotationCert, []int64) {
	clean := strings.ToLower(strings.TrimSpace(activePubHex))
	if s == nil || s.db == nil || clean == "" {
		return "", nil, nil
	}
	frags, err := s.db.ListFragments(IdentityShard)
	if err != nil {
		return "", nil, nil
	}
	var genesisCandidates []string
	seen := make(map[string]bool)
	for _, f := range frags {
		if f.Forgotten || len(f.Data) == 0 {
			continue
		}
		var rec struct {
			Kind          string                 `json:"kind"`
			GenesisPubHex string                 `json:"genesisPubHex"`
			Cert          contracts.RotationCert `json:"cert"`
		}
		if json.Unmarshal(f.Data, &rec) == nil && rec.Kind == "rotation_cert" && rec.GenesisPubHex != "" {
			g := strings.ToLower(strings.TrimSpace(rec.GenesisPubHex))
			if !seen[g] {
				seen[g] = true
				genesisCandidates = append(genesisCandidates, g)
			}
		}
	}
	for _, gen := range genesisCandidates {
		chain, seqs, cErr := s.RotationCertChainWithSeqs(gen)
		if cErr == nil && len(chain) > 0 && strings.EqualFold(chain[len(chain)-1].NewPubHex, clean) {
			return gen, chain, seqs
		}
	}
	return "", nil, nil
}
