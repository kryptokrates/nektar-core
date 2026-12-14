package core

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

// TagQuorumSigV1 domain-separates multi-party AORG & receipt quorum attestations (Paper §11 Eq. 727).
var TagQuorumSigV1 = []byte("nektar:quorum-sig:v1")

// QuorumScheme identifies the multi-party attestation scheme on an AORG vertex or Receipt.
const (
	QuorumSchemeMuSig2Schnorr = "musig2-bip340-v1"
	QuorumSchemeThresholdDER  = "threshold-ecdsa-v1"
)

// QuorumMemberSig holds one distinct committee member's strict low-S DER ECDSA signature in a t-of-n quorum.
type QuorumMemberSig struct {
	SignerPub string `json:"signerPub"`
	Signature string `json:"signature"`
}

// QuorumAttestation binds either a key-aggregated 2-round BIP-327/BIP-340 MuSig2 Schnorr signature
// (64-byte AggSignature over AggXOnlyPub) or a t-of-n threshold committee ECDSA quorum to a target 32-byte digest.
type QuorumAttestation struct {
	Scheme        string            `json:"scheme"`
	Threshold     int               `json:"threshold"`
	CommitteePubs []string          `json:"committeePubs"`
	AggXOnlyPub   string            `json:"aggXOnlyPub,omitempty"`
	AggSignature  string            `json:"aggSignature,omitempty"`
	MemberSigs    []QuorumMemberSig `json:"memberSigs,omitempty"`
}

// QuorumDomainDigest computes the domain-separated 32-byte digest signed by a QuorumAttestation.
func QuorumDomainDigest(committeePubs []string, threshold int, targetDigest []byte) ([]byte, error) {
	if len(targetDigest) != 32 {
		return nil, errors.New("multisig: targetDigest must be 32 bytes")
	}
	sorted, err := canonicalizeCommitteePubs(committeePubs)
	if err != nil {
		return nil, err
	}
	if threshold < 1 || threshold > len(sorted) {
		return nil, fmt.Errorf("multisig: invalid threshold %d for committee size %d", threshold, len(sorted))
	}
	buf := Concat(TagQuorumSigV1, U32LE(uint32(threshold)), U32LE(uint32(len(sorted)))) //nolint:gosec // bounded committee size
	for _, p := range sorted {
		buf = append(buf, Field([]byte(p))...)
	}
	buf = append(buf, targetDigest...)
	return DSHA256(buf), nil
}

func canonicalizeCommitteePubs(pubs []string) ([]string, error) {
	if len(pubs) == 0 || len(pubs) > 64 {
		return nil, fmt.Errorf("multisig: committee size %d out of [1, 64]", len(pubs))
	}
	seen := make(map[string]bool, len(pubs))
	out := make([]string, 0, len(pubs))
	for _, raw := range pubs {
		_, comp, err := ParseStrictCompressedPubKey(strings.TrimSpace(raw))
		if err != nil {
			return nil, fmt.Errorf("multisig: invalid committee pubkey: %w", err)
		}
		hx := hex.EncodeToString(comp)
		if seen[hx] {
			return nil, fmt.Errorf("multisig: duplicate committee pubkey %s", hx)
		}
		seen[hx] = true
		out = append(out, hx)
	}
	sort.Strings(out)
	return out, nil
}

func bip340TaggedHash(tag string, msgs ...[]byte) [32]byte {
	th := sha256.Sum256([]byte(tag))
	h := sha256.New()
	_, _ = h.Write(th[:])
	_, _ = h.Write(th[:])
	for _, m := range msgs {
		_, _ = h.Write(m)
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

type aggregatedMuSigKey struct {
	pubsSorted []string
	points     []*secp256k1.PublicKey
	coeffs     []secp256k1.ModNScalar
	aggXOnly   [32]byte
	qParityNeg bool
}

func computeAggregatedMuSigKey(committeePubs []string) (*aggregatedMuSigKey, error) {
	sorted, err := canonicalizeCommitteePubs(committeePubs)
	if err != nil {
		return nil, err
	}
	rawList := make([]byte, 0, len(sorted)*33)
	pts := make([]*secp256k1.PublicKey, len(sorted))
	rawEach := make([][]byte, len(sorted))
	for i, hx := range sorted {
		b, _ := hex.DecodeString(hx)
		pt, pErr := secp256k1.ParsePubKey(b)
		if pErr != nil {
			return nil, pErr
		}
		pts[i] = pt
		rawEach[i] = b
		rawList = append(rawList, b...)
	}
	listHash := bip340TaggedHash("KeyAgg list", rawList)
	coeffs := make([]secp256k1.ModNScalar, len(sorted))
	var acc, term, pj secp256k1.JacobianPoint
	for i, rawPub := range rawEach {
		ch := bip340TaggedHash("KeyAgg coefficient", listHash[:], rawPub)
		_ = coeffs[i].SetByteSlice(ch[:])
		if coeffs[i].IsZero() {
			coeffs[i].SetInt(1)
		}
		pts[i].AsJacobian(&pj)
		secp256k1.ScalarMultNonConst(&coeffs[i], &pj, &term)
		secp256k1.AddNonConst(&acc, &term, &acc)
	}
	acc.ToAffine()
	if acc.Z.IsZero() || (acc.X.IsZero() && acc.Y.IsZero()) {
		return nil, errors.New("multisig: aggregated MuSig2 key is point at infinity")
	}
	out := &aggregatedMuSigKey{
		pubsSorted: sorted,
		points:     pts,
		coeffs:     coeffs,
		qParityNeg: acc.Y.IsOdd(),
	}
	acc.X.PutBytesUnchecked(out.aggXOnly[:])
	return out, nil
}

// AggregateMuSigPubKeys computes the order-independent, rogue-key-resistant BIP-327/BIP-340
// x-only 32-byte aggregate public key hex for committeePubs.
func AggregateMuSigPubKeys(committeePubs []string) (string, error) {
	agg, err := computeAggregatedMuSigKey(committeePubs)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(agg.aggXOnly[:]), nil
}

// MuSigNoncePair holds a single signer's Round-1 secret nonces (zeroed immediately upon signing)
// and 66-byte public nonce pair (R_{i,1} || R_{i,2}).
type MuSigNoncePair struct {
	SignerPubHex string
	PubNonce1    [33]byte
	PubNonce2    [33]byte
	k1           secp256k1.ModNScalar
	k2           secp256k1.ModNScalar
	used         bool
}

// NewMuSigNoncePair generates fresh CSPRNG Round-1 MuSig2 nonces for signerPubHex.
func NewMuSigNoncePair(signerPubHex string) (*MuSigNoncePair, error) {
	_, comp, err := ParseStrictCompressedPubKey(signerPubHex)
	if err != nil {
		return nil, err
	}
	np := &MuSigNoncePair{SignerPubHex: hex.EncodeToString(comp)}
	if err := sampleNonZeroScalar(&np.k1); err != nil {
		return nil, err
	}
	if err := sampleNonZeroScalar(&np.k2); err != nil {
		np.k1.Zero()
		return nil, err
	}
	pub1 := scalarBasePub(&np.k1)
	pub2 := scalarBasePub(&np.k2)
	copy(np.PubNonce1[:], pub1.SerializeCompressed())
	copy(np.PubNonce2[:], pub2.SerializeCompressed())
	return np, nil
}

func sampleNonZeroScalar(dst *secp256k1.ModNScalar) error {
	var buf [32]byte
	for range 16 {
		if _, err := rand.Read(buf[:]); err != nil {
			return err
		}
		overflow := dst.SetBytes(&buf)
		ZeroBytes(buf[:])
		if overflow == 0 && !dst.IsZero() {
			return nil
		}
	}
	return errors.New("multisig: failed to sample non-zero secp256k1 scalar")
}

func scalarBasePub(k *secp256k1.ModNScalar) *secp256k1.PublicKey {
	var j secp256k1.JacobianPoint
	secp256k1.ScalarBaseMultNonConst(k, &j)
	j.ToAffine()
	return secp256k1.NewPublicKey(&j.X, &j.Y)
}

type muSigNonceContext struct {
	aggKey     *aggregatedMuSigKey
	bCoef      secp256k1.ModNScalar
	rxBytes    [32]byte
	rParityNeg bool
	eChal      secp256k1.ModNScalar
}

func buildMuSigNonceContext(agg *aggregatedMuSigKey, pubNonces [][2][33]byte, msg32 []byte) (*muSigNonceContext, error) {
	if len(msg32) != 32 {
		return nil, errors.New("multisig: msg32 must be 32 bytes")
	}
	if len(pubNonces) != len(agg.pubsSorted) {
		return nil, errors.New("multisig: pubNonces count mismatches committee size")
	}
	var sumR1, sumR2, pj secp256k1.JacobianPoint
	for i := range pubNonces {
		p1, err1 := secp256k1.ParsePubKey(pubNonces[i][0][:])
		p2, err2 := secp256k1.ParsePubKey(pubNonces[i][1][:])
		if err1 != nil || err2 != nil {
			return nil, errors.New("multisig: invalid public nonce point")
		}
		p1.AsJacobian(&pj)
		secp256k1.AddNonConst(&sumR1, &pj, &sumR1)
		p2.AsJacobian(&pj)
		secp256k1.AddNonConst(&sumR2, &pj, &sumR2)
	}
	sumR1.ToAffine()
	sumR2.ToAffine()
	if sumR1.Z.IsZero() || sumR2.Z.IsZero() {
		return nil, errors.New("multisig: aggregate nonce component at infinity")
	}
	r1Comp := secp256k1.NewPublicKey(&sumR1.X, &sumR1.Y).SerializeCompressed()
	r2Comp := secp256k1.NewPublicKey(&sumR2.X, &sumR2.Y).SerializeCompressed()
	bHash := bip340TaggedHash("MuSig/noncecoef", r1Comp, r2Comp, agg.aggXOnly[:], msg32)
	var bScalar secp256k1.ModNScalar
	_ = bScalar.SetByteSlice(bHash[:])

	var bR2, rEff secp256k1.JacobianPoint
	secp256k1.ScalarMultNonConst(&bScalar, &sumR2, &bR2)
	secp256k1.AddNonConst(&sumR1, &bR2, &rEff)
	rEff.ToAffine()
	if rEff.Z.IsZero() {
		return nil, errors.New("multisig: effective aggregate nonce R at infinity")
	}
	out := &muSigNonceContext{
		aggKey:     agg,
		bCoef:      bScalar,
		rParityNeg: rEff.Y.IsOdd(),
	}
	rEff.X.PutBytesUnchecked(out.rxBytes[:])
	eHash := bip340TaggedHash("BIP0340/challenge", out.rxBytes[:], agg.aggXOnly[:], msg32)
	_ = out.eChal.SetByteSlice(eHash[:])
	return out, nil
}

// SignMuSig2Quorum executes a complete 2-round BIP-327/BIP-340 MuSig2 key-aggregated Schnorr
// multi-signature across signers over targetDigest (framed via QuorumDomainDigest).
func SignMuSig2Quorum(signers []*ec.PrivateKey, targetDigest []byte) (*QuorumAttestation, error) {
	if len(signers) == 0 || len(signers) > 64 {
		return nil, fmt.Errorf("multisig: signer count %d out of [1, 64]", len(signers))
	}
	byPub := make(map[string]*ec.PrivateKey, len(signers))
	pubs := make([]string, 0, len(signers))
	for _, sk := range signers {
		if sk == nil {
			return nil, errors.New("multisig: nil signer key")
		}
		hx := hex.EncodeToString(sk.PubKey().Compressed())
		if _, dup := byPub[hx]; dup {
			return nil, fmt.Errorf("multisig: duplicate signer %s", hx)
		}
		byPub[hx] = sk
		pubs = append(pubs, hx)
	}
	agg, err := computeAggregatedMuSigKey(pubs)
	if err != nil {
		return nil, err
	}
	domainDigest, err := QuorumDomainDigest(agg.pubsSorted, len(agg.pubsSorted), targetDigest)
	if err != nil {
		return nil, err
	}
	nonces := make([]*MuSigNoncePair, len(agg.pubsSorted))
	pubNonces := make([][2][33]byte, len(agg.pubsSorted))
	for i, pubHex := range agg.pubsSorted {
		np, nErr := NewMuSigNoncePair(pubHex)
		if nErr != nil {
			return nil, nErr
		}
		nonces[i] = np
		pubNonces[i] = [2][33]byte{np.PubNonce1, np.PubNonce2}
	}
	nctx, err := buildMuSigNonceContext(agg, pubNonces, domainDigest)
	if err != nil {
		return nil, err
	}
	var sTotal secp256k1.ModNScalar
	for i, pubHex := range agg.pubsSorted {
		partial, pErr := computeMuSigPartialScalar(byPub[pubHex], nonces[i], nctx, i)
		if pErr != nil {
			return nil, pErr
		}
		sTotal.Add(&partial)
	}
	var sig64 [64]byte
	copy(sig64[:32], nctx.rxBytes[:])
	sBytes := sTotal.Bytes()
	copy(sig64[32:], sBytes[:])
	att := &QuorumAttestation{
		Scheme:        QuorumSchemeMuSig2Schnorr,
		Threshold:     len(agg.pubsSorted),
		CommitteePubs: agg.pubsSorted,
		AggXOnlyPub:   hex.EncodeToString(agg.aggXOnly[:]),
		AggSignature:  hex.EncodeToString(sig64[:]),
	}
	if err := VerifyQuorumAttestation(*att, targetDigest); err != nil {
		return nil, fmt.Errorf("multisig: self-verify failed: %w", err)
	}
	return att, nil
}

func computeMuSigPartialScalar(sk *ec.PrivateKey, np *MuSigNoncePair, nctx *muSigNonceContext, idx int) (secp256k1.ModNScalar, error) {
	if np == nil || np.used {
		return secp256k1.ModNScalar{}, errors.New("multisig: nonce pair missing or already consumed (nonce reuse forbidden)")
	}
	np.used = true
	defer func() {
		np.k1.Zero()
		np.k2.Zero()
	}()
	var d secp256k1.ModNScalar
	rawPriv := sk.Serialize()
	overflow := d.SetByteSlice(rawPriv)
	ZeroBytes(rawPriv)
	defer d.Zero()
	if overflow || d.IsZero() {
		return secp256k1.ModNScalar{}, errors.New("multisig: invalid private key scalar")
	}
	// k_eff = v * (k1 + b * k2)
	var bk2, kEff secp256k1.ModNScalar
	bk2.Mul2(&nctx.bCoef, &np.k2)
	kEff.Add2(&np.k1, &bk2)
	if nctx.rParityNeg {
		kEff.Negate()
	}
	// term = e * g * a_i * d_i
	var term secp256k1.ModNScalar
	term.Mul2(&nctx.eChal, &nctx.aggKey.coeffs[idx])
	term.Mul(&d)
	if nctx.aggKey.qParityNeg {
		term.Negate()
	}
	var s secp256k1.ModNScalar
	s.Add2(&kEff, &term)
	kEff.Zero()
	term.Zero()
	return s, nil
}

// VerifyBIP340Schnorr verifies a 64-byte BIP-340 Schnorr signature against a 32-byte x-only secp256k1 pubkey and 32-byte message.
func VerifyBIP340Schnorr(xOnlyPubHex string, msg32 []byte, sig64Hex string) error {
	if len(msg32) != 32 {
		return errors.New("multisig: BIP-340 message must be 32 bytes")
	}
	qxBytes, err := hex.DecodeString(strings.TrimSpace(xOnlyPubHex))
	if err != nil || len(qxBytes) != 32 {
		return errors.New("multisig: invalid 32-byte x-only public key")
	}
	sigBytes, err := hex.DecodeString(strings.TrimSpace(sig64Hex))
	if err != nil || len(sigBytes) != 64 {
		return errors.New("multisig: invalid 64-byte Schnorr signature")
	}
	qEven, err := secp256k1.ParsePubKey(append([]byte{0x02}, qxBytes...))
	if err != nil {
		return fmt.Errorf("multisig: lift_x public key failed: %w", err)
	}
	var rField secp256k1.FieldVal
	if overflow := rField.SetByteSlice(sigBytes[:32]); overflow {
		return errors.New("multisig: Schnorr r >= field prime p")
	}
	var sScalar secp256k1.ModNScalar
	if overflow := sScalar.SetByteSlice(sigBytes[32:64]); overflow || sScalar.IsZero() {
		return errors.New("multisig: Schnorr s out of range [1, n-1]")
	}
	eHash := bip340TaggedHash("BIP0340/challenge", sigBytes[:32], qxBytes, msg32)
	var negE secp256k1.ModNScalar
	_ = negE.SetByteSlice(eHash[:])
	negE.Negate()

	var sG, qJac, negEQ, rJac secp256k1.JacobianPoint
	secp256k1.ScalarBaseMultNonConst(&sScalar, &sG)
	qEven.AsJacobian(&qJac)
	secp256k1.ScalarMultNonConst(&negE, &qJac, &negEQ)
	secp256k1.AddNonConst(&sG, &negEQ, &rJac)
	rJac.ToAffine()
	if rJac.Z.IsZero() || rJac.Y.IsOdd() {
		return errors.New("multisig: Schnorr verification point at infinity or odd Y")
	}
	var gotRx [32]byte
	rJac.X.PutBytesUnchecked(gotRx[:])
	if !bytes.Equal(gotRx[:], sigBytes[:32]) {
		return errors.New("multisig: Schnorr signature verification failed (R.x mismatch)")
	}
	return nil
}

// BuildThresholdQuorumAttestation creates a verified t-of-n committee quorum attestation from >= threshold signer callbacks.
func BuildThresholdQuorumAttestation(
	committeePubs []string,
	threshold int,
	targetDigest []byte,
	signers map[string]func(digest []byte) ([]byte, error),
) (*QuorumAttestation, error) {
	sorted, err := canonicalizeCommitteePubs(committeePubs)
	if err != nil {
		return nil, err
	}
	domainDigest, err := QuorumDomainDigest(sorted, threshold, targetDigest)
	if err != nil {
		return nil, err
	}
	allowed := make(map[string]bool, len(sorted))
	for _, p := range sorted {
		allowed[p] = true
	}
	var memberSigs []QuorumMemberSig
	for rawPub, signFn := range signers {
		if signFn == nil {
			continue
		}
		_, comp, pErr := ParseStrictCompressedPubKey(rawPub)
		if pErr != nil {
			return nil, pErr
		}
		normPub := hex.EncodeToString(comp)
		if !allowed[normPub] {
			return nil, fmt.Errorf("multisig: signer %s not in committee", normPub)
		}
		derBytes, sErr := signFn(domainDigest)
		if sErr != nil {
			return nil, sErr
		}
		memberSigs = append(memberSigs, QuorumMemberSig{
			SignerPub: normPub,
			Signature: hex.EncodeToString(derBytes),
		})
	}
	sort.Slice(memberSigs, func(i, j int) bool { return memberSigs[i].SignerPub < memberSigs[j].SignerPub })
	att := &QuorumAttestation{
		Scheme:        QuorumSchemeThresholdDER,
		Threshold:     threshold,
		CommitteePubs: sorted,
		MemberSigs:    memberSigs,
	}
	if err := VerifyQuorumAttestation(*att, targetDigest); err != nil {
		return nil, err
	}
	return att, nil
}

// VerifyQuorumAttestation cryptographically verifies either a BIP-327/BIP-340 MuSig2 aggregated Schnorr
// quorum signature or a t-of-n threshold committee ECDSA quorum over targetDigest (Paper §11 Eq. 727).
func VerifyQuorumAttestation(att QuorumAttestation, targetDigest []byte) error {
	sorted, err := canonicalizeCommitteePubs(att.CommitteePubs)
	if err != nil {
		return err
	}
	domainDigest, err := QuorumDomainDigest(sorted, att.Threshold, targetDigest)
	if err != nil {
		return err
	}
	switch att.Scheme {
	case QuorumSchemeMuSig2Schnorr:
		if att.Threshold != len(sorted) {
			return errors.New("multisig: MuSig2 Schnorr requires n-of-n committee threshold")
		}
		wantAgg, aErr := AggregateMuSigPubKeys(sorted)
		if aErr != nil {
			return aErr
		}
		if !strings.EqualFold(wantAgg, strings.TrimSpace(att.AggXOnlyPub)) {
			return errors.New("multisig: aggXOnlyPub mismatches committee MuSig2 key aggregation")
		}
		return VerifyBIP340Schnorr(wantAgg, domainDigest, att.AggSignature)
	case QuorumSchemeThresholdDER:
		if len(att.MemberSigs) < att.Threshold {
			return fmt.Errorf("multisig: insufficient quorum signatures (%d < %d)", len(att.MemberSigs), att.Threshold)
		}
		committeeSet := make(map[string]bool, len(sorted))
		for _, p := range sorted {
			committeeSet[p] = true
		}
		seenSigners := make(map[string]bool, len(att.MemberSigs))
		for _, ms := range att.MemberSigs {
			pub, comp, pErr := ParseStrictCompressedPubKey(ms.SignerPub)
			if pErr != nil {
				return pErr
			}
			hx := hex.EncodeToString(comp)
			if !committeeSet[hx] {
				return fmt.Errorf("multisig: signer %s not in committee", hx)
			}
			if seenSigners[hx] {
				return fmt.Errorf("multisig: duplicate quorum signature from %s", hx)
			}
			seenSigners[hx] = true
			sig, sErr := ParseStrictLowSDER(ms.Signature)
			if sErr != nil {
				return sErr
			}
			if !sig.Verify(domainDigest, pub) {
				return fmt.Errorf("multisig: invalid quorum signature from %s", hx)
			}
		}
		return nil
	default:
		return fmt.Errorf("multisig: unsupported quorum scheme %q", att.Scheme)
	}
}
