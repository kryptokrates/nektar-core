package receipt

import (
	"sort"

	"github.com/lightwebinc/bcommon/cbor"

	"github.com/kryptokrates/nektar-core/core"
)

func fragmentRefToCBOR(ref FragmentRef) cbor.Map {
	m := cbor.Map{
		{Key: uint64(1), Val: ref.Shard},
		{Key: uint64(2), Val: ref.Seq},
	}
	if ref.Claim.HasIndex() {
		m = append(m, cbor.Pair{Key: uint64(3), Val: int64(ref.Claim.Index())})
	}
	if ref.ClaimHash != "" {
		m = append(m, cbor.Pair{Key: uint64(5), Val: ref.ClaimHash})
	}
	return m
}

func fragmentRefsToCBOR(refs []FragmentRef) []cbor.Value {
	arr := make([]cbor.Value, len(refs))
	for i, ref := range refs {
		arr[i] = fragmentRefToCBOR(ref)
	}
	return arr
}

func derivationStepToCBOR(d DerivationStep) cbor.Map {
	dm := cbor.Map{
		{Key: uint64(1), Val: d.DerivedAtom},
		{Key: uint64(3), Val: d.RuleHash},
		{Key: uint64(4), Val: d.RuleText},
	}
	if d.RuleRef != nil {
		dm = append(dm, cbor.Pair{Key: uint64(2), Val: fragmentRefToCBOR(*d.RuleRef)})
	}
	if len(d.Bindings) > 0 {
		dm = append(dm, cbor.Pair{Key: uint64(5), Val: core.CBORStringMapVal(d.Bindings)})
	}
	if len(d.Premises) > 0 {
		ps := make([]cbor.Value, len(d.Premises))
		for i, p := range d.Premises {
			pm := cbor.Map{
				{Key: uint64(1), Val: p.Atom},
			}
			if p.FactRef != nil {
				pm = append(pm, cbor.Pair{Key: uint64(2), Val: fragmentRefToCBOR(*p.FactRef)})
			}
			if p.FactHDP != "" {
				pm = append(pm, cbor.Pair{Key: uint64(3), Val: p.FactHDP})
			}
			if p.Negated {
				pm = append(pm, cbor.Pair{Key: uint64(4), Val: true})
			}
			if p.Step != nil {
				pm = append(pm, cbor.Pair{Key: uint64(5), Val: derivationStepToCBOR(*p.Step)})
			}
			ps[i] = pm
		}
		dm = append(dm, cbor.Pair{Key: uint64(6), Val: ps})
	}
	if d.Aggregation != nil {
		rows := make([]cbor.Value, len(d.Aggregation.SortedBodyRows))
		for i, r := range d.Aggregation.SortedBodyRows {
			rps := make([]cbor.Value, len(r.Premises))
			for j, rp := range r.Premises {
				rpm := cbor.Map{{Key: uint64(1), Val: rp.Atom}}
				if rp.FactRef != nil {
					rpm = append(rpm, cbor.Pair{Key: uint64(2), Val: fragmentRefToCBOR(*rp.FactRef)})
				}
				if rp.FactHDP != "" {
					rpm = append(rpm, cbor.Pair{Key: uint64(3), Val: rp.FactHDP})
				}
				if rp.Negated {
					rpm = append(rpm, cbor.Pair{Key: uint64(4), Val: true})
				}
				if rp.Step != nil {
					rpm = append(rpm, cbor.Pair{Key: uint64(5), Val: derivationStepToCBOR(*rp.Step)})
				}
				rps[j] = rpm
			}
			rows[i] = cbor.Map{
				{Key: uint64(1), Val: core.CBORStringMapVal(r.Bindings)},
				{Key: uint64(2), Val: rps},
			}
		}
		covs := make([]cbor.Value, len(d.Aggregation.CoveredPreds))
		for i, cp := range d.Aggregation.CoveredPreds {
			covs[i] = cbor.Map{
				{Key: uint64(1), Val: cp.Predicate},
				{Key: uint64(2), Val: core.CBORStringsVal(cp.BoundPrefix)},
			}
		}
		am := cbor.Map{
			{Key: uint64(1), Val: d.Aggregation.TransformText},
			{Key: uint64(2), Val: core.CBORStringMapVal(d.Aggregation.GroupKeyVals)},
			{Key: uint64(3), Val: rows},
			{Key: uint64(4), Val: covs},
		}
		dm = append(dm, cbor.Pair{Key: uint64(7), Val: am})
	}
	return dm
}

// EncodeDerivationCBOR deterministically encodes a DerivationStep proof tree into canonical RFC 8949 CBOR.
func EncodeDerivationCBOR(step *DerivationStep) ([]byte, error) {
	if step == nil {
		return nil, nil
	}
	return core.EncodeCBORWithMaxDepth(derivationStepToCBOR(*step), core.MaxProofCBORDepth)
}

// ComputeDerivationDigest computes the canonical 64-hex domain-separated DSHA256 digest H(Pi) of step.
func ComputeDerivationDigest(step *DerivationStep) (string, error) {
	if step == nil {
		return core.ToHex(make([]byte, 32)), nil
	}
	raw, err := EncodeDerivationCBOR(step)
	if err != nil {
		return "", err
	}
	return core.ToHex(core.DSHA256(core.Concat(core.TagDerivationV1, raw))), nil
}

func quoteCiteToCBOR(q QuoteCite) cbor.Map {
	m := cbor.Map{
		{Key: uint64(1), Val: q.Quote},
		{Key: uint64(2), Val: q.Shard},
		{Key: uint64(3), Val: q.Seq},
	}
	if q.Claim.HasIndex() {
		m = append(m, cbor.Pair{Key: uint64(5), Val: int64(q.Claim.Index())})
	}
	return m
}

func delegationsToCBOR(dels []Delegation) []cbor.Value {
	arr := make([]cbor.Value, len(dels))
	for i, d := range dels {
		dm := cbor.Map{
			{Key: uint64(1), Val: int64(d.Version)},
			{Key: uint64(2), Val: d.Delegator},
			{Key: uint64(3), Val: d.Decision},
			{Key: uint64(4), Val: d.Signature},
		}
		if d.SubTransitionHash != "" {
			dm = append(dm, cbor.Pair{Key: uint64(5), Val: d.SubTransitionHash})
		}
		if d.SubReceiptHash != "" {
			dm = append(dm, cbor.Pair{Key: uint64(6), Val: d.SubReceiptHash})
		}
		arr[i] = dm
	}
	return arr
}

func claimsToCBOR(claims []Claim) []cbor.Value {
	arr := make([]cbor.Value, len(claims))
	for i, c := range claims {
		cm := cbor.Map{
			{Key: uint64(1), Val: c.Text},
		}
		if c.Literal != "" {
			cm = append(cm, cbor.Pair{Key: uint64(2), Val: c.Literal})
		}
		if len(c.Cites) > 0 {
			cm = append(cm, cbor.Pair{Key: uint64(3), Val: fragmentRefsToCBOR(c.Cites)})
		}
		if len(c.Quotes) > 0 {
			qs := make([]cbor.Value, len(c.Quotes))
			for j, q := range c.Quotes {
				qs[j] = quoteCiteToCBOR(q)
			}
			cm = append(cm, cbor.Pair{Key: uint64(4), Val: qs})
		}
		arr[i] = cm
	}
	return arr
}

// EncodeReceiptCBOR encodes r into canonical RFC 8949 CDE CBOR for deterministic hashing and signing.
func EncodeReceiptCBOR(r Receipt) ([]byte, error) {
	if r.TruthNote == "" {
		r.TruthNote = TruthNote
	}
	mid := cbor.Map{
		{Key: uint64(1), Val: r.ModelID.Kind},
	}
	if r.ModelID.Provider != "" {
		mid = append(mid, cbor.Pair{Key: uint64(2), Val: r.ModelID.Provider})
	}
	if r.ModelID.Release != "" {
		mid = append(mid, cbor.Pair{Key: uint64(3), Val: r.ModelID.Release})
	}
	if r.ModelID.WeightsSHA256 != "" {
		mid = append(mid, cbor.Pair{Key: uint64(4), Val: r.ModelID.WeightsSHA256})
	}
	if r.ModelID.Name != "" {
		mid = append(mid, cbor.Pair{Key: uint64(5), Val: r.ModelID.Name})
	}

	m := cbor.Map{
		{Key: uint64(1), Val: r.Answer},
		{Key: uint64(2), Val: fragmentRefsToCBOR(r.FragmentRefs)},
		{Key: uint64(3), Val: r.CheckResult},
		{Key: uint64(4), Val: mid},
		{Key: uint64(5), Val: r.Timestamp},
		{Key: uint64(13), Val: r.TruthNote},
	}
	if r.GroundingReportHash != "" {
		m = append(m, cbor.Pair{Key: uint64(6), Val: r.GroundingReportHash})
	}
	if r.GroundingTier != "" {
		m = append(m, cbor.Pair{Key: uint64(7), Val: r.GroundingTier})
	}
	if r.PolicyCommitHash != "" {
		m = append(m, cbor.Pair{Key: uint64(8), Val: r.PolicyCommitHash})
	}
	if r.PolicyRef != nil {
		m = append(m, cbor.Pair{Key: uint64(9), Val: fragmentRefToCBOR(*r.PolicyRef)})
	}
	if r.OntologyCommitHash != "" {
		m = append(m, cbor.Pair{Key: uint64(10), Val: r.OntologyCommitHash})
	}
	if len(r.RuleRefs) > 0 {
		m = append(m, cbor.Pair{Key: uint64(11), Val: fragmentRefsToCBOR(r.RuleRefs)})
	}
	if len(r.Derivations) > 0 {
		ds := make([]cbor.Value, len(r.Derivations))
		for i, d := range r.Derivations {
			ds[i] = derivationStepToCBOR(d)
		}
		m = append(m, cbor.Pair{Key: uint64(12), Val: ds})
	}
	if len(r.Delegations) > 0 {
		m = append(m, cbor.Pair{Key: uint64(14), Val: delegationsToCBOR(r.Delegations)})
	}
	if r.Payment != nil {
		pm := cbor.Map{
			{Key: uint64(1), Val: r.Payment.TxID},
			{Key: uint64(2), Val: r.Payment.AmountSats},
			{Key: uint64(3), Val: r.Payment.PayTo},
			{Key: uint64(4), Val: r.Payment.InvoiceID},
		}
		if r.Payment.BEEFHex != "" {
			pm = append(pm, cbor.Pair{Key: uint64(5), Val: r.Payment.BEEFHex})
		}
		m = append(m, cbor.Pair{Key: uint64(15), Val: pm})
	}
	if r.IssuerPub != "" {
		m = append(m, cbor.Pair{Key: uint64(16), Val: r.IssuerPub})
	}
	if r.IssuerSig != "" {
		m = append(m, cbor.Pair{Key: uint64(17), Val: r.IssuerSig})
	}
	if len(r.GroundedClaims) > 0 {
		m = append(m, cbor.Pair{Key: uint64(20), Val: claimsToCBOR(r.GroundedClaims)})
	}
	if r.PrivateCitations {
		m = append(m, cbor.Pair{Key: uint64(21), Val: true})
	}
	if r.ConsensusTime > 0 {
		m = append(m, cbor.Pair{Key: uint64(23), Val: r.ConsensusTime})
	}
	if r.Network != "" {
		m = append(m, cbor.Pair{Key: uint64(24), Val: r.Network})
	}
	if r.DecisionHash != "" {
		m = append(m, cbor.Pair{Key: uint64(26), Val: r.DecisionHash})
	}
	if r.Quorum != nil {
		qm := cbor.Map{
			{Key: uint64(1), Val: r.Quorum.Scheme},
			{Key: uint64(2), Val: int64(r.Quorum.Threshold)},
			{Key: uint64(3), Val: core.CBORStringsVal(r.Quorum.CommitteePubs)},
		}
		if r.Quorum.AggXOnlyPub != "" {
			qm = append(qm, cbor.Pair{Key: uint64(4), Val: r.Quorum.AggXOnlyPub})
		}
		if r.Quorum.AggSignature != "" {
			qm = append(qm, cbor.Pair{Key: uint64(5), Val: r.Quorum.AggSignature})
		}
		if len(r.Quorum.MemberSigs) > 0 {
			ms := make([]cbor.Value, len(r.Quorum.MemberSigs))
			for i, s := range r.Quorum.MemberSigs {
				ms[i] = cbor.Map{
					{Key: uint64(1), Val: s.SignerPub},
					{Key: uint64(2), Val: s.Signature},
				}
			}
			qm = append(qm, cbor.Pair{Key: uint64(6), Val: ms})
		}
		m = append(m, cbor.Pair{Key: uint64(27), Val: qm})
	}
	if len(r.HistoricalCommits) > 0 {
		keys := make([]string, 0, len(r.HistoricalCommits))
		for k := range r.HistoricalCommits {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		hm := make(cbor.Map, 0, len(keys))
		for _, k := range keys {
			hm = append(hm, cbor.Pair{Key: k, Val: r.HistoricalCommits[k]})
		}
		m = append(m, cbor.Pair{Key: uint64(28), Val: hm})
	}
	if r.SweepCoverage != nil {
		scm := cbor.Map{
			{Key: uint64(1), Val: r.SweepCoverage.Space},
			{Key: uint64(2), Val: r.SweepCoverage.Stratum},
			{Key: uint64(3), Val: r.SweepCoverage.SetDigest},
			{Key: uint64(4), Val: r.SweepCoverage.MaxSeq},
			{Key: uint64(5), Val: int64(r.SweepCoverage.TotalActive)},
			{Key: uint64(6), Val: int64(r.SweepCoverage.VerifiedRead)},
			{Key: uint64(7), Val: r.SweepCoverage.Complete},
		}
		if r.SweepCoverage.Domain != "" {
			scm = append(scm, cbor.Pair{Key: uint64(8), Val: r.SweepCoverage.Domain})
		}
		if r.SweepCoverage.Branch != "" {
			scm = append(scm, cbor.Pair{Key: uint64(9), Val: r.SweepCoverage.Branch})
		}
		m = append(m, cbor.Pair{Key: uint64(29), Val: scm})
	}
	return core.EncodeCBORWithMaxDepth(m, core.MaxProofCBORDepth)
}
