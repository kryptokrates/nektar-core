package receipt

import "fmt"

// GenesisConsensusBaseUnix is the deterministic fallback base timestamp (2009-01-03 18:15:05 UTC, Bitcoin genesis)
// used when deriving monotonic consensus timestamps from block height alone in offline/testchain environments (§12).
const GenesisConsensusBaseUnix int64 = 1231006505

// ConsensusTimeForAnchor computes the canonical consensus-bound timestamp T_C(i_k) (§12)
// for an anchored batch at blockHeight (preferring validated 80-byte BSV header/MTP unix time when > 0,
// otherwise deriving monotonically from blockHeight * 600s above Bitcoin genesis).
func ConsensusTimeForAnchor(blockHeight int64, headerUnix int64) int64 {
	if headerUnix > 0 {
		return headerUnix
	}
	if blockHeight > 0 {
		return GenesisConsensusBaseUnix + blockHeight*600
	}
	return 0
}

// ValidateCausalTimeOrder enforces strict causal closure T_C(premise) <= T_C(conclusion) (§12):
// an anchored conclusion cannot causally depend on an antecedent anchored at a strictly higher block height
// or strictly greater consensus timestamp.
func ValidateCausalTimeOrder(premiseHeight, premiseTime, conclusionHeight, conclusionTime int64) error {
	if premiseHeight > 0 && conclusionHeight > 0 && premiseHeight > conclusionHeight {
		return fmt.Errorf("receipt: causal closure violated (premise blockHeight %d > conclusion blockHeight %d)", premiseHeight, conclusionHeight)
	}
	if premiseTime > 0 && conclusionTime > 0 && premiseTime > conclusionTime {
		return fmt.Errorf("receipt: causal closure violated (premise consensusTime %d > conclusion consensusTime %d)", premiseTime, conclusionTime)
	}
	return nil
}
