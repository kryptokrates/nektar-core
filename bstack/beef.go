package bstack

import (
	"errors"
	"fmt"

	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/lightwebinc/bcommon/guard"
)

// ParseCarrierBEEF parses and validates a standard AtomicBEEF or BEEF via LightBSV's bcommon/guard.
// Inputless 0-input OP_RETURN transactions are strictly refused on all networks (bcommon/docs/registry.md).
func ParseCarrierBEEF(rawBEEF []byte, _ ...bool) (*transaction.Beef, *transaction.Transaction, error) {
	beef, parsedTx, _, err := guard.ParseBEEF(rawBEEF, guard.DefaultBound)
	if err == nil && parsedTx != nil {
		return beef, parsedTx, nil
	}
	if err == nil {
		err = errors.New("bstack: empty BEEF transaction")
	}
	return nil, nil, fmt.Errorf("bstack: parse carrier BEEF: %w", err)
}
