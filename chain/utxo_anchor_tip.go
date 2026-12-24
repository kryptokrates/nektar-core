package chain

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/bsv-blockchain/go-sdk/transaction"

	"github.com/kryptokrates/nektar-core/contracts"
)

const (
	// DefaultMaxAnchorUTXOHops bounds how many sequential NektarAnchor spends
	// ResolveLatestAnchorUTXO will walk before stopping with Truncated=true.
	DefaultMaxAnchorUTXOHops = 32

	maxAnchorTxHexBytes = 4 << 20 // 4 MiB hex (2 MiB raw tx) safety cap
)

// LatestAnchorUTXO describes the furthest reachable NektarAnchor UTXO resolved by
// following singleton spends starting from a historical anchor outpoint.
type LatestAnchorUTXO struct {
	TxID               string                 `json:"txid"`
	OutputIndex        uint32                 `json:"outputIndex"`
	Unspent            bool                   `json:"unspent"`
	Hops               int                    `json:"hops"`
	ClosedOrReanchored bool                   `json:"closedOrReanchored,omitempty"`
	Truncated          bool                   `json:"truncated,omitempty"`
	Source             string                 `json:"source,omitempty"`
	State              *contracts.AnchorState `json:"state,omitempty"`
	RawScriptHex       string                 `json:"rawScriptHex,omitempty"`
	CheckedAtUTC       string                 `json:"checkedAtUtc"`
}

func resolveSpendBases(network string, opts SpendCheckOptions) []string {
	if len(opts.BaseURLs) > 0 {
		out := make([]string, 0, len(opts.BaseURLs))
		for _, b := range opts.BaseURLs {
			if trimmed := strings.TrimRight(strings.TrimSpace(b), "/"); trimmed != "" {
				out = append(out, trimmed)
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	netPath := "main"
	if normalizeNetworkName(network) == "testnet" {
		netPath = "test"
	}
	return []string{"https://api.whatsonchain.com/v1/bsv/" + netPath}
}

func fetchRawTxHex(ctx context.Context, hc *http.Client, bases []string, txid string) (string, string, error) {
	var errs []string
	for _, base := range bases {
		endpoint := fmt.Sprintf("%s/tx/%s/hex", base, txid)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", base, err))
			continue
		}
		resp, err := hc.Do(req)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", base, err))
			continue
		}
		raw, rErr := io.ReadAll(io.LimitReader(resp.Body, maxAnchorTxHexBytes+1))
		_ = resp.Body.Close()
		if rErr != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", base, rErr))
			continue
		}
		if resp.StatusCode != http.StatusOK {
			errs = append(errs, fmt.Sprintf("%s: HTTP %d", base, resp.StatusCode))
			continue
		}
		if len(raw) > maxAnchorTxHexBytes {
			errs = append(errs, fmt.Sprintf("%s: tx hex exceeds %d bytes", base, maxAnchorTxHexBytes))
			continue
		}
		hexStr := strings.TrimSpace(string(raw))
		if hexStr == "" {
			errs = append(errs, fmt.Sprintf("%s: empty tx hex", base))
			continue
		}
		return hexStr, base, nil
	}
	if len(errs) == 0 {
		return "", "", errors.New("fetch tx hex: no sources configured")
	}
	return "", "", fmt.Errorf("fetch tx hex unreachable (%s)", strings.Join(errs, "; "))
}

func decodeAnchorOutputFromTxHex(txid string, vout uint32, txHex string) (*contracts.AnchorState, string, error) {
	tx, err := transaction.NewTransactionFromHex(txHex)
	if err != nil {
		return nil, "", fmt.Errorf("parse tx %s: %w", txid, err)
	}
	if tx.TxID() == nil || !strings.EqualFold(tx.TxID().String(), txid) {
		return nil, "", fmt.Errorf("fetched txid mismatch for %s", txid)
	}
	if uint64(vout) >= uint64(len(tx.Outputs)) {
		return nil, "", fmt.Errorf("tx %s missing output %d", txid, vout)
	}
	out := tx.Outputs[vout]
	if out == nil || out.LockingScript == nil {
		return nil, "", fmt.Errorf("tx %s output %d missing locking script", txid, vout)
	}
	scriptBytes := []byte(*out.LockingScript)
	rawScriptHex := hex.EncodeToString(scriptBytes)
	st, err := contracts.DecodeNektarAnchor(scriptBytes)
	if err != nil {
		return nil, rawScriptHex, err
	}
	return st, rawScriptHex, nil
}

type utxoWalkState struct {
	ctx     context.Context
	network string
	opts    SpendCheckOptions
	bases   []string
	hc      *http.Client
	maxHops int
}

func (w *utxoWalkState) inspectStep(cur OutpointRef, hops int, lastDecoded *LatestAnchorUTXO) (res *LatestAnchorUTXO, next *OutpointRef, err error) {
	st, sErr := CheckOutpointSpent(w.ctx, w.network, cur, w.opts)
	if sErr != nil {
		if lastDecoded != nil {
			lastDecoded.Truncated = true
			return lastDecoded, nil, nil //nolint:nilerr // best-effort last decoded tip
		}
		return nil, nil, sErr
	}
	res = &LatestAnchorUTXO{
		TxID:         cur.TxID,
		OutputIndex:  cur.Vout,
		Unspent:      !st.Spent,
		Hops:         hops,
		Source:       st.Source,
		CheckedAtUTC: st.CheckedAtUTC,
	}
	txHex, txSrc, txErr := fetchRawTxHex(w.ctx, w.hc, w.bases, cur.TxID)
	if txErr != nil {
		if st.Spent && hops < w.maxHops {
			return nil, &OutpointRef{TxID: st.SpendingTxID, Vout: 0}, nil
		}
		if lastDecoded != nil {
			lastDecoded.Truncated = true
			return lastDecoded, nil, nil //nolint:nilerr // best-effort last decoded tip
		}
		return nil, nil, txErr
	}
	if txSrc != "" {
		res.Source = txSrc
	}
	anchorState, rawScriptHex, decErr := decodeAnchorOutputFromTxHex(cur.TxID, cur.Vout, txHex)
	res.RawScriptHex = rawScriptHex
	if decErr != nil {
		if strings.Contains(decErr.Error(), "txid mismatch") || strings.Contains(decErr.Error(), "parse tx") {
			if lastDecoded != nil {
				lastDecoded.Truncated = true
				return lastDecoded, nil, nil //nolint:nilerr // best-effort last decoded tip
			}
			return nil, nil, decErr
		}
		res.ClosedOrReanchored = true
		return res, nil, nil
	}
	res.State = anchorState
	if !st.Spent {
		return res, nil, nil
	}
	if hops >= w.maxHops {
		res.Truncated = true
		return res, nil, nil
	}
	nextRef, pErr := ParseOutpointRef(fmt.Sprintf("%s:0", st.SpendingTxID))
	if pErr != nil {
		res.ClosedOrReanchored = true
		return res, nil, nil //nolint:nilerr // non-parseable spend target ends walk gracefully
	}
	return res, &nextRef, nil
}

// ResolveLatestAnchorUTXO starts at startTxID:startVout and follows spent NektarAnchor
// singleton outputs up to maxHops (default DefaultMaxAnchorUTXOHops) to locate and decode
// the current unspent output.
//
// Security: multi-source CheckOutpointSpent advances on ANY source reporting Spent=true,
// and fetched raw transactions must hash back to the exact expected txid.
func ResolveLatestAnchorUTXO(
	ctx context.Context,
	network string,
	startTxID string,
	startVout uint32,
	opts SpendCheckOptions,
	maxHops int,
) (*LatestAnchorUTXO, error) {
	cur, err := ParseOutpointRef(fmt.Sprintf("%s:%d", strings.TrimSpace(startTxID), startVout))
	if err != nil {
		return nil, err
	}
	if maxHops <= 0 {
		maxHops = DefaultMaxAnchorUTXOHops
	}
	hc := opts.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 10 * time.Second}
	}
	w := &utxoWalkState{
		ctx:     ctx,
		network: network,
		opts:    opts,
		bases:   resolveSpendBases(network, opts),
		hc:      hc,
		maxHops: maxHops,
	}
	seen := make(map[string]bool)
	var lastDecoded *LatestAnchorUTXO
	for hops := 0; ; hops++ {
		key := cur.String()
		if seen[key] {
			if lastDecoded != nil {
				lastDecoded.Truncated = true
				return lastDecoded, nil
			}
			return nil, fmt.Errorf("anchor spend cycle detected at %s", key)
		}
		seen[key] = true
		res, next, stepErr := w.inspectStep(cur, hops, lastDecoded)
		if stepErr != nil {
			return nil, stepErr
		}
		if res != nil && res.State != nil {
			lastDecoded = res
		}
		if next == nil {
			return res, nil
		}
		cur = *next
	}
}
