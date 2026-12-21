package chain

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// OutpointRef identifies a specific BSV transaction output (txid:vout) used as a witness/postage UTXO.
type OutpointRef struct {
	TxID string `json:"txid"`
	Vout uint32 `json:"vout"`
}

// String returns the canonical "txid:vout" representation.
func (o OutpointRef) String() string {
	return fmt.Sprintf("%s:%d", strings.ToLower(strings.TrimSpace(o.TxID)), o.Vout)
}

// ParseOutpointRef parses "txid:vout" or bare 64-hex "txid" (defaulting vout to 0).
func ParseOutpointRef(raw string) (OutpointRef, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return OutpointRef{}, errors.New("empty outpoint")
	}
	txid := s
	var vout uint32
	if idx := strings.LastIndex(s, ":"); idx > 0 {
		txid = strings.TrimSpace(s[:idx])
		v, err := strconv.ParseUint(strings.TrimSpace(s[idx+1:]), 10, 32)
		if err != nil {
			return OutpointRef{}, fmt.Errorf("invalid vout in %q: %w", raw, err)
		}
		vout = uint32(v)
	}
	txid = strings.ToLower(txid)
	if len(txid) != 64 {
		return OutpointRef{}, fmt.Errorf("invalid txid length %d (want 64 hex)", len(txid))
	}
	if _, err := hex.DecodeString(txid); err != nil {
		return OutpointRef{}, fmt.Errorf("invalid txid hex: %w", err)
	}
	return OutpointRef{TxID: txid, Vout: vout}, nil
}

// SpendStatus reports whether a witness UTXO outpoint has been spent (retracted) on-chain.
type SpendStatus struct {
	Outpoint     string `json:"outpoint"`
	Spent        bool   `json:"spent"`
	SpendingTxID string `json:"spendingTxId,omitempty"`
	SpendingVin  int    `json:"spendingVin,omitempty"`
	Source       string `json:"source"`
	CheckedAtUTC string `json:"checkedAtUtc"`
}

// SpendCheckOptions configures CheckOutpointSpent queries.
type SpendCheckOptions struct {
	// BaseURLs overrides default WhatsOnChain API base URLs (e.g., for multi-source checks or tests).
	// Each base URL is queried at "<base>/tx/<txid>/<vout>/spent".
	BaseURLs   []string
	HTTPClient *http.Client
}

// CheckOutpointSpent checks whether txid:vout has been spent on-chain (per-artifact UTXO retraction).
// When multiple BaseURLs are configured, ANY source reporting a valid spending txid immediately
// triggers Spent=true (so a dishonest source cannot hide a retraction if at least one source is honest).
// Fails closed with an error if no source responds cleanly.
func CheckOutpointSpent(ctx context.Context, network string, ref OutpointRef, opts SpendCheckOptions) (*SpendStatus, error) {
	if _, err := ParseOutpointRef(ref.String()); err != nil {
		return nil, err
	}
	bases := opts.BaseURLs
	if len(bases) == 0 {
		netPath := "main"
		if normalizeNetworkName(network) == "testnet" {
			netPath = "test"
		}
		bases = []string{"https://api.whatsonchain.com/v1/bsv/" + netPath}
	}
	hc := opts.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 10 * time.Second}
	}

	var firstUnspent *SpendStatus
	var errs []string
	for _, base := range bases {
		b := strings.TrimRight(strings.TrimSpace(base), "/")
		if b == "" {
			continue
		}
		st, err := querySingleSpendEndpoint(ctx, hc, b, ref)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", b, err))
			continue
		}
		if st.Spent {
			return st, nil
		}
		if firstUnspent == nil {
			firstUnspent = st
		}
	}
	if firstUnspent != nil {
		return firstUnspent, nil
	}
	if len(errs) == 0 {
		return nil, errors.New("spend check: no sources configured")
	}
	return nil, fmt.Errorf("spend check unreachable (%s)", strings.Join(errs, "; "))
}

func querySingleSpendEndpoint(ctx context.Context, hc *http.Client, baseURL string, ref OutpointRef) (*SpendStatus, error) {
	endpoint := fmt.Sprintf("%s/tx/%s/%d/spent", baseURL, ref.TxID, ref.Vout)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	nowUTC := time.Now().UTC().Format(time.RFC3339)

	// WhatsOnChain returns 404 or empty/null body when an output is unspent.
	if resp.StatusCode == http.StatusNotFound {
		return &SpendStatus{
			Outpoint:     ref.String(),
			Spent:        false,
			Source:       baseURL,
			CheckedAtUTC: nowUTC,
		}, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return nil, err
	}
	body := strings.TrimSpace(string(raw))
	if body == "" || body == "null" || body == "{}" {
		return &SpendStatus{
			Outpoint:     ref.String(),
			Spent:        false,
			Source:       baseURL,
			CheckedAtUTC: nowUTC,
		}, nil
	}
	var payload struct {
		TxID  string `json:"txid"`
		Vin   int    `json:"vin"`
		Spent *bool  `json:"spent,omitempty"`
	}
	if err := json.Unmarshal([]byte(body), &payload); err != nil {
		return nil, fmt.Errorf("decode spend response: %w", err)
	}
	spendingTx := strings.ToLower(strings.TrimSpace(payload.TxID))
	isSpent := spendingTx != ""
	if payload.Spent != nil && !*payload.Spent {
		isSpent = false
	}
	if isSpent && len(spendingTx) != 64 {
		return nil, fmt.Errorf("invalid spending txid %q", spendingTx)
	}
	return &SpendStatus{
		Outpoint:     ref.String(),
		Spent:        isSpent,
		SpendingTxID: spendingTx,
		SpendingVin:  payload.Vin,
		Source:       baseURL,
		CheckedAtUTC: nowUTC,
	}, nil
}
