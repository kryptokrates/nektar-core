package chain

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/broadcaster"
	"github.com/sony/gobreaker/v2"

	nwallet "github.com/kryptokrates/nektar-core/wallet"
)

// Compile-time guarantee that *BSVBroadcaster satisfies wallet.BatchBroadcaster.
var _ nwallet.BatchBroadcaster = (*BSVBroadcaster)(nil)

// BroadcastBatch submits up to len(txs) transactions in a single ARC POST /txs batch HTTP request
// (100-400x fewer HTTP roundtrips at 1,000 TPS), automatically falling back to bounded concurrent
// Broadcast calls if an endpoint does not expose /txs (HTTP 404/405).
func (b *BSVBroadcaster) BroadcastBatch(ctx context.Context, txs []*transaction.Transaction) []error {
	errs := make([]error, len(txs))
	if len(txs) == 0 {
		return errs
	}
	if len(txs) == 1 {
		errs[0] = b.Broadcast(ctx, txs[0])
		return errs
	}
	if len(b.endpoints) == 0 {
		for i := range errs {
			errs[i] = errors.New("chain: no BSV Broadcaster endpoints configured")
		}
		return errs
	}
	if batchErrs, ok := b.tryBroadcastBatchHTTP(ctx, txs); ok {
		return batchErrs
	}
	return b.broadcastBatchParallel(ctx, txs)
}

func (b *BSVBroadcaster) tryBroadcastBatchHTTP(ctx context.Context, txs []*transaction.Transaction) ([]error, bool) {
	reqItems := make([]arcBatchReq, len(txs))
	for i, tx := range txs {
		if tx != nil {
			reqItems[i] = arcBatchReq{RawTx: encodeTxForArcade(tx)}
		}
	}
	payload, mErr := json.Marshal(reqItems)
	if mErr != nil {
		return nil, false
	}
	for _, idx := range b.endpointOrder() {
		ep := b.endpoints[idx]
		t0 := time.Now()
		var body []byte
		var statusCode int
		var err error
		if idx < len(b.breakers) && b.breakers[idx] != nil {
			type batchHTTPResp struct {
				body []byte
				code int
			}
			resAny, cbErr := b.breakers[idx].Execute(func() (any, error) {
				bBody, bCode, bErr := postBatchToEndpoint(ctx, ep, payload)
				if bErr != nil {
					return batchHTTPResp{}, bErr
				}
				if bCode == http.StatusTooManyRequests || bCode >= 500 {
					return batchHTTPResp{body: bBody, code: bCode}, fmt.Errorf("arcade batch HTTP %d", bCode)
				}
				return batchHTTPResp{body: bBody, code: bCode}, nil
			})
			if errors.Is(cbErr, gobreaker.ErrOpenState) || errors.Is(cbErr, gobreaker.ErrTooManyRequests) {
				continue
			}
			if r, ok := resAny.(batchHTTPResp); ok {
				body, statusCode = r.body, r.code
			}
			err = cbErr
		} else {
			body, statusCode, err = postBatchToEndpoint(ctx, ep, payload)
		}
		if err != nil {
			b.markEndpointTransientFail(idx)
			continue
		}
		if statusCode == http.StatusNotFound || statusCode == http.StatusMethodNotAllowed {
			// Endpoint only implements single /tx; break out to bounded parallel Broadcast.
			return nil, false
		}
		if statusCode < 200 || statusCode >= 300 {
			if statusCode == http.StatusTooManyRequests || statusCode >= 500 {
				b.markEndpointTransientFail(idx)
			}
			continue
		}
		var items []arcBatchItemResp
		if json.Unmarshal(body, &items) != nil || len(items) != len(txs) {
			continue
		}
		b.recordEndpointRTT(idx, time.Since(t0))
		errs := make([]error, len(txs))
		for i, it := range items {
			errs[i] = classifyBatchItemStatus(ep.ApiUrl, i, it)
		}
		return errs, true
	}
	return nil, false
}

func postBatchToEndpoint(ctx context.Context, ep *broadcaster.Arc, payload []byte) ([]byte, int, error) {
	reqURL := strings.TrimRight(ep.ApiUrl, "/") + "/txs"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, reqURL, bytes.NewReader(payload))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if ep.ApiKey != "" {
		req.Header.Set("Authorization", "Bearer "+ep.ApiKey)
	}
	cli := ep.Client
	if cli == nil {
		cli = defaultBroadcasterHTTPClient
	}
	resp, err := cli.Do(req)
	if err != nil {
		return nil, 0, err
	}
	body, rErr := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	_ = resp.Body.Close()
	return body, resp.StatusCode, rErr
}

func classifyBatchItemStatus(apiURL string, idx int, it arcBatchItemResp) error {
	st := strings.ToUpper(strings.TrimSpace(it.TxStatus))
	if isAcceptedArcadeStatus(st) {
		return nil
	}
	switch {
	case it.Status >= 200 && it.Status < 300 && st == "":
		return nil
	case nwallet.IsAlreadyKnownBroadcastError(errors.New(it.Detail + " " + it.ExtraInfo)):
		return nil
	default:
		return fmt.Errorf("broadcaster %s refused batch tx %d [%s]: %s %s", apiURL, idx, st, it.Title, it.Detail)
	}
}
