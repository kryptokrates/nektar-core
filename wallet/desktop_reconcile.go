package wallet

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/transaction"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/guard"
	"github.com/lightwebinc/bcommon/wirewallet"

	"github.com/kryptokrates/nektar-core/sysutil"
)

const maxPendingBRC29PerPass = 10

func (e *Engine) ensureBRC29Backoff() *sysutil.KeyBackoff[int64] {
	e.closeMu.Lock()
	if e.brc29Backoff == nil {
		e.brc29Backoff = sysutil.NewKeyBackoff[int64](512, 30*time.Second, 15*time.Minute)
	}
	kb := e.brc29Backoff
	e.closeMu.Unlock()
	return kb
}

func (e *Engine) shouldAttemptBRC29(id int64, now time.Time) bool {
	if e == nil {
		return false
	}
	return e.ensureBRC29Backoff().ShouldAttempt(id, now)
}

func (e *Engine) recordBRC29Backoff(id int64, now time.Time) {
	if e == nil {
		return
	}
	e.ensureBRC29Backoff().RecordFailure(id, now)
}

func (e *Engine) clearBRC29Backoff(id int64) {
	if e == nil {
		return
	}
	e.ensureBRC29Backoff().Clear(id)
}

// findFundTxOnWoCByScript queries WhatsOnChain /script/{scriptHash}/unspent/all using the
// ElectrumX byte-reversed SHA-256 scriptHash to recover a crashed BSV Desktop fund txid.
func (e *Engine) findFundTxOnWoCByScript(ctx context.Context, lockScriptHex string) (string, uint32) {
	if e == nil || e.cfg.WoC == nil || lockScriptHex == "" {
		return "", 0
	}
	rawScript, err := hex.DecodeString(strings.TrimSpace(lockScriptHex))
	if err != nil || len(rawScript) == 0 {
		return "", 0
	}
	// ElectrumX / WhatsOnChain scriptHash is single SHA-256 displayed in reversed byte order.
	scriptHash := chainhash.HashH(rawScript).String()
	netSeg := "test"
	if e.cfg.Mainnet {
		netSeg = "main"
	}
	if e.cfg.WoC.Network != "" {
		netSeg = e.cfg.WoC.Network
	}
	base := strings.TrimRight(e.cfg.WoC.Base, "/")
	if base == "" {
		base = fmt.Sprintf("https://api.whatsonchain.com/v1/bsv/%s", netSeg)
	}
	urlStr := fmt.Sprintf("%s/script/%s/unspent/all", base, scriptHash)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, urlStr, nil)
	if err != nil {
		return "", 0
	}
	if e.cfg.WoC.Key != "" {
		req.Header.Set("Authorization", e.cfg.WoC.Key)
	}
	cli := e.cfg.WoC.Client
	if cli == nil {
		netName := "testnet"
		if e.cfg.Mainnet {
			netName = "main"
		} else if e.cfg.InMemoryStore {
			netName = "memory"
		}
		cli = sysutil.SafeHTTPClientForNetwork(netName, 10*time.Second)
	}
	resp, err := cli.Do(req)
	if err != nil {
		return "", 0
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", 0
	}
	var parsed wocUnspentResp
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&parsed); err != nil {
		return "", 0
	}
	for _, u := range parsed.Result {
		if u.TxHash != "" && u.Value > 0 {
			return u.TxHash, u.TxPos
		}
	}
	return "", 0
}

// findFundTxOnDesktopByScript queries BSV Desktop ListActions for recent fund actions matching
// lockScriptHex when a crash occurred after desktop.CreateAction broadcast and before UpdatePendingBRC29Tx.
func (e *Engine) findFundTxOnDesktopByScript(ctx context.Context, wireURL, lockScriptHex string) (string, uint32) {
	if e == nil || lockScriptHex == "" || wirewallet.CheckURL(wireURL) != nil {
		return "", 0
	}
	wantBytes, err := hex.DecodeString(strings.TrimSpace(lockScriptHex))
	if err != nil || len(wantBytes) == 0 {
		return "", 0
	}
	desktop, _, _, err := dialDesktop(ctx, e.cfg.Originator, wireURL, 5*time.Second)
	if err != nil {
		return "", 0
	}
	incOuts := true
	lim := uint32(50)
	res, err := desktop.ListActions(ctx, sdkwallet.ListActionsArgs{
		Labels:                      []string{"nektar", "fund"},
		IncludeOutputs:              &incOuts,
		IncludeOutputLockingScripts: &incOuts,
		Limit:                       &lim,
	}, e.cfg.Originator)
	if err != nil || res == nil {
		return "", 0
	}
	for _, act := range res.Actions {
		txid := act.Txid.String()
		if txid == "" || act.Txid.IsEqual(&chainhash.Hash{}) {
			continue
		}
		for _, o := range act.Outputs {
			if len(o.LockingScript) == len(wantBytes) && string(o.LockingScript) == string(wantBytes) {
				return txid, o.OutputIndex
			}
		}
	}
	return "", 0
}

type brc29ReconcileState struct {
	e               *Engine
	now             time.Time
	defaultWireURL  string
	unreachableWire map[string]error
	firstErr        error
	reconciled      int
}

func (s *brc29ReconcileState) recordErr(err error) {
	if err != nil && s.firstErr == nil {
		s.firstErr = err
	}
}

func (s *brc29ReconcileState) resolveWireURL(recWireURL string) string {
	if recWireURL != "" {
		return recWireURL
	}
	if s.defaultWireURL != "" {
		return s.defaultWireURL
	}
	return DefaultDesktopWireURL
}

func (s *brc29ReconcileState) fail(recID int64, err error) {
	s.e.recordBRC29Backoff(recID, s.now)
	s.recordErr(err)
}

func (s *brc29ReconcileState) markDone(ctx context.Context, recID int64, kind string) {
	if mErr := s.e.MarkPendingBRC29Done(ctx, recID); mErr != nil {
		s.e.logf("wallet: mark pending BRC-29 %s %d done: %v", kind, recID, mErr)
		s.fail(recID, mErr)
		return
	}
	s.e.clearBRC29Backoff(recID)
	s.reconciled++
}

// ReconcilePendingBRC29 replays any persisted pending BRC-29 desktop fund/sweep transfers
// that were interrupted by a crash or transient network failure between broadcast and internalization.
func ReconcilePendingBRC29(ctx context.Context, e *Engine, defaultWireURL string) (int, error) {
	if e == nil {
		return 0, nil
	}
	pending, err := e.ListPendingBRC29(ctx)
	if err != nil || len(pending) == 0 {
		return 0, err
	}
	st := &brc29ReconcileState{
		e:               e,
		now:             time.Now(),
		defaultWireURL:  defaultWireURL,
		unreachableWire: make(map[string]error),
	}
	attempted := 0
	for _, rec := range pending {
		if ctx.Err() != nil {
			st.recordErr(ctx.Err())
			break
		}
		if attempted >= maxPendingBRC29PerPass {
			break
		}
		if !e.shouldAttemptBRC29(rec.ID, st.now) {
			continue
		}
		attempted++
		preRaw, err1 := base64.StdEncoding.DecodeString(rec.DerivationPrefix)
		sufRaw, err2 := base64.StdEncoding.DecodeString(rec.DerivationSuffix)
		if err1 != nil || err2 != nil {
			dErr := fmt.Errorf("wallet: pending BRC-29 %d has invalid derivation encoding", rec.ID)
			e.logf("%v", dErr)
			st.fail(rec.ID, dErr)
			continue
		}
		switch rec.Direction {
		case "fund":
			st.reconcileFund(ctx, rec, preRaw, sufRaw)
		case "sweep":
			st.reconcileSweep(ctx, rec, preRaw, sufRaw)
		}
	}
	return st.reconciled, st.firstErr
}

func (s *brc29ReconcileState) reconcileFund(ctx context.Context, rec PendingBRC29Record, preRaw, sufRaw []byte) {
	txID, outIdx, beef := s.recoverFundTxID(ctx, rec)
	var beefErr error
	if len(beef) == 0 && txID != "" {
		beef, outIdx, beefErr = s.loadOrFetchFundBEEF(ctx, rec, txID, outIdx)
	}
	if len(beef) == 0 {
		s.reportMissingBEEF(rec.ID, "fund", txID, beefErr)
		return
	}
	// Skip cleanly if output is already internalized in wallet storage.
	if txID != "" && s.e.HasOutput(ctx, txID, outIdx) {
		s.markDone(ctx, rec.ID, "fund")
		return
	}
	senderPub, pErr := guard.ParsePubKeyHex(rec.CounterpartyPub)
	if pErr != nil {
		s.fail(rec.ID, pErr)
		return
	}
	intRes, iErr := s.e.InternalizeAction(ctx, sdkwallet.InternalizeActionArgs{
		Tx:          beef,
		Description: "Recovered BRC-29 funding payment from BSV Desktop",
		Labels:      []string{"desktop-fund", "brc29", "recovered"},
		Outputs: []sdkwallet.InternalizeOutput{{
			OutputIndex: outIdx,
			Protocol:    sdkwallet.InternalizeProtocolWalletPayment,
			PaymentRemittance: &sdkwallet.Payment{
				DerivationPrefix:  preRaw,
				DerivationSuffix:  sufRaw,
				SenderIdentityKey: senderPub,
			},
		}},
	}, s.e.cfg.Originator)
	if iErr != nil || intRes == nil || !intRes.Accepted {
		if iErr == nil {
			iErr = errors.New("wallet: InternalizeAction declined BRC-29 fund recovery")
		}
		s.fail(rec.ID, iErr)
		return
	}
	s.markDone(ctx, rec.ID, "fund")
}

func (s *brc29ReconcileState) recoverFundTxID(ctx context.Context, rec PendingBRC29Record) (string, uint32, []byte) {
	txID := rec.TxID
	outIdx := rec.OutputIndex
	beef := rec.AtomicBEEF
	if len(beef) > 0 || txID != "" || rec.LockingScriptHex == "" {
		return txID, outIdx, beef
	}
	// Recover pre-UpdatePendingBRC29Tx crash by scanning local outputs, WoC scriptHash, or Desktop ListActions.
	if foundTxID, foundVout, foundBeef := s.e.findTxByLockingScript(ctx, rec.LockingScriptHex); foundTxID != "" {
		txID, outIdx, beef = foundTxID, foundVout, foundBeef
	}
	if txID == "" {
		if foundTxID, foundVout := s.e.findFundTxOnWoCByScript(ctx, rec.LockingScriptHex); foundTxID != "" {
			txID, outIdx = foundTxID, foundVout
		}
	}
	if txID == "" {
		wURL := s.resolveWireURL(rec.WireURL)
		if _, offline := s.unreachableWire[wURL]; !offline {
			if foundTxID, foundVout := s.e.findFundTxOnDesktopByScript(ctx, wURL, rec.LockingScriptHex); foundTxID != "" {
				txID, outIdx = foundTxID, foundVout
			}
		}
	}
	if txID != "" {
		if uErr := s.e.UpdatePendingBRC29Tx(ctx, rec.ID, txID, outIdx, beef, rec.Satoshis); uErr != nil {
			s.e.logf("wallet: update pending BRC-29 fund %d (%s): %v", rec.ID, txID, uErr)
			s.recordErr(uErr)
		}
	}
	return txID, outIdx, beef
}

func (s *brc29ReconcileState) loadOrFetchFundBEEF(ctx context.Context, rec PendingBRC29Record, txID string, outIdx uint32) ([]byte, uint32, error) {
	var beefErr error
	if tx, tErr := s.e.LoadParsedTx(ctx, txID); tErr == nil && tx != nil {
		encoded, sErr := SafeAtomicBEEF(tx)
		if sErr == nil {
			return encoded, outIdx, nil
		}
		beefErr = fmt.Errorf("wallet: encode local AtomicBEEF for pending fund %s: %w", txID, sErr)
	} else if tErr != nil {
		beefErr = tErr
	}

	bObj, bErr := s.e.svc.GetBEEF(ctx, txID, nil)
	if bErr != nil || bObj == nil {
		if bErr != nil && beefErr == nil {
			beefErr = bErr
		}
		return nil, outIdx, beefErr
	}
	tx := bObj.FindTransaction(txID)
	if tx == nil {
		return nil, outIdx, beefErr
	}
	encoded, sErr := SafeAtomicBEEF(tx)
	if sErr != nil {
		return nil, outIdx, fmt.Errorf("wallet: encode chain AtomicBEEF for pending fund %s: %w", txID, sErr)
	}
	outIdx = matchOutputIndexByLockHex(tx, rec.LockingScriptHex, outIdx)
	if uErr := s.e.UpdatePendingBRC29Tx(ctx, rec.ID, txID, outIdx, encoded, rec.Satoshis); uErr != nil {
		s.e.logf("wallet: update pending BRC-29 fund %d (%s): %v", rec.ID, txID, uErr)
		s.recordErr(uErr)
	}
	return encoded, outIdx, nil
}

func matchOutputIndexByLockHex(tx *transaction.Transaction, lockHex string, fallback uint32) uint32 {
	if lockHex == "" || tx == nil {
		return fallback
	}
	wantLS, err := hex.DecodeString(lockHex)
	if err != nil {
		return fallback
	}
	for idx, o := range tx.Outputs {
		if o.LockingScript != nil && string(*o.LockingScript) == string(wantLS) {
			return uint32(idx)
		}
	}
	return fallback
}

func (s *brc29ReconcileState) reportMissingBEEF(recID int64, kind, txID string, beefErr error) {
	s.e.recordBRC29Backoff(recID, s.now)
	if beefErr != nil {
		s.e.logf("wallet: pending BRC-29 %s %d (%s) missing AtomicBEEF: %v", kind, recID, txID, beefErr)
		s.recordErr(beefErr)
		return
	}
	if txID != "" {
		err := fmt.Errorf("wallet: pending BRC-29 %s %d (%s) AtomicBEEF unavailable", kind, recID, txID)
		s.e.logf("%v", err)
		s.recordErr(err)
	}
}

func (s *brc29ReconcileState) reconcileSweep(ctx context.Context, rec PendingBRC29Record, preRaw, sufRaw []byte) {
	txID, outIdx, beef, beefErr := s.loadSweepBEEF(ctx, rec)
	if len(beef) == 0 {
		s.reportMissingBEEF(rec.ID, "sweep", txID, beefErr)
		return
	}
	wURL := s.resolveWireURL(rec.WireURL)
	if cErr := wirewallet.CheckURL(wURL); cErr != nil {
		s.fail(rec.ID, cErr)
		return
	}
	if cachedErr, offline := s.unreachableWire[wURL]; offline {
		s.fail(rec.ID, cachedErr)
		return
	}
	desktop, _, _, dErr := dialDesktop(ctx, s.e.cfg.Originator, wURL, 15*time.Second)
	if dErr != nil {
		s.unreachableWire[wURL] = dErr
		s.fail(rec.ID, dErr)
		return
	}
	intRes, iErr := desktop.InternalizeAction(ctx, sdkwallet.InternalizeActionArgs{
		Tx:          beef,
		Description: "Recovered swept funds from Nektar agent wallet",
		Labels:      []string{"nektar", "sweep", "recovered"},
		Outputs: []sdkwallet.InternalizeOutput{{
			OutputIndex: outIdx,
			Protocol:    sdkwallet.InternalizeProtocolWalletPayment,
			PaymentRemittance: &sdkwallet.Payment{
				DerivationPrefix:  preRaw,
				DerivationSuffix:  sufRaw,
				SenderIdentityKey: s.e.IdentityKey(),
			},
		}},
	}, s.e.cfg.Originator)
	if iErr != nil || intRes == nil || !intRes.Accepted {
		if iErr == nil {
			iErr = errors.New("wallet: remote desktop declined BRC-29 sweep internalization")
		}
		s.fail(rec.ID, iErr)
		return
	}
	s.markDone(ctx, rec.ID, "sweep")
}

func (s *brc29ReconcileState) loadSweepBEEF(ctx context.Context, rec PendingBRC29Record) (string, uint32, []byte, error) {
	beef := rec.AtomicBEEF
	outIdx := rec.OutputIndex
	txID := rec.TxID
	// Recover pre-UpdatePendingBRC29Tx crash by scanning wallet.sqlite outputs matching LockingScriptHex.
	if len(beef) == 0 && txID == "" && rec.LockingScriptHex != "" {
		if foundTxID, foundVout, foundBeef := s.e.findTxByLockingScript(ctx, rec.LockingScriptHex); foundTxID != "" {
			txID, outIdx, beef = foundTxID, foundVout, foundBeef
			if uErr := s.e.UpdatePendingBRC29Tx(ctx, rec.ID, txID, outIdx, beef, rec.Satoshis); uErr != nil {
				s.e.logf("wallet: update pending BRC-29 sweep %d (%s): %v", rec.ID, txID, uErr)
				s.recordErr(uErr)
			}
		}
	}
	if len(beef) > 0 || txID == "" {
		return txID, outIdx, beef, nil
	}
	tx, tErr := s.e.LoadParsedTx(ctx, txID)
	if tErr != nil || tx == nil {
		return txID, outIdx, nil, tErr
	}
	encoded, sErr := SafeAtomicBEEF(tx)
	if sErr != nil {
		return txID, outIdx, nil, fmt.Errorf("wallet: encode AtomicBEEF for pending sweep %s: %w", txID, sErr)
	}
	return txID, outIdx, encoded, nil
}
