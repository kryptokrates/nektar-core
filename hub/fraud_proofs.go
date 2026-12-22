package hub

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-core/core"
)

const (
	maxHubFraudProofBodyBytes = 64 << 10 // 64 KiB strict anti-DoS cap
	maxStoredHubFraudProofs   = 512
)

func (n *Node) initOfferFraudProofsLocked() {
	if n.offerFraudProofs == nil {
		n.offerFraudProofs = make(map[string]core.OracleFraudProof)
	}
	if n.slashedProviders == nil {
		n.slashedProviders = make(map[string]string)
	}
	if strings.TrimSpace(n.dataDir) == "" {
		return
	}
	raw, err := os.ReadFile(filepath.Join(n.dataDir, "offer_fraud_proofs.json"))
	if err != nil {
		return
	}
	var list []core.OracleFraudProof
	if json.Unmarshal(raw, &list) != nil {
		return
	}
	for _, fp := range list {
		if core.VerifyOracleFraudProof(fp) == nil {
			id := core.ComputeOracleFraudProofID(fp)
			fp.ID = id
			pub := strings.ToLower(strings.TrimSpace(fp.ProviderPubHex))
			fp.ProviderPubHex = pub
			n.offerFraudProofs[id] = fp
			n.slashedProviders[pub] = fp.Kind + ":" + id
		}
	}
}

func (n *Node) saveOfferFraudProofsLocked() error {
	if strings.TrimSpace(n.dataDir) == "" {
		return nil
	}
	list := make([]core.OracleFraudProof, 0, len(n.offerFraudProofs))
	for _, fp := range n.offerFraudProofs {
		list = append(list, fp)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	raw, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(n.dataDir, "offer_fraud_proofs.json"), raw, 0o600)
}

func (n *Node) handleListOfferFraudProofs(w http.ResponseWriter, r *http.Request) {
	filterPub := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("providerPubHex")))
	n.offersMu.RLock()
	out := make([]core.OracleFraudProof, 0, len(n.offerFraudProofs))
	for _, fp := range n.offerFraudProofs {
		if filterPub != "" && !strings.EqualFold(fp.ProviderPubHex, filterPub) {
			continue
		}
		out = append(out, fp)
	}
	n.offersMu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].ReportedAt > out[j].ReportedAt })
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"count":       len(out),
		"fraudProofs": out,
	})
}

func (n *Node) handleReportOfferFraudProof(w http.ResponseWriter, r *http.Request) {
	var fp core.OracleFraudProof
	dec := json.NewDecoder(io.LimitReader(r.Body, maxHubFraudProofBodyBytes))
	if err := dec.Decode(&fp); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("decode fraud proof: %v", err)})
		return
	}
	if err := core.VerifyOracleFraudProof(fp); err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": err.Error()})
		return
	}
	fp.ProviderPubHex = strings.ToLower(strings.TrimSpace(fp.ProviderPubHex))
	fp.ID = core.ComputeOracleFraudProofID(fp)
	if fp.ReportedAt <= 0 {
		fp.ReportedAt = time.Now().Unix()
	}

	n.offersMu.Lock()
	defer n.offersMu.Unlock()
	if n.offerFraudProofs == nil {
		n.offerFraudProofs = make(map[string]core.OracleFraudProof)
	}
	if n.slashedProviders == nil {
		n.slashedProviders = make(map[string]string)
	}
	if _, exists := n.offerFraudProofs[fp.ID]; !exists && len(n.offerFraudProofs) >= maxStoredHubFraudProofs {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "hub fraud proof store cap reached"})
		return
	}
	n.offerFraudProofs[fp.ID] = fp
	n.slashedProviders[fp.ProviderPubHex] = fp.Kind + ":" + fp.ID

	// Auto-revoke every active offer owned by the proven-dishonest provider so no further buyers are routed to it.
	revokedOffers := 0
	for id, o := range n.offers {
		if strings.EqualFold(o.ProviderPubHex, fp.ProviderPubHex) && o.Status == "active" {
			o.Status = "revoked"
			_ = n.saveOfferLocked(o)
			n.offers[id] = o
			revokedOffers++
		}
	}
	_ = n.saveOfferFraudProofsLocked()

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"id":             fp.ID,
		"providerPubHex": fp.ProviderPubHex,
		"revokedOffers":  revokedOffers,
	})
}
