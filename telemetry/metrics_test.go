package telemetry

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"
)

func TestCollectorExpositionAndCounters(t *testing.T) {
	c := NewCollector("main")
	if c.Network() != "mainnet" {
		t.Fatalf("Network()=%q want mainnet", c.Network())
	}
	c.SetWalletHealth(WalletHealthSnapshot{
		UTXOCount:     12,
		ConfirmedSats: 50000,
		PendingSats:   1500,
		SweepErrors:   2,
	})
	c.SetPostageDepth("market", 64)
	c.SetGASPSyncLag(4.5)
	c.IncGASPPeerError("overlay2.nektar.run")
	c.SetHubActiveSubscriptions(7)
	c.ObserveBBoxRelay(42*time.Millisecond, "ok")
	c.ObserveBBoxRelay(180*time.Millisecond, "fallback")
	c.IncSPVVerification("valid")
	c.IncSPVVerification("invalid")
	c.IncSPVVerification("timeout")
	c.IncReputationUpdate()

	raw, err := c.GatherText()
	if err != nil {
		t.Fatalf("GatherText: %v", err)
	}
	parser := expfmt.NewTextParser(model.UTF8Validation)
	mfs, err := parser.TextToMetricFamilies(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("invalid Prometheus exposition format: %v\n%s", err, string(raw))
	}

	required := []string{
		"nektar_wallet_utxo_count",
		"nektar_wallet_confirmed_sats",
		"nektar_wallet_pending_sats",
		"nektar_postage_tree_depth",
		"nektar_sweep_errors_total",
		"nektar_gasp_sync_lag_seconds",
		"nektar_gasp_peer_errors_total",
		"nektar_hub_active_subscriptions",
		"nektar_bbox_relay_latency_seconds",
		"nektar_bbox_delivery_total",
		"nektar_spv_verifications_total",
		"nektar_reputation_updates_total",
	}
	for _, name := range required {
		mf, ok := mfs[name]
		if !ok {
			t.Errorf("missing required metric family %q", name)
			continue
		}
		for _, m := range mf.GetMetric() {
			foundNet := false
			for _, lp := range m.GetLabel() {
				if lp.GetName() == "network" && lp.GetValue() == "mainnet" {
					foundNet = true
				}
			}
			if !foundNet {
				t.Errorf("metric %q missing network=mainnet label", name)
			}
		}
	}
	if !strings.Contains(string(raw), `nektar_bbox_delivery_total{network="mainnet",status="ok"} 1`) {
		t.Fatalf("expected bbox ok counter=1 in:\n%s", string(raw))
	}
	if !strings.Contains(string(raw), `nektar_spv_verifications_total{network="mainnet",result="valid"} 1`) {
		t.Fatalf("expected spv valid counter=1 in:\n%s", string(raw))
	}
}
