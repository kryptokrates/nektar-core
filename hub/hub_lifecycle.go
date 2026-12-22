package hub

import (
	"context"
	"github.com/bsv-blockchain/go-overlay-services/pkg/core/engine"
	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/eventbus"
	"github.com/kryptokrates/nektar-core/fabric"
	"github.com/lightwebinc/bcommon/guard"
	bheaders "github.com/lightwebinc/bcommon/headers"
	"log"
	"net/http"
	"os"
	"sort"
	"strings"
)

type canonicalHeaderTracker interface {
	CurrentHeight(ctx context.Context) (uint32, error)
	HeaderAt(ctx context.Context, height uint32) (*bheaders.Header, error)
}

// ReconcileMerkleRoot reconciles indexed outputs at height against root (or queries ChainTracker when root == nil),
// strips orphaned MerklePaths from stored <txid>.beef blobs, and runs go-overlay-services Engine SyncInvalidatedOutputs.
func (n *Node) ReconcileMerkleRoot(ctx context.Context, height uint32, root *chainhash.Hash) error {
	if n == nil || n.oeEngine == nil {
		return nil
	}
	topics := n.Topics()
	if n.oeStore != nil && height > 0 {
		if root != nil {
			for _, t := range topics {
				if rErr := n.oeStore.ReconcileMerkleRoot(ctx, t, height, root); rErr != nil {
					log.Printf("hub: ReconcileMerkleRoot(%s, %d): %v", t, height, rErr)
				}
			}
		} else if ht, ok := n.tracker.(canonicalHeaderTracker); ok && ht != nil {
			tip, err := ht.CurrentHeight(ctx)
			if err == nil && tip >= height {
				endH := min(tip, height+32)
				for h := height; h <= endH; h++ {
					if hdr, hErr := ht.HeaderAt(ctx, h); hErr == nil && hdr != nil {
						mr := hdr.MerkleRoot
						for _, t := range topics {
							if rErr := n.oeStore.ReconcileMerkleRoot(ctx, t, h, &mr); rErr != nil {
								log.Printf("hub: ReconcileMerkleRoot(%s, %d): %v", t, h, rErr)
							}
						}
					}
				}
			}
		}
		n.stripInvalidatedOverlayBUMPs(ctx, topics, height)
	}
	for _, t := range topics {
		if err := n.oeEngine.SyncInvalidatedOutputs(ctx, t); err != nil {
			log.Printf("hub: SyncInvalidatedOutputs(%s): %v", t, err)
		}
	}
	return nil
}

func (n *Node) stripInvalidatedOverlayBUMPs(ctx context.Context, topics []string, forkHeight uint32) {
	if n == nil || n.oeStore == nil || forkHeight == 0 {
		return
	}
	seenTx := make(map[chainhash.Hash]bool)
	for _, t := range topics {
		ops, err := n.oeStore.FindOutpointsByMerkleState(ctx, t, engine.MerkleStateInvalidated, 1024)
		if err != nil {
			continue
		}
		for _, op := range ops {
			if op == nil || seenTx[op.Txid] {
				continue
			}
			seenTx[op.Txid] = true
			out, fErr := n.oeStore.FindOutput(ctx, op, &t, nil, true)
			if fErr != nil || out == nil || out.Beef == nil {
				continue
			}
			changed := false
			for _, btx := range out.Beef.Transactions {
				if btx != nil && btx.Transaction != nil && btx.Transaction.MerklePath != nil && btx.Transaction.MerklePath.BlockHeight >= forkHeight {
					btx.Transaction.MerklePath = nil
					btx.DataFormat = transaction.RawTx
					btx.BumpIndex = 0
					changed = true
				}
			}
			if changed {
				out.Beef.BUMPs = nil
				_ = n.oeStore.UpdateTransactionBEEF(ctx, &op.Txid, out.Beef)
			}
		}
	}
}

// HandleReorg invalidates cached SPV proofs at or above forkHeight and runs Engine proof reconciliation.
func (n *Node) HandleReorg(ctx context.Context, forkHeight uint32) error {
	return n.ReconcileMerkleRoot(ctx, forkHeight, nil)
}

// Topics returns a sorted snapshot of all mounted topic manager names.
func (n *Node) Topics() []string {
	if n == nil {
		return nil
	}
	n.mu.RLock()
	out := make([]string, 0, len(n.topics))
	for t := range n.topics {
		out = append(out, t)
	}
	n.mu.RUnlock()
	sort.Strings(out)
	return out
}

// Lookups returns a sorted snapshot of all mounted lookup service names.
func (n *Node) Lookups() []string {
	if n == nil {
		return nil
	}
	n.mu.RLock()
	out := make([]string, 0, len(n.lookups))
	for l := range n.lookups {
		out = append(out, l)
	}
	n.mu.RUnlock()
	sort.Strings(out)
	return out
}

func (n *Node) OverlayEngine() *engine.Engine { return n.oeEngine }

func (n *Node) Store() *OverlayStore { return n.oeStore }

func (n *Node) DataDir() string { return n.dataDir }

func (n *Node) MarketLookup() *bstack.MarketLookupService { return n.marketLS }

func (n *Node) FabricServer() *fabric.HubInterestServer { return n.fabricSrv }

func (n *Node) LanRelayServer() *fabric.LanRelayServer { return n.lanRelay }

func (n *Node) PoisonFramesSkipped() uint64 { return n.poisonSkipped.Load() }

func (n *Node) Ready() bool { return n != nil && n.ready.Load() }

func (n *Node) DefaultBboxOffice() string { return n.defaultBboxOffice }

func (n *Node) DefaultBstoreBucket() string { return n.defaultBstoreBucket }

func (n *Node) DefaultBorgHall() string { return n.defaultBorgHall }

func (n *Node) DefaultBsecretCrypt() string { return n.defaultBsecretCrypt }

func (n *Node) DefaultBlogsStream() string { return n.defaultBlogsStream }

func (n *Node) PeerPushStats() PeerPushStats {
	if n == nil || n.peerPusher == nil {
		return PeerPushStats{}
	}
	return n.peerPusher.Stats()
}

func (n *Node) SetEventBus(bus *eventbus.Bus) {
	if n == nil {
		return
	}
	n.mu.Lock()
	n.eventBus = bus
	n.mu.Unlock()
}

func parseOperatorPubKeys(cfgKeys []string, envRaw string) map[string]bool {
	out := make(map[string]bool)
	add := func(raw string) {
		k := strings.ToLower(strings.TrimSpace(raw))
		if k == "" {
			return
		}
		if _, err := guard.ParsePubKeyHex(k); err == nil {
			out[k] = true
		}
	}
	for _, k := range cfgKeys {
		add(k)
	}
	for part := range strings.SplitSeq(envRaw, ",") {
		add(part)
	}
	return out
}

func (n *Node) SetHandleResolver(fn http.HandlerFunc) {
	if n == nil {
		return
	}
	n.mu.Lock()
	n.handleResolver = fn
	n.mu.Unlock()
}

func (n *Node) SetHandleRegistrar(fn http.HandlerFunc) {
	if n == nil {
		return
	}
	n.mu.Lock()
	n.handleRegistrar = fn
	n.mu.Unlock()
}

// CloseSSE disconnects active /v1/events/topics and /v1/offers/tunnel/stream SSE streams immediately
// so http.Server.Shutdown does not stall waiting for long-lived clients before storage/journal close.
func (n *Node) CloseSSE() {
	if n != nil && n.sseTopics != nil {
		n.sseTopics.Close()
	}
	if n != nil {
		n.offerTunnelMu.Lock()
		bt := n.offerTunnel
		n.offerTunnelMu.Unlock()
		if bt != nil {
			bt.Close()
		}
	}
}

// Close stops background syncers & module termsroutes, flushes journals, closes storage, and cleans ephemeral temp dirs.
func (n *Node) Close() error {
	if n == nil {
		return nil
	}
	n.ready.Store(false)
	n.CloseSSE()
	n.closeOnce.Do(func() {
		if n.modCancel != nil {
			n.modCancel()
		}
		close(n.stopCh)
	})
	n.wg.Wait()
	if not := n.activeNotarizer(); not != nil {
		not.Close()
	}
	if n.turnSrv != nil {
		_ = n.turnSrv.Close()
	}
	if n.stunSrv != nil {
		_ = n.stunSrv.Close()
	}
	if n.syncRing != nil {
		_ = n.syncRing.close()
	}
	if n.peerPusher != nil {
		n.peerPusher.Close()
	}
	if n.lanRelay != nil {
		_ = n.lanRelay.Close()
	}
	if n.fabricSrv != nil {
		_ = n.fabricSrv.Close()
	}
	for _, c := range n.modClosers {
		_ = c.Close()
	}
	var err error
	if n.oeStore != nil {
		err = n.oeStore.Close()
	}
	if n.ephemeralDir != "" {
		_ = os.RemoveAll(n.ephemeralDir)
	}
	return err
}
