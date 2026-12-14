package bstack

import (
	"context"
	"encoding/hex"
	"testing"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/bwallet"
	"github.com/lightwebinc/bcommon/guard"
)

type mapChainTracker struct {
	roots map[uint32]chainhash.Hash
}

func (m *mapChainTracker) IsValidRootForHeight(_ context.Context, root *chainhash.Hash, height uint32) (bool, error) {
	if root == nil {
		return false, nil
	}
	want, ok := m.roots[height]
	if !ok {
		return false, nil
	}
	return want == *root, nil
}

func (m *mapChainTracker) CurrentHeight(_ context.Context) (uint32, error) {
	var maxH uint32
	for h := range m.roots {
		if h > maxH {
			maxH = h
		}
	}
	return maxH, nil
}

func TestBfingerSPVMinedCheckRejectsForgedProfile(t *testing.T) {
	ctx := context.Background()
	priv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	pubHex := hex.EncodeToString(priv.PubKey().Compressed())
	pw, err := sdkwallet.NewProtoWallet(sdkwallet.ProtoWalletArgs{
		Type:       sdkwallet.ProtoWalletArgsTypePrivateKey,
		PrivateKey: priv,
	})
	if err != nil {
		t.Fatal(err)
	}
	wal := &bwallet.Embedded{ProtoWallet: pw}
	tracker := &mapChainTracker{roots: make(map[uint32]chainhash.Hash)}

	var height uint32 = 200
	mineTx := func(tx *transaction.Transaction) (*transaction.MerklePath, uint32) {
		height++
		txid := tx.TxID()
		mp := transaction.NewMerklePath(height, [][]*transaction.PathElement{{
			{Offset: 0, Hash: txid, Txid: &[]bool{true}[0]},
		}})
		tx.MerklePath = mp
		root, rErr := mp.ComputeRoot(txid)
		if rErr != nil {
			t.Fatalf("ComputeRoot: %v", rErr)
		}
		tracker.roots[height] = *root
		return mp, height
	}

	var published [][]byte
	prod, err := NewBfingerProducer(BfingerProducerConfig{
		IdentityPubHex: pubHex,
		Wallet:         wal,
		FundTree: func(_ context.Context, fundLock *script.Script, count int) (*transaction.Transaction, *transaction.MerklePath, uint32, error) {
			tx := transaction.NewTransaction()
			var genesisHash chainhash.Hash
			genesisHash[0] = byte(height + 1)
			tx.AddInput(&transaction.TransactionInput{
				SourceTXID:       &genesisHash,
				SourceTxOutIndex: 0,
				SequenceNumber:   transaction.MaxTxInSequenceNum,
				UnlockingScript:  &script.Script{script.OpTRUE},
			})
			for _, out := range BuildCarrierTreeOutputs(fundLock, count, DefaultBfingerFundSats) {
				tx.AddOutput(out)
			}
			mp, h := mineTx(tx)
			return tx, mp, h, nil
		},
		SettleToken: func(_ context.Context, tx *transaction.Transaction) (*transaction.MerklePath, uint32, error) {
			mp, h := mineTx(tx)
			return mp, h, nil
		},
		VerifyRoot: func(ctx context.Context, root *chainhash.Hash, h uint32) bool {
			ok, _ := tracker.IsValidRootForHeight(ctx, root, h)
			return ok
		},
		PublishTopic: func(_ context.Context, _ string, rawBEEF []byte) error {
			published = append(published, append([]byte(nil), rawBEEF...))
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewBfingerProducer: %v", err)
	}

	if _, err := prod.PublishProfile(ctx, map[string]string{
		"handle":     "alice@nektar.run",
		"messagebox": "nektar",
	}); err != nil {
		t.Fatalf("PublishProfile: %v", err)
	}
	if len(published) < 2 {
		t.Fatalf("expected >= 2 published BEEFs (carrier + state token), got %d", len(published))
	}

	// 1. Genuine SPV-proven bfinger profile MUST verify cleanly against witnessed ChainTracker!
	ver, err := VerifyBfingerLookupOutputsWithTracker(ctx, pubHex, published, tracker)
	if err != nil {
		t.Fatalf("expected genuine bfinger profile to verify, got: %v", err)
	}
	if !ver.Mined || ver.Fields["handle"] != "alice@nektar.run" {
		t.Fatalf("unexpected verified profile: %+v", ver)
	}

	// 2. Forged state-token MerklePath (attacker submits fake height / unknown block root) MUST fail MinedCheck!
	emptyTracker := &mapChainTracker{roots: map[uint32]chainhash.Hash{}}
	if _, err := VerifyBfingerLookupOutputsWithTracker(ctx, pubHex, published, emptyTracker); err == nil {
		t.Fatal("expected forged/unproven bfinger state token MerklePath to fail SPV MinedCheck")
	}

	// 3. Even if the state token root is valid, a carrier whose funding parent is NOT mined in tracker MUST fail VerifyCarrier!
	tokenOnlyTracker := &mapChainTracker{roots: make(map[uint32]chainhash.Hash)}
	for _, raw := range published {
		_, tx, _, pErr := guard.ParseBEEF(raw, guard.DefaultBound)
		if pErr == nil && tx != nil && tx.MerklePath != nil {
			// Keep ONLY the `bf\x01` state token's block root, stripping the carrier's funding parent block root!
			for _, out := range tx.Outputs {
				if out != nil && out.LockingScript != nil {
					if _, tErr := DecodeBfingerTokenScript(out.LockingScript, priv.PubKey()); tErr == nil {
						if root, rErr := tx.MerklePath.ComputeRoot(tx.TxID()); rErr == nil {
							tokenOnlyTracker.roots[tx.MerklePath.BlockHeight] = *root
						}
						break
					}
				}
			}
		}
	}
	if _, err := VerifyBfingerLookupOutputsWithTracker(ctx, pubHex, published, tokenOnlyTracker); err == nil {
		t.Fatal("expected carrier with unproven funding parent to be rejected by VerifyCarrier")
	}
}
