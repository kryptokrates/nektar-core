package memengine

import (
	"context"
	"testing"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/bwallet"

	"github.com/kryptokrates/nektar-core/chain"
	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/krtransport"
	"github.com/kryptokrates/nektar-core/lattice"
)

func TestOpenSealedKeyRingWithWalletPinsExpectedSender(t *testing.T) {
	ctx := context.Background()
	mgr := lattice.NewManager(func(_ context.Context, shard string, epoch uint64) ([32]byte, error) {
		var out [32]byte
		copy(out[:], core.DSHA256(core.Concat([]byte("wire-seed"), core.Field([]byte(shard)), core.U64LE(epoch))))
		return out, nil
	})
	defer mgr.Close()

	mkWallet := func() (*ec.PrivateKey, sdkwallet.Interface, string) {
		priv, _ := ec.NewPrivateKey()
		pw, _ := sdkwallet.NewProtoWallet(sdkwallet.ProtoWalletArgs{Type: sdkwallet.ProtoWalletArgsTypePrivateKey, PrivateKey: priv})
		return priv, &bwallet.Embedded{ProtoWallet: pw}, core.ToHex(priv.PubKey().Compressed())
	}
	_, _, expectedIssuerPub := mkWallet()
	_, agentW, agentPub := mkWallet()
	rogueKey, rogueW, roguePub := mkWallet()

	rogueKR, err := mgr.IssueKeyRing(ctx, lattice.KeyRingRequest{
		PrincipalPubHex: agentPub,
		IssuedAt:        time.Now().Unix(),
		ExpiresAt:       time.Now().Add(time.Hour).Unix(),
		Grants: []lattice.KeyRingGrantRequest{{
			Shard: "vault", MinEpoch: 1, MaxEpoch: 1, AllowedTiers: []int{0}, AllowedDomains: []string{"general"},
		}},
	}, func(digest32 []byte) (string, string, error) {
		sig, sErr := rogueKey.Sign(digest32)
		if sErr != nil {
			return "", "", sErr
		}
		return core.ToHex(sig.Serialize()), roguePub, nil
	})
	if err != nil {
		t.Fatalf("IssueKeyRing: %v", err)
	}
	rogueWire, err := krtransport.SealKeyRingWireEnvelope(ctx, rogueW, roguePub, agentPub, "", rogueKR)
	if err != nil {
		t.Fatalf("SealKeyRingWireEnvelope: %v", err)
	}
	if _, err := OpenSealedKeyRingWithWallet(ctx, agentW, agentPub, expectedIssuerPub, rogueWire); err == nil {
		t.Fatal("F-05 regression: OpenSealedKeyRingWithWallet ignored expectedSenderPubHex when wire.SenderPubHex was set")
	}
}

func TestVerifyCarrierRootFailsClosedWithoutTrackerOutsideMemoryMode(t *testing.T) {
	ctx := context.Background()
	var dummyRoot chainhash.Hash
	dummyRoot[0] = 0x42

	var nilSvc *Service
	if nilSvc.verifyCarrierRoot(ctx, &dummyRoot, 100) {
		t.Fatal("nil Service must fail closed")
	}
	svcZeroPort := &Service{port: &chain.Port{}}
	if svcZeroPort.verifyCarrierRoot(ctx, &dummyRoot, 100) {
		t.Fatal("F-04 regression: verifyCarrierRoot returned true on zero-value Port when Tracker() == nil")
	}
	for _, netName := range []string{"main", "testnet", "regtest", ""} {
		if verifyCarrierRootForNetwork(ctx, netName, nil, &dummyRoot, 100) {
			t.Fatalf("F-04 regression: verifyCarrierRootForNetwork(%q, nil) returned true", netName)
		}
	}
	if !verifyCarrierRootForNetwork(ctx, "memory", nil, &dummyRoot, 100) {
		t.Fatal("expected in-memory unit-test network to permit trackerless root check")
	}
	if verifyCarrierRootForNetwork(ctx, "memory", nil, nil, 100) {
		t.Fatal("nil root hash must always fail closed")
	}
}
