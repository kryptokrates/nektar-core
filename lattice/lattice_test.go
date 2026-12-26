package lattice

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"math"
	"testing"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/bwallet"

	"github.com/kryptokrates/nektar-core/core"
)

func testRootProvider(seed string) RootProvider {
	return func(_ context.Context, shard string, epoch uint64) ([32]byte, error) {
		var out [32]byte
		h := core.DSHA256(core.Concat([]byte(seed), core.Field([]byte(shard)), core.U64LE(epoch)))
		copy(out[:], h)
		return out, nil
	}
}

func testKeyRingSigner(priv *ec.PrivateKey) func([]byte) (string, string, error) {
	pubHex := hex.EncodeToString(priv.PubKey().Compressed())
	return func(digest32 []byte) (string, string, error) {
		sig, err := priv.Sign(digest32)
		if err != nil {
			return "", "", err
		}
		return hex.EncodeToString(sig.Serialize()), pubHex, nil
	}
}

func TestGGMKeyRingNoUpwardOrLateralTraversal(t *testing.T) {
	ctx := context.Background()
	mgr := NewManager(testRootProvider("wallet-master-seed"))
	issuerKey, _ := ec.NewPrivateKey()
	agentKey, _ := ec.NewPrivateKey()
	otherKey, _ := ec.NewPrivateKey()
	agentPub := hex.EncodeToString(agentKey.PubKey().Compressed())
	otherPub := hex.EncodeToString(otherKey.PubKey().Compressed())

	if err := mgr.SetDomainHierarchy("vault", []DomainEdge{
		{Parent: "executive", Child: "compliance"},
		{Parent: "compliance", Child: "general"},
		{Parent: "executive", Child: "legal"},
	}); err != nil {
		t.Fatalf("SetDomainHierarchy: %v", err)
	}
	if err := mgr.SetDomainHierarchy("vault", []DomainEdge{
		{Parent: "a", Child: "b"},
		{Parent: "b", Child: "a"},
	}); !errors.Is(err, ErrDomainCycle) {
		t.Fatalf("expected ErrDomainCycle, got %v", err)
	}

	seal := func(level int, domain, msg string) *SealedEnvelope {
		var cid [32]byte
		copy(cid[:], core.SHA256([]byte(msg)))
		env, k, err := mgr.SealFragmentGGM(ctx, GGMSealInput{
			Shard: "vault", Level: level, Domain: domain, ContentID: cid, Plaintext: []byte(msg),
		})
		if err != nil {
			t.Fatalf("SealFragmentGGM(%d,%s): %v", level, domain, err)
		}
		core.Zero32Array(&k)
		if env.Scheme != SchemeGGM {
			t.Fatalf("expected SchemeGGM, got %q", env.Scheme)
		}
		return env
	}
	envL0General := seal(0, "general", "level-0-general-secret")
	envL3Compliance := seal(3, "compliance", "level-3-compliance-secret")
	envL4Compliance := seal(4, "compliance", "level-4-top-secret")
	envL0Legal := seal(0, "legal", "level-0-legal-secret")
	envL0Executive := seal(0, "executive", "level-0-executive-secret")

	manEp1, err := mgr.BuildManifestGGM(ctx, "vault", 1)
	if err != nil {
		t.Fatalf("BuildManifestGGM: %v", err)
	}
	manifests := map[string]*Manifest{ManifestEpochKey("vault", 1): manEp1}

	kr, err := mgr.IssueKeyRing(ctx, KeyRingRequest{
		PrincipalPubHex: agentPub,
		IssuedAt:        time.Now().Unix(),
		ExpiresAt:       time.Now().Add(time.Hour).Unix(),
		Grants: []KeyRingGrantRequest{{
			Shard: "vault", MinEpoch: 1, MaxEpoch: 1,
			AllowedTiers: []int{0, 1, 2, 3}, AllowedDomains: []string{"compliance"},
		}},
	}, testKeyRingSigner(issuerKey))
	if err != nil {
		t.Fatalf("IssueKeyRing: %v", err)
	}

	if pt, ok, err := OpenWithKeyRing(envL0General, kr, manifests); err != nil || !ok || string(pt) != "level-0-general-secret" {
		t.Fatalf("expected downward decrypt of L0/general: ok=%v pt=%q err=%v", ok, pt, err)
	}
	if pt3, ok, err := OpenWithKeyRing(envL3Compliance, kr, manifests); err != nil || !ok || string(pt3) != "level-3-compliance-secret" {
		t.Fatalf("expected exact-tier decrypt of L3/compliance: ok=%v pt=%q err=%v", ok, pt3, err)
	}
	if _, ok, err := OpenWithKeyRing(envL4Compliance, kr, manifests); err != nil || ok {
		t.Fatalf("expected L4 denied: ok=%v err=%v", ok, err)
	}
	if _, ok, err := OpenWithKeyRing(envL0Legal, kr, manifests); err != nil || ok {
		t.Fatalf("expected sibling legal denied: ok=%v err=%v", ok, err)
	}
	if _, ok, err := OpenWithKeyRing(envL0Executive, kr, manifests); err != nil || ok {
		t.Fatalf("expected parent executive denied: ok=%v err=%v", ok, err)
	}

	// Mutating grant CounterpartyPub without re-signing must fail parity check.
	tamperedCP := *kr
	tamperedCP.Grants = append([]ClearanceGrant(nil), kr.Grants...)
	tamperedCP.Grants[0].CounterpartyPub = otherPub
	if _, _, err := OpenWithKeyRing(envL3Compliance, &tamperedCP, manifests); err == nil {
		t.Fatal("expected tampered grant CounterpartyPub to fail closed")
	}

	// Epoch rotation gives forward secrecy.
	ep2, err := mgr.RotateEpoch("vault")
	if err != nil || ep2 != 2 {
		t.Fatalf("RotateEpoch: ep=%d err=%v", ep2, err)
	}
	envEp2 := seal(0, "general", "post-rotation-secret")
	if _, ok, err := OpenWithKeyRing(envEp2, kr, manifests); err != nil || ok {
		t.Fatalf("expected epoch-1 KeyRing unable to decrypt epoch-2: ok=%v err=%v", ok, err)
	}

	// Owner decrypt of both epoch-1 and epoch-2 envelopes via memoized GGM leaves.
	if ptOwner, oErr := mgr.OpenFragmentGGMForOwner(ctx, envEp2); oErr != nil || !bytes.Equal(ptOwner, []byte("post-rotation-secret")) {
		t.Fatalf("OpenFragmentGGMForOwner epoch 2 failed: pt=%q err=%v", ptOwner, oErr)
	}

	// Tampered manifest must fail with ErrManifestTampered.
	tamperedMan := *manEp1
	tamperedMan.Domains = append(append([]string(nil), manEp1.Domains...), "injected")
	if _, _, err := OpenWithKeyRing(envL0General, kr, map[string]*Manifest{ManifestEpochKey("vault", 1): &tamperedMan}); !errors.Is(err, ErrManifestTampered) {
		t.Fatalf("expected ErrManifestTampered, got %v", err)
	}

	// Strict Vault Access Level export prohibition.
	if _, err := mgr.IssueKeyRing(ctx, KeyRingRequest{
		PrincipalPubHex: agentPub,
		IssuedAt:        time.Now().Unix(),
		Grants: []KeyRingGrantRequest{{
			Shard: "vault", MinEpoch: 1, MaxEpoch: 1,
			AllowedTiers: []int{80}, AllowedDomains: []string{"general"},
		}},
	}, testKeyRingSigner(issuerKey)); err == nil {
		t.Fatal("expected Vault Access Level tier 80 export refusal")
	}
}

func TestTwoPartyECDHContextBindingAndDisjointGGMLevels(t *testing.T) {
	ctx := context.Background()
	userKey, _ := ec.NewPrivateKey()
	agentKey, _ := ec.NewPrivateKey()
	userPW, _ := sdkwallet.NewProtoWallet(sdkwallet.ProtoWalletArgs{Type: sdkwallet.ProtoWalletArgsTypePrivateKey, PrivateKey: userKey})
	agentPW, _ := sdkwallet.NewProtoWallet(sdkwallet.ProtoWalletArgs{Type: sdkwallet.ProtoWalletArgsTypePrivateKey, PrivateKey: agentKey})
	userW := &bwallet.Embedded{ProtoWallet: userPW}
	agentW := &bwallet.Embedded{ProtoWallet: agentPW}
	userPubHex := hex.EncodeToString(userKey.PubKey().Compressed())
	agentPubHex := hex.EncodeToString(agentKey.PubKey().Compressed())

	mkCPRoot := func(w sdkwallet.Interface) CounterpartyRootProvider {
		return func(ctx context.Context, shard string, epoch uint64, cpPubHex string) ([32]byte, error) {
			var out [32]byte
			pub, _, pErr := core.ParseStrictCompressedPubKey(cpPubHex)
			if pErr != nil {
				return out, pErr
			}
			res, hErr := w.CreateHMAC(ctx, sdkwallet.CreateHMACArgs{
				ProtocolID:   sdkwallet.Protocol{SecurityLevel: sdkwallet.SecurityLevelEveryApp, Protocol: "nektar lattice"},
				KeyID:        shard + ":ggm-master",
				Counterparty: sdkwallet.Counterparty{Type: sdkwallet.CounterpartyTypeOther, Counterparty: pub},
				Data:         core.Concat([]byte("nektar:ggm:shard-master"), core.Field([]byte(shard)), core.U64LE(epoch)),
			}, "nektar.local")
			if hErr != nil {
				return out, hErr
			}
			copy(out[:], res.HMAC[:])
			return out, nil
		}
	}

	agentMgr := NewManager(testRootProvider("fallback-a"))
	agentMgr.AttachTwoPartyECDH(mkCPRoot(agentW), nil)
	_ = agentMgr.SetCounterpartyPub("vault", userPubHex)

	userMgr := NewManager(testRootProvider("fallback-u"))
	userMgr.AttachTwoPartyECDH(mkCPRoot(userW), nil)
	_ = userMgr.SetCounterpartyPub("vault", agentPubHex)

	var cid [32]byte
	copy(cid[:], core.SHA256([]byte("ecdh-two-party-payload")))
	sctx := SealContext{
		PolicyHash: hex.EncodeToString(core.SHA256([]byte("joint-policy"))),
		Timestamp:  1765000000,
		ContextTag: "fragment:finance",
		RefRoot:    hex.EncodeToString(core.SHA256([]byte("prev-anchor-root"))),
	}
	env, ck, err := agentMgr.SealFragmentGGM(ctx, GGMSealInput{
		Shard: "vault", Level: 17, Domain: "finance", SealContext: sctx, ContentID: cid, Plaintext: []byte("secret-two-party-ecdh"),
	})
	core.Zero32Array(&ck)
	if err != nil {
		t.Fatalf("SealFragmentGGM: %v", err)
	}
	if env.Scheme != SchemeGGM || env.CounterpartyPub != userPubHex {
		t.Fatalf("expected SchemeGGM with CounterpartyPub=%s, got %+v", userPubHex, env)
	}

	userKR, err := userMgr.IssueKeyRing(ctx, KeyRingRequest{
		PrincipalPubHex: agentPubHex,
		IssuedAt:        time.Now().Unix(),
		ExpiresAt:       time.Now().Add(time.Hour).Unix(),
		Grants: []KeyRingGrantRequest{{
			Shard: "vault", MinEpoch: 1, MaxEpoch: 1,
			AllowedTiers: []int{17}, AllowedDomains: []string{"finance"},
		}},
	}, testKeyRingSigner(userKey))
	if err != nil {
		t.Fatalf("IssueKeyRing: %v", err)
	}
	// Replace grant CounterpartyPub with env.CounterpartyPub? No: userMgr derives same K_{U,A}==K_{A,U}!
	opened, ok, err := OpenWithKeyRing(env, userKR, nil)
	if err != nil || !ok || string(opened) != "secret-two-party-ecdh" {
		t.Fatalf("symmetric Two-Party ECDH open failed: ok=%v opened=%q err=%v", ok, opened, err)
	}
	for name, mutate := range map[string]func(*SealedEnvelope){
		"timestamp":  func(e *SealedEnvelope) { e.Timestamp++ },
		"contextTag": func(e *SealedEnvelope) { e.ContextTag = "fragment:hr" },
		"refRoot":    func(e *SealedEnvelope) { e.RefRoot = hex.EncodeToString(core.SHA256([]byte("wrong-root"))) },
		"policyHash": func(e *SealedEnvelope) { e.PolicyHash = hex.EncodeToString(core.SHA256([]byte("wrong-pol"))) },
	} {
		bad := *env
		mutate(&bad)
		if _, ok, _ := OpenWithKeyRing(&bad, userKR, nil); ok {
			t.Fatalf("tampered %s unexpectedly decrypted!", name)
		}
		bad.CounterpartyPub = userKR.Grants[0].CounterpartyPub
		if _, ok, bErr := OpenWithKeyRing(&bad, userKR, nil); ok || bErr == nil {
			t.Fatalf("tampered %s did not fail closed with error under matching CounterpartyPub: ok=%v err=%v", name, ok, bErr)
		}
	}

	var root32 [32]byte
	copy(root32[:], core.SHA256([]byte("disjoint-101-root")))
	seen := make(map[[32]byte]int, MaxLevel+1)
	for lvl := 0; lvl <= MaxLevel; lvl++ {
		tk, dErr := DeriveGGMShardTierMaster(root32, "vault", lvl)
		if dErr != nil {
			t.Fatalf("DeriveGGMShardTierMaster(%d): %v", lvl, dErr)
		}
		if prev, dup := seen[tk]; dup {
			t.Fatalf("tier key collision between level %d and level %d", prev, lvl)
		}
		seen[tk] = lvl
	}
}

func FuzzGGMCoverBounds(f *testing.F) {
	f.Add(uint64(1), uint64(5))
	f.Add(uint64(0), uint64(0))
	f.Add(uint64(math.MaxUint64-3), uint64(math.MaxUint64))
	var master [32]byte
	copy(master[:], core.SHA256([]byte("ggm-fuzz-master")))
	f.Fuzz(func(t *testing.T, a, b uint64) {
		lo, hi := min(a, b), max(a, b)
		if hi-lo > 10000 {
			hi = lo + (hi-lo)%10000
		}
		cov, err := CoverGGMEpochInterval(master, lo, hi)
		if err != nil {
			t.Fatalf("CoverGGMEpochInterval(%d,%d): %v", lo, hi, err)
		}
		if err := verifyGGMCoverMatchesInterval(cov, lo, hi); err != nil {
			t.Fatalf("verifyGGMCoverMatchesInterval(%d,%d): %v", lo, hi, err)
		}
		for _, probe := range []uint64{lo, lo + (hi-lo)/2, hi} {
			got, ok, dErr := DeriveFromGGMCover(cov, "s", probe)
			want, wErr := DeriveGGMEpochKey(master, "s", probe)
			if dErr != nil || wErr != nil || !ok || got != want {
				t.Fatalf("covered epoch %d mismatch: ok=%v err=%v", probe, ok, dErr)
			}
		}
		if lo > 0 {
			if _, ok, _ := DeriveFromGGMCover(cov, "s", lo-1); ok {
				t.Fatalf("cover leaked epoch %d < lo %d", lo-1, lo)
			}
		}
		if hi < math.MaxUint64 {
			if _, ok, _ := DeriveFromGGMCover(cov, "s", hi+1); ok {
				t.Fatalf("cover leaked epoch %d > hi %d", hi+1, hi)
			}
		}
	})
}

func TestGGMMemoizedSealMatchesKeyRingAndScrubsOnRotate(t *testing.T) {
	ctx := context.Background()
	var rootCalls int
	mgr := NewManager(func(_ context.Context, shard string, epoch uint64) ([32]byte, error) {
		rootCalls++
		var out [32]byte
		h := core.DSHA256(core.Concat([]byte("memo-seed"), core.Field([]byte(shard)), core.U64LE(epoch)))
		copy(out[:], h)
		return out, nil
	})
	defer mgr.Close()

	issuerKey, _ := ec.NewPrivateKey()
	agentKey, _ := ec.NewPrivateKey()
	agentPub := hex.EncodeToString(agentKey.PubKey().Compressed())

	var cid [32]byte
	copy(cid[:], core.SHA256([]byte("frag-memo-1")))
	var firstEnv *SealedEnvelope
	for i := range 8 {
		env, ck, err := mgr.SealFragmentGGM(ctx, GGMSealInput{
			Shard: "memo", Level: 25, Domain: "general", ContentID: cid, Plaintext: []byte("memoized-fragment"),
		})
		core.Zero32Array(&ck)
		if err != nil {
			t.Fatalf("SealFragmentGGM iter %d: %v", i, err)
		}
		if i == 0 {
			firstEnv = env
		}
	}
	if rootCalls != 1 {
		t.Fatalf("expected active-epoch GGM leaf cache to invoke rootFn once across 8 seals, got %d", rootCalls)
	}
	if pt, err := mgr.OpenFragmentGGMForOwner(ctx, firstEnv); err != nil || string(pt) != "memoized-fragment" {
		t.Fatalf("OpenFragmentGGMForOwner cache hit failed: pt=%q err=%v", pt, err)
	}
	if rootCalls != 1 {
		t.Fatalf("expected OpenFragmentGGMForOwner to hit cached epoch keys, rootCalls=%d", rootCalls)
	}
	mac1, err := mgr.ComputeTierContentHMAC(ctx, "memo", 1, 25, []byte("memoized-fragment"))
	if err != nil || mac1 == "" || rootCalls != 1 {
		t.Fatalf("ComputeTierContentHMAC cache check: mac=%q rootCalls=%d err=%v", mac1, rootCalls, err)
	}

	kr, err := mgr.IssueKeyRing(ctx, KeyRingRequest{
		PrincipalPubHex: agentPub,
		IssuedAt:        time.Now().Unix(),
		Grants: []KeyRingGrantRequest{{
			Shard: "memo", MinEpoch: 1, MaxEpoch: 1, AllowedTiers: []int{25}, AllowedDomains: []string{"general"},
		}},
	}, testKeyRingSigner(issuerKey))
	if err != nil {
		t.Fatalf("IssueKeyRing: %v", err)
	}
	if pt, ok, err := OpenWithKeyRing(firstEnv, kr, nil); err != nil || !ok || string(pt) != "memoized-fragment" {
		t.Fatalf("OpenWithKeyRing mismatch against memoized seal: ok=%v pt=%q err=%v", ok, pt, err)
	}

	mgr.mu.RLock()
	var cachedPtr *[32]byte
	for _, ptr := range mgr.tierEpochKeys {
		cachedPtr = ptr
		break
	}
	mgr.mu.RUnlock()
	if cachedPtr == nil {
		t.Fatal("expected non-nil cached tier epoch key before RotateEpoch")
	}

	if _, err := mgr.RotateEpoch("memo"); err != nil {
		t.Fatalf("RotateEpoch: %v", err)
	}
	if *cachedPtr != ([32]byte{}) {
		t.Fatal("expected RotateEpoch to zero evicted epoch key array in place")
	}
	mgr.mu.RLock()
	remTier, remDom := len(mgr.tierEpochKeys), len(mgr.domEpochKeys)
	mgr.mu.RUnlock()
	if remTier != 0 || remDom != 0 {
		t.Fatalf("expected RotateEpoch to purge shard keys, got tier=%d dom=%d", remTier, remDom)
	}
}

func BenchmarkSealFragmentGGM(b *testing.B) {
	ctx := context.Background()
	mgr := NewManager(testRootProvider("bench-seed"))
	defer mgr.Close()
	var cid [32]byte
	copy(cid[:], core.SHA256([]byte("bench-payload")))
	payload := bytes.Repeat([]byte("nektar-fragment-payload-"), 16)
	// Warm active-epoch leaf cache once.
	if _, ck, err := mgr.SealFragmentGGM(ctx, GGMSealInput{
		Shard: "bench", Level: 25, Domain: "general", ContentID: cid, Plaintext: payload,
	}); err != nil {
		b.Fatal(err)
	} else {
		core.Zero32Array(&ck)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		_, ck, err := mgr.SealFragmentGGM(ctx, GGMSealInput{
			Shard: "bench", Level: 25, Domain: "general", ContentID: cid, Plaintext: payload,
		})
		if err != nil {
			b.Fatal(err)
		}
		core.Zero32Array(&ck)
	}
}
