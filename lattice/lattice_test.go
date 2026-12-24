package lattice

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"testing"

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

// TestCLKANoUpwardOrLateralTraversal proves mathematically and empirically that:
//  1. A principal holding Clearance(MaxLevel=3, Domain="compliance") can decrypt Levels 0..3
//     in "compliance" AND dominated child domain "general" via the public Manifest edge token.
//  2. That SAME principal CANNOT decrypt Level 4 in "compliance" (zero upward traversal — even if
//     it bypasses checks and tries to use its raw LevelKey directly!).
//  3. That SAME principal CANNOT decrypt Level 0 in sibling domain "legal" or parent domain "executive".
//  4. Rotating epoch achieves full forward secrecy against old Clearance bundles.
//  5. ECDH-sealed Clearance provisioning round-trips cleanly and rejects wrong recipient keys.
func TestCLKANoUpwardOrLateralTraversal(t *testing.T) {
	ctx := context.Background()
	mgr := NewManager(testRootProvider("wallet-master-seed"))

	// Domain privilege DAG: executive >= compliance >= general, executive >= legal.
	if err := mgr.SetDomainHierarchy("vault", []DomainEdge{
		{Parent: "executive", Child: "compliance"},
		{Parent: "compliance", Child: "general"},
		{Parent: "executive", Child: "legal"},
	}); err != nil {
		t.Fatalf("SetDomainHierarchy: %v", err)
	}

	// Cycle MUST be rejected!
	if err := mgr.SetDomainHierarchy("vault", []DomainEdge{
		{Parent: "a", Child: "b"},
		{Parent: "b", Child: "a"},
	}); !errors.Is(err, ErrDomainCycle) {
		t.Fatalf("expected ErrDomainCycle, got %v", err)
	}

	// Seal fragments across levels 0, 3, 4 and domains general, compliance, legal, executive.
	seal := func(level int, domain, msg string) *SealedEnvelope {
		var cid [32]byte
		copy(cid[:], core.SHA256([]byte(msg)))
		env, k, err := mgr.SealFragment(ctx, "vault", level, domain, cid, []byte(msg))
		if err != nil {
			t.Fatalf("SealFragment(%d,%s): %v", level, domain, err)
		}
		core.Zero32Array(&k)
		return env
	}
	envL0General := seal(0, "general", "level-0-general-secret")
	envL3Compliance := seal(3, "compliance", "level-3-compliance-secret")
	envL4Compliance := seal(4, "compliance", "level-4-top-secret")
	envL0Legal := seal(0, "legal", "level-0-legal-secret")
	envL0Executive := seal(0, "executive", "level-0-executive-secret")

	// Provision clearance for (MaxLevel=3, Domain="compliance").
	clr, manifest, err := mgr.ProvisionClearance(ctx, "vault", 3, []string{"compliance"})
	if err != nil {
		t.Fatalf("ProvisionClearance: %v", err)
	}

	// 1. Downward level (3 -> 0) AND downward domain (compliance -> general) MUST succeed offline!
	pt, err := OpenWithClearance(envL0General, clr, manifest)
	if err != nil || string(pt) != "level-0-general-secret" {
		t.Fatalf("expected downward decrypt of L0/general: pt=%q err=%v", pt, err)
	}
	pt3, err := OpenWithClearance(envL3Compliance, clr, manifest)
	if err != nil || string(pt3) != "level-3-compliance-secret" {
		t.Fatalf("expected exact-tier decrypt of L3/compliance: pt=%q err=%v", pt3, err)
	}

	// 2. Upward level (3 -> 4) MUST fail both at policy boundary AND cryptographically!
	if _, err := OpenWithClearance(envL4Compliance, clr, manifest); !errors.Is(err, ErrUpwardTraversal) {
		t.Fatalf("expected ErrUpwardTraversal on L4, got %v", err)
	}
	// Adversarial bypass: even if attacker lies about clr.MaxLevel=4 while holding K_3,
	// AES/BRC-369 unwrap + KeyCommitment check MUST fail cryptographically!
	forgedClr := *clr
	forgedClr.MaxLevel = 4
	if _, err := OpenWithClearance(envL4Compliance, &forgedClr, manifest); err == nil {
		t.Fatal("CRITICAL: forged MaxLevel=4 with K_3 decrypted Level 4 fragment!")
	}

	// 3. Lateral sibling ("legal") and upward parent ("executive") MUST fail cryptographically!
	if _, err := OpenWithClearance(envL0Legal, clr, manifest); !errors.Is(err, ErrDomainAccess) {
		t.Fatalf("expected ErrDomainAccess for sibling domain legal, got %v", err)
	}
	if _, err := OpenWithClearance(envL0Executive, clr, manifest); !errors.Is(err, ErrDomainAccess) {
		t.Fatalf("expected ErrDomainAccess for parent domain executive, got %v", err)
	}

	// Executive clearance (MaxLevel=10, Domain="executive") reaches BOTH legal AND general transitively!
	execClr, execMan, err := mgr.ProvisionClearance(ctx, "vault", 10, []string{"executive"})
	if err != nil {
		t.Fatalf("ProvisionClearance(executive): %v", err)
	}
	for name, env := range map[string]*SealedEnvelope{
		"L0/general":    envL0General,
		"L3/compliance": envL3Compliance,
		"L4/compliance": envL4Compliance,
		"L0/legal":      envL0Legal,
		"L0/executive":  envL0Executive,
	} {
		if _, err := OpenWithClearance(env, execClr, execMan); err != nil {
			t.Fatalf("executive clearance failed to open %s: %v", name, err)
		}
	}

	// 4. Epoch rotation achieves forward secrecy: old clearance CANNOT open epoch 2 fragments!
	ep2, err := mgr.RotateEpoch("vault")
	if err != nil || ep2 != 2 {
		t.Fatalf("RotateEpoch: ep=%d err=%v", ep2, err)
	}
	envEp2 := seal(0, "general", "post-rotation-secret")
	if _, err := OpenWithClearance(envEp2, clr, manifest); !errors.Is(err, ErrEpochMismatch) {
		t.Fatalf("expected ErrEpochMismatch after rotation, got %v", err)
	}
	// Even forging Epoch=2 on old K_3 MUST fail cryptographically!
	forgedEp := *clr
	forgedEp.Epoch = 2
	manEp2, _ := mgr.BuildManifest(ctx, "vault", 2)
	if _, err := OpenWithClearance(envEp2, &forgedEp, manEp2); err == nil {
		t.Fatal("CRITICAL: epoch-1 key decrypted epoch-2 fragment!")
	}

	// 5. LightBSV BRC-169 + BRC-78 boxrec-sealed clearance provisioning to agent wallet!
	issuerKey, _ := ec.NewPrivateKey()
	agentKey, _ := ec.NewPrivateKey()
	otherKey, _ := ec.NewPrivateKey()
	issuerPW, _ := sdkwallet.NewProtoWallet(sdkwallet.ProtoWalletArgs{Type: sdkwallet.ProtoWalletArgsTypePrivateKey, PrivateKey: issuerKey})
	agentPW, _ := sdkwallet.NewProtoWallet(sdkwallet.ProtoWalletArgs{Type: sdkwallet.ProtoWalletArgsTypePrivateKey, PrivateKey: agentKey})
	otherPW, _ := sdkwallet.NewProtoWallet(sdkwallet.ProtoWalletArgs{Type: sdkwallet.ProtoWalletArgsTypePrivateKey, PrivateKey: otherKey})
	issuerW := &bwallet.Embedded{ProtoWallet: issuerPW}
	agentW := &bwallet.Embedded{ProtoWallet: agentPW}
	otherW := &bwallet.Embedded{ProtoWallet: otherPW}
	issuerPub := hex.EncodeToString(issuerKey.PubKey().Compressed())
	agentPub := hex.EncodeToString(agentKey.PubKey().Compressed())
	otherPub := hex.EncodeToString(otherKey.PubKey().Compressed())

	sealedClr, err := SealClearanceForRecipient(ctx, issuerW, issuerPub, agentPub, clr)
	if err != nil {
		t.Fatalf("SealClearanceForRecipient: %v", err)
	}
	openedClr, err := OpenSealedClearance(ctx, agentW, issuerPub, agentPub, "vault", 1, sealedClr)
	if err != nil || openedClr.LevelKeyHex != clr.LevelKeyHex {
		t.Fatalf("OpenSealedClearance mismatch: %+v err=%v", openedClr, err)
	}
	if _, err := OpenSealedClearance(ctx, otherW, issuerPub, otherPub, "vault", 1, sealedClr); err == nil {
		t.Fatal("wrong recipient key opened BRC-169/BRC-78 sealed clearance!")
	}
	ptCheck, err := OpenWithClearance(envL0General, openedClr, manifest)
	if err != nil || !bytes.Equal(ptCheck, []byte("level-0-general-secret")) {
		t.Fatalf("opened clearance decrypt failed: %q err=%v", ptCheck, err)
	}

	// 6. Manifest integrity verification in OpenWithClearance: tampering Manifest MUST fail with ErrManifestTampered!
	tamperedMan := *manifest
	tamperedMan.Domains = append([]string(nil), manifest.Domains...)
	tamperedMan.Domains = append(tamperedMan.Domains, "injected-domain")
	if _, err := OpenWithClearance(envL3Compliance, clr, &tamperedMan); !errors.Is(err, ErrManifestTampered) {
		t.Fatalf("expected ErrManifestTampered on mutated manifest domains, got %v", err)
	}
	rehashedTampered := tamperedMan
	rehashedTampered.ManifestHash, _ = ComputeManifestHash(rehashedTampered)
	if _, err := OpenWithClearance(envL3Compliance, clr, &rehashedTampered); !errors.Is(err, ErrManifestTampered) {
		t.Fatalf("expected ErrManifestTampered when manifest mismatches clr.ManifestHash, got %v", err)
	}

	// 7. PolicyHash cryptographic binding + OpenFragmentForPrincipalDomains domain isolation!
	var polCID [32]byte
	copy(polCID[:], core.SHA256([]byte("policy-bound-secret")))
	polHash := hex.EncodeToString(core.SHA256([]byte("permit(principal, action, resource);")))
	envPol, polK, err := mgr.SealFragmentWithPolicy(ctx, "vault", 2, "general", polHash, polCID, []byte("policy-bound-secret"))
	if err != nil {
		t.Fatalf("SealFragmentWithPolicy: %v", err)
	}
	core.Zero32Array(&polK)
	gotPolPt, err := mgr.OpenFragmentForPrincipalDomains(ctx, envPol, 3, []string{"compliance"})
	if err != nil || string(gotPolPt) != "policy-bound-secret" {
		t.Fatalf("OpenFragmentForPrincipalDomains downward failed: pt=%q err=%v", gotPolPt, err)
	}
	if _, err := mgr.OpenFragmentForPrincipalDomains(ctx, envPol, 3, []string{"legal"}); !errors.Is(err, ErrDomainAccess) {
		t.Fatalf("expected ErrDomainAccess from non-dominating sibling domain legal, got %v", err)
	}
	tamperedPolEnv := *envPol
	tamperedPolEnv.PolicyHash = hex.EncodeToString(core.SHA256([]byte("forbid(principal, action, resource);")))
	if _, err := mgr.OpenFragmentForPrincipalDomains(ctx, &tamperedPolEnv, 3, []string{"compliance"}); err == nil {
		t.Fatal("CRITICAL: tampered PolicyHash decrypted policy-bound CLKA fragment!")
	}

	// 8. Strict §7 Tier Compartmentalization: holding ONLY Tier 3 key yields ZERO insight into Tier 2 or Tier 0!
	envTier0 := seal(0, "compliance", "tier-0-compartment-secret")
	envTier2 := seal(2, "compliance", "tier-2-compartment-secret")
	envTier3 := seal(3, "compliance", "tier-3-compartment-secret")
	strictClr3, strictMan, err := mgr.ProvisionStrictTierClearance(ctx, "vault", []int{3}, []string{"compliance"})
	if err != nil {
		t.Fatalf("ProvisionStrictTierClearance: %v", err)
	}
	if ptT3, oErr := OpenWithClearance(envTier3, strictClr3, strictMan); oErr != nil || string(ptT3) != "tier-3-compartment-secret" {
		t.Fatalf("expected strict tier-3 clearance to open tier 3: pt=%q err=%v", ptT3, oErr)
	}
	if _, oErr := OpenWithClearance(envTier2, strictClr3, strictMan); !errors.Is(oErr, ErrTierCompartmentDenied) {
		t.Fatalf("expected ErrTierCompartmentDenied for unprovisioned tier 2, got %v", oErr)
	}
	// Adversarial key substitution: copying K_tier^(3) into TierKeys[2] and TierKeys[0] MUST fail cryptographically!
	stuffedClr := *strictClr3
	stuffedClr.TierKeys = map[string]string{
		"0": strictClr3.TierKeys["3"],
		"2": strictClr3.TierKeys["3"],
		"3": strictClr3.TierKeys["3"],
	}
	if _, oErr := OpenWithClearance(envTier2, &stuffedClr, strictMan); oErr == nil {
		t.Fatal("CRITICAL: Tier 3 key decrypted Tier 2 envelope — §7 strict compartmentalization violated!")
	}
	if _, oErr := OpenWithClearance(envTier0, &stuffedClr, strictMan); oErr == nil {
		t.Fatal("CRITICAL: Tier 3 key decrypted Tier 0 envelope — §7 strict compartmentalization violated!")
	}
}

func TestTwoPartyECDHContextBindingAnd101DisjointLevels(t *testing.T) {
	ctx := context.Background()
	userKey, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatalf("user key: %v", err)
	}
	agentKey, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatalf("agent key: %v", err)
	}
	userPW, err := sdkwallet.NewProtoWallet(sdkwallet.ProtoWalletArgs{Type: sdkwallet.ProtoWalletArgsTypePrivateKey, PrivateKey: userKey})
	if err != nil {
		t.Fatalf("user ProtoWallet: %v", err)
	}
	agentPW, err := sdkwallet.NewProtoWallet(sdkwallet.ProtoWalletArgs{Type: sdkwallet.ProtoWalletArgsTypePrivateKey, PrivateKey: agentKey})
	if err != nil {
		t.Fatalf("agent ProtoWallet: %v", err)
	}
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
				KeyID:        shard + ":1",
				Counterparty: sdkwallet.Counterparty{Type: sdkwallet.CounterpartyTypeOther, Counterparty: pub},
				Data:         core.Concat([]byte("nektar:lattice:ecdh-root"), core.Field([]byte(shard)), core.U64LE(epoch)),
			}, "nektar.local")
			if hErr != nil {
				return out, hErr
			}
			copy(out[:], res.HMAC[:])
			return out, nil
		}
	}

	// 1. Symmetric BRC-42 Two-Party ECDH: K_{A,U} == K_{U,A}!
	agentMgr := NewManager(testRootProvider("fallback-a"))
	agentMgr.AttachTwoPartyECDH(mkCPRoot(agentW), nil)
	if err := agentMgr.SetCounterpartyPub("vault", userPubHex); err != nil {
		t.Fatalf("SetCounterpartyPub(agent->user): %v", err)
	}

	userMgr := NewManager(testRootProvider("fallback-u"))
	userMgr.AttachTwoPartyECDH(mkCPRoot(userW), nil)
	if err := userMgr.SetCounterpartyPub("vault", agentPubHex); err != nil {
		t.Fatalf("SetCounterpartyPub(user->agent): %v", err)
	}

	var cid [32]byte
	copy(cid[:], core.SHA256([]byte("ecdh-two-party-payload")))
	sctx := SealContext{
		PolicyHash: hex.EncodeToString(core.SHA256([]byte("joint-policy-v1"))),
		Timestamp:  1765000000,
		ContextTag: "fragment:finance",
		RefRoot:    hex.EncodeToString(core.SHA256([]byte("prev-anchor-root"))),
	}
	env, ck, err := agentMgr.SealFragmentWithContext(ctx, "vault", 17, "finance", sctx, cid, []byte("secret-two-party-ecdh"))
	core.Zero32Array(&ck)
	if err != nil {
		t.Fatalf("SealFragmentWithContext: %v", err)
	}
	if env.Scheme != SchemeCLKA || env.CounterpartyPub != userPubHex {
		t.Fatalf("expected SchemeCLKA with CounterpartyPub=%s, got %+v", userPubHex, env)
	}

	// User opens envelope by swapping CounterpartyPub perspective to agentPubHex (K_{U,A} == K_{A,U}) — Wait:
	// because CounterpartyPub is also bound in HKDF CBOR slot 8, User provisions Clearance on userMgr (same K_{U,A}!)
	// and opens env directly via OpenWithClearance!
	userClr, userMan, err := userMgr.ProvisionStrictTierClearance(ctx, "vault", []int{17}, []string{"finance"})
	if err != nil {
		t.Fatalf("userMgr.ProvisionStrictTierClearance: %v", err)
	}
	opened, err := OpenWithClearance(env, userClr, userMan)
	if err != nil || string(opened) != "secret-two-party-ecdh" {
		t.Fatalf("symmetric Two-Party ECDH open failed: opened=%q err=%v", opened, err)
	}

	// 2. Tampering ANY element of (t_i, psi_i, rho_i, pi_i) MUST fail closed!
	for name, mutate := range map[string]func(*SealedEnvelope){
		"timestamp":  func(e *SealedEnvelope) { e.Timestamp++ },
		"contextTag": func(e *SealedEnvelope) { e.ContextTag = "fragment:hr" },
		"refRoot":    func(e *SealedEnvelope) { e.RefRoot = hex.EncodeToString(core.SHA256([]byte("wrong-root"))) },
		"policyHash": func(e *SealedEnvelope) { e.PolicyHash = hex.EncodeToString(core.SHA256([]byte("wrong-pol"))) },
	} {
		bad := *env
		mutate(&bad)
		if _, bErr := OpenWithClearance(&bad, userClr, userMan); bErr == nil {
			t.Fatalf("tampered %s unexpectedly decrypted!", name)
		}
	}

	// 3. Exact [0..100] level disjointness (no 6-bucket collapse: 15 != 16 != 19)!
	var root32 [32]byte
	copy(root32[:], core.SHA256([]byte("disjoint-101-root")))
	seen := make(map[[32]byte]int, MaxLevel+1)
	for lvl := 0; lvl <= MaxLevel; lvl++ {
		tk, dErr := DeriveDisjointTierKey(root32, lvl, "vault", 1)
		if dErr != nil {
			t.Fatalf("DeriveDisjointTierKey(%d): %v", lvl, dErr)
		}
		if prev, dup := seen[tk]; dup {
			t.Fatalf("tier key collision between level %d and level %d", prev, lvl)
		}
		seen[tk] = lvl
	}
}
