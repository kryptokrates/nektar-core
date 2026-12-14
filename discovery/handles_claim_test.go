package discovery

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lightwebinc/bcommon/knownkeys"

	"github.com/kryptokrates/nektar-core/chain"
	"github.com/kryptokrates/nektar-core/hub"
)

func TestHandleClaimAndResolveEndToEnd(t *testing.T) {
	ctx := context.Background()
	shared := chain.NewSharedMemoryChain()
	hNode, err := hub.NewNode(hub.Config{
		Network:      "memory",
		ChainTracker: shared,
		EnableFinger: true,
		EnableBbox:   true,
	})
	if err != nil {
		t.Fatalf("hub.NewNode: %v", err)
	}
	defer hNode.Close()
	hubTS := httptest.NewServer(hNode.Handler())
	defer hubTS.Close()

	// Bare-origin Hub directly serves BRC-104 `POST /.well-known/metanet-handles/register` + BRC-169 `resolve`!
	spineMem := newSharedNodeMem(t, shared)
	spineDisc := New(spineMem, []string{hubTS.URL}, nil)
	parsedHub, _ := url.Parse(hubTS.URL)
	spineDomain := parsedHub.Host
	hNode.SetHandleRegistrar(spineDisc.WellKnownHandleRegisterHandler(spineDomain, "nektar", hNode.BRC104Caller))
	hNode.SetHandleResolver(spineDisc.WellKnownHandleHandler(spineDomain, "nektar"))

	// Unauthenticated POST without BRC-104 MUST fail closed with 401 Unauthorized.
	unauthResp, err := http.Post(hubTS.URL+"/.well-known/metanet-handles/register", "application/json", strings.NewReader(`{"handle":"alice"}`))
	if err != nil {
		t.Fatal(err)
	}
	unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized without BRC-104 on handle register, got %d", unauthResp.StatusCode)
	}

	// 1. Alice claims `alice@<spineDomain>` in 1 call (publishes SPV-proven bfinger -> registers via BRC-104 -> persists locally)!
	aliceMem := newSharedNodeMem(t, shared)
	aliceDisc := New(aliceMem, []string{hubTS.URL}, nil)
	claimRes, err := aliceDisc.ClaimHandleCtx(ctx, "alice", ClaimHandleOptions{
		Domain:      spineDomain,
		RegisterURL: hubTS.URL,
		Messagebox:  "nektar",
	})
	if err != nil {
		t.Fatalf("Alice ClaimHandleCtx: %v", err)
	}
	if !claimRes.OK || claimRes.Acct != "alice@"+spineDomain || claimRes.FingerTokenTx == "" {
		t.Fatalf("unexpected claim result: %+v", claimRes)
	}
	if localRec, ok := aliceDisc.LocalClaimedHandle(); !ok || localRec.Acct != claimRes.Acct {
		t.Fatalf("expected persisted local claimed handle %q, got ok=%v rec=%+v", claimRes.Acct, ok, localRec)
	}

	// 2. Bob resolves `alice@<spineDomain>` over BRC-169 AND syncs TOFU pin to `known_keys` file on disk!
	kkPath := filepath.Join(t.TempDir(), "known_keys")
	t.Setenv("NEKTAR_KNOWN_KEYS_PATH", kkPath)
	bobMem := newSharedNodeMem(t, shared)
	bobDisc := New(bobMem, []string{hubTS.URL}, nil)
	peer, err := bobDisc.ResolveAgentCtx(ctx, "alice@"+spineDomain)
	if err != nil {
		t.Fatalf("Bob ResolveAgentCtx(alice): %v", err)
	}
	if !strings.EqualFold(peer.Pub, aliceMem.Chain().IdentityPubHex()) {
		t.Fatalf("resolved pub mismatch: got %s want %s", peer.Pub, aliceMem.Chain().IdentityPubHex())
	}
	diskRecs, err := loadKnownKeysFile(kkPath)
	if err != nil {
		t.Fatalf("loadKnownKeysFile(%s): %v", kkPath, err)
	}
	if active, ok := knownkeys.ActiveFor(diskRecs, "alice@"+spineDomain); !ok || !strings.EqualFold(active.KeyHex, peer.Pub) {
		t.Fatalf("expected disk known_keys TOFU pin for alice, got ok=%v active=%+v", ok, active)
	}

	// 3. Mallory tries to squat/hijack `alice@<spineDomain>` -> MUST fail closed (409 Conflict)!
	malloryMem := newSharedNodeMem(t, shared)
	malloryDisc := New(malloryMem, []string{hubTS.URL}, nil)
	if _, err := malloryDisc.ClaimHandleCtx(ctx, "alice", ClaimHandleOptions{
		Domain:      spineDomain,
		RegisterURL: hubTS.URL,
	}); err == nil || !strings.Contains(strings.ToLower(err.Error()), "already claimed") {
		t.Fatalf("expected 409 already claimed when Mallory squats alice, got: %v", err)
	}

	// 4. Stale SQLite handle owned by a different identity key MUST be rejected fail-closed.
	otherPub := "02" + strings.Repeat("ee", 32)
	if err := aliceMem.DB().SetJSON(localClaimedHandleStoreKey, RegisteredHandle{
		Handle:         "stale",
		Domain:         spineDomain,
		Acct:           "stale@" + spineDomain,
		IdentityPubHex: otherPub,
	}); err != nil {
		t.Fatalf("seed stale handle: %v", err)
	}
	if rec, ok := aliceDisc.LocalClaimedHandle(); ok {
		t.Fatalf("expected stale handle owned by different key to be rejected, got %+v", rec)
	}

	// 5. HydrateHandleFromChainCtx re-discovers & SPV-verifies Alice's bfinger profile from ls_finger!
	aliceDisc.SetLocalHandle("", "", "")
	hydrated, ok := aliceDisc.HydrateHandleFromChainCtx(ctx)
	if !ok || hydrated.Acct != claimRes.Acct || !strings.EqualFold(hydrated.IdentityPubHex, aliceMem.Chain().IdentityPubHex()) {
		t.Fatalf("expected HydrateHandleFromChainCtx to recover %q, got ok=%v rec=%+v", claimRes.Acct, ok, hydrated)
	}
	if rec, ok := aliceDisc.LocalClaimedHandle(); !ok || rec.Acct != claimRes.Acct {
		t.Fatalf("expected hydrated LocalClaimedHandle %q, got ok=%v rec=%+v", claimRes.Acct, ok, rec)
	}
}
