package hub_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	authhttp "github.com/bsv-blockchain/go-sdk/auth/clients/authhttp"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/transaction"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/chain"
	"github.com/kryptokrates/nektar-core/contracts"
	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/hub"

	"github.com/kryptokrates/nektar-core/protocol"
)

func makeTestBoxEnvelopeCBOR(t *testing.T, ctx context.Context, senderW sdkwallet.Interface, office, fromHex, toHex, relaySecretHex string, content []byte) ([]byte, [32]byte) {
	t.Helper()
	now := uint64(time.Now().Unix())
	aad := bstack.BboxAAD(office, fromHex, toHex, "", "inbox")
	_, raw, err := bstack.SealNativeBboxEnvelopeWithRelaySecret(
		ctx, senderW, office, "inbox", fromHex, toHex, aad, content, relaySecretHex, now, now+600,
	)
	if err != nil {
		t.Fatalf("SealNativeBboxEnvelopeWithRelaySecret: %v", err)
	}
	return raw, sha256.Sum256(raw)
}

func TestHubBboxFastlaneFreePoWAndRecipientScoping(t *testing.T) {
	ctx := context.Background()
	office := "nektar_fastlanete"
	node, err := hub.NewNode(hub.Config{
		Network:    "memory",
		EnableBbox: true,
		Getenv: func(k string) string {
			if k == "BBOX_OFFICES" {
				return office
			}
			return ""
		},
	})
	if err != nil {
		t.Fatalf("hub.NewNode: %v", err)
	}
	defer node.Close()
	ts := httptest.NewServer(node.Handler())
	defer ts.Close()

	mkWallet := func() (*sdkwallet.CompletedProtoWallet, string) {
		priv, gErr := ec.NewPrivateKey()
		if gErr != nil {
			t.Fatal(gErr)
		}
		w, wErr := sdkwallet.NewCompletedProtoWallet(priv)
		if wErr != nil {
			t.Fatal(wErr)
		}
		return w, hex.EncodeToString(priv.PubKey().Compressed())
	}
	senderW, senderPub := mkWallet()
	recipW, recipPub := mkWallet()
	otherW, _ := mkWallet()

	senderAF := authhttp.New(senderW, authhttp.WithHttpClient(ts.Client()), authhttp.WithoutLogging())
	recipAF := authhttp.New(recipW, authhttp.WithHttpClient(ts.Client()), authhttp.WithoutLogging())
	otherAF := authhttp.New(otherW, authhttp.WithHttpClient(ts.Client()), authhttp.WithoutLogging())

	var secret [32]byte
	_, _ = rand.Read(secret[:])
	envCBOR, envCommit := makeTestBoxEnvelopeCBOR(t, ctx, senderW, office, senderPub, recipPub, hex.EncodeToString(secret[:]), []byte("sealed-fastlane-payload-demo"))

	postBody, _ := json.Marshal(map[string]any{
		"office":     office,
		"envCborB64": base64.StdEncoding.EncodeToString(envCBOR),
	})

	// 1. First POST without PoW -> 429 with powChallenge in JSON body.
	resp, err := senderAF.Fetch(ctx, ts.URL+"/v1/bbox/fastlane", &authhttp.SimplifiedFetchRequestOptions{
		Method:  http.MethodPost,
		Headers: map[string]string{"content-type": "application/json"},
		Body:    postBody,
	})
	if err != nil {
		t.Fatalf("fastlane POST without PoW: %v", err)
	}
	chal := resp.Header.Get("X-Nektar-PoW-Challenge")
	rawBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if chal == "" {
		var chalBody struct {
			PoWChallenge string `json:"powChallenge"`
		}
		_ = json.Unmarshal(rawBody, &chalBody)
		chal = chalBody.PoWChallenge
	}
	if resp.StatusCode != http.StatusTooManyRequests || chal == "" {
		t.Fatalf("expected 429 + powChallenge, got %d chal=%q body=%s", resp.StatusCode, chal, string(rawBody))
	}
	sol, err := protocol.SolvePoW(chal)
	if err != nil {
		t.Fatalf("SolvePoW: %v", err)
	}

	// 2. Retry POST with solved PoW -> 201 Created.
	postBodyPoW, _ := json.Marshal(map[string]any{
		"office":     office,
		"envCborB64": base64.StdEncoding.EncodeToString(envCBOR),
		"pow":        sol,
	})
	resp2, err := senderAF.Fetch(ctx, ts.URL+"/v1/bbox/fastlane", &authhttp.SimplifiedFetchRequestOptions{
		Method:  http.MethodPost,
		Headers: map[string]string{"content-type": "application/json"},
		Body:    postBodyPoW,
	})
	if err != nil {
		t.Fatalf("fastlane POST with PoW: %v", err)
	}
	raw2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 Created, got %d: %s", resp2.StatusCode, string(raw2))
	}

	// 3. Unrelated identity cannot see recipient's fastlane envelope.
	respOther, err := otherAF.Fetch(ctx, ts.URL+"/v1/bbox/fastlane/inbox", &authhttp.SimplifiedFetchRequestOptions{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("other inbox: %v", err)
	}
	var otherInbox struct {
		Items []json.RawMessage `json:"items"`
	}
	_ = json.NewDecoder(respOther.Body).Decode(&otherInbox)
	respOther.Body.Close()
	if len(otherInbox.Items) != 0 {
		t.Fatalf("expected 0 envelopes for unrelated caller, got %d", len(otherInbox.Items))
	}

	// 4. Intended recipient receives exact envelope CBOR.
	respRecip, err := recipAF.Fetch(ctx, ts.URL+"/v1/bbox/fastlane/inbox?office="+office, &authhttp.SimplifiedFetchRequestOptions{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("recip inbox: %v", err)
	}
	var recipInbox struct {
		Items []struct {
			EnvCommitHex string `json:"envCommitHex"`
			EnvCBORB64   string `json:"envCborB64"`
		} `json:"items"`
	}
	_ = json.NewDecoder(respRecip.Body).Decode(&recipInbox)
	respRecip.Body.Close()
	if len(recipInbox.Items) != 1 {
		t.Fatalf("expected 1 envelope for recipient, got %d", len(recipInbox.Items))
	}
	gotCBOR, _ := base64.StdEncoding.DecodeString(recipInbox.Items[0].EnvCBORB64)
	if !bytes.Equal(gotCBOR, envCBOR) {
		t.Fatalf("envelope CBOR mismatch")
	}

	// 5. Recipient ACKs -> envelope deleted from inbox.
	ackBody, _ := json.Marshal(map[string]string{
		"envCommitHex":      hex.EncodeToString(envCommit[:]),
		"deliverySecretHex": hex.EncodeToString(secret[:]),
	})
	respAck, err := recipAF.Fetch(ctx, ts.URL+"/v1/bbox/fastlane/ack", &authhttp.SimplifiedFetchRequestOptions{
		Method:  http.MethodPost,
		Headers: map[string]string{"content-type": "application/json"},
		Body:    ackBody,
	})
	if err != nil {
		t.Fatalf("recip ack: %v", err)
	}
	respAck.Body.Close()
	if respAck.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 ACK, got %d", respAck.StatusCode)
	}

	respEmpty, err := recipAF.Fetch(ctx, ts.URL+"/v1/bbox/fastlane/inbox?office="+office, &authhttp.SimplifiedFetchRequestOptions{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("recip inbox after ack: %v", err)
	}
	var afterInbox struct {
		Items []json.RawMessage `json:"items"`
	}
	_ = json.NewDecoder(respEmpty.Body).Decode(&afterInbox)
	respEmpty.Body.Close()
	if len(afterInbox.Items) != 0 {
		t.Fatalf("expected 0 envelopes after ACK, got %d", len(afterInbox.Items))
	}
}

func TestMonetizedHubPaidFastlaneAndVolumetricBstoreBRC105AutoPay(t *testing.T) {
	ctx := context.Background()
	shared := chain.NewSharedMemoryChain()
	office := "nektar_paidfastln"

	hubPort, err := chain.Open(ctx, chain.Config{
		Network:           "memory",
		DataDir:           t.TempDir(),
		SharedMemoryChain: shared,
	})
	if err != nil {
		t.Fatalf("open hub port: %v", err)
	}
	defer hubPort.Close()

	senderPort, err := chain.Open(ctx, chain.Config{
		Network:           "memory",
		DataDir:           t.TempDir(),
		SharedMemoryChain: shared,
	})
	if err != nil {
		t.Fatalf("open sender port: %v", err)
	}
	defer senderPort.Close()

	recipPort, err := chain.Open(ctx, chain.Config{
		Network:           "memory",
		DataDir:           t.TempDir(),
		SharedMemoryChain: shared,
	})
	if err != nil {
		t.Fatalf("open recip port: %v", err)
	}
	defer recipPort.Close()

	var claimBroadcasts int
	hubNode, err := hub.NewNode(hub.Config{
		Network:         "memory",
		DataDir:         t.TempDir(),
		EnableBbox:      true,
		EnableBstore:    true,
		ChainTracker:    shared,
		Wallet:          hubPort.WalletInterface(),
		MinRelayFeeSats: 200, // enables BOTH paid bbox fastlane AND default 10 sats/MiB volumetric bstore!
		Getenv: func(k string) string {
			if k == "BBOX_OFFICES" {
				return office
			}
			return ""
		},
		RelayBroadcaster: func(_ context.Context, _ *transaction.Transaction, _ uint64) error {
			claimBroadcasts++
			return nil
		},
	})
	if err != nil {
		t.Fatalf("hub.NewNode: %v", err)
	}
	defer hubNode.Close()

	ts := httptest.NewServer(hubNode.Handler())
	defer ts.Close()

	// --- PART 1: Paid 0-conf bbox Fast-Lane (NektarRelayBounty) ---
	desc := hubNode.RelayDescriptor()
	if !desc.Fastlane || desc.MinRelayFeeSats != 200 {
		t.Fatalf("expected Fastlane=true and MinRelayFeeSats=200, got %+v", desc)
	}
	hubPKH, err := hex.DecodeString(desc.HubPKHHex)
	if err != nil || len(hubPKH) != 20 {
		t.Fatalf("invalid hub pkh: %q", desc.HubPKHHex)
	}

	var secret [32]byte
	_, _ = rand.Read(secret[:])
	envCBOR, envCommit := makeTestBoxEnvelopeCBOR(t, ctx, senderPort.WalletInterface(), office, senderPort.IdentityPubHex(), recipPort.IdentityPubHex(), hex.EncodeToString(secret[:]), []byte("monetized-fastlane-0conf-envelope"))
	delivCommit := contracts.RelayDeliveryCommitment(envCommit, secret)

	postBody, _ := json.Marshal(map[string]any{
		"office":     office,
		"envCborB64": base64.StdEncoding.EncodeToString(envCBOR),
	})

	senderAF := authhttp.New(senderPort.WalletInterface(), authhttp.WithHttpClient(ts.Client()), authhttp.WithoutLogging())
	recipAF := authhttp.New(recipPort.WalletInterface(), authhttp.WithHttpClient(ts.Client()), authhttp.WithoutLogging())

	// 1a. Unpaid POST -> fail-closed 402 Payment Required.
	resp402, err := ts.Client().Post(ts.URL+"/v1/bbox/fastlane", "application/json", bytes.NewReader(postBody))
	if err != nil {
		t.Fatalf("unpaid fastlane POST: %v", err)
	}
	raw402, _ := io.ReadAll(resp402.Body)
	resp402.Body.Close()
	if resp402.StatusCode != http.StatusPaymentRequired {
		t.Fatalf("expected 402 for unpaid fastlane on monetized hub, got %d: %s", resp402.StatusCode, string(raw402))
	}
	if hubNode.RelayBountyStats().Refused402 != 1 {
		t.Fatalf("expected Refused402=1, got %+v", hubNode.RelayBountyStats())
	}

	// 1b. Fund 0-conf NektarRelayBounty and POST -> 201 Created, then ACK -> Hub sweeps bounty!
	depPKH := core.Hash160([]byte(senderPort.IdentityPubHex()))
	bountyScript, err := contracts.EncodeRelayBountyLockingScript(contracts.RelayBountyParams{
		HopPKH:         hubPKH,
		DepositorPKH:   depPKH[:],
		EnvelopeCommit: envCommit,
		DeliveryCommit: delivCommit,
		RefundAfter:    uint64(time.Now().Unix() + 3600),
	})
	if err != nil {
		t.Fatalf("EncodeRelayBountyLockingScript: %v", err)
	}
	bountyTx, _, feeSats, spendSats, err := senderPort.BuildFundedTxWithMeta(ctx, []*transaction.TransactionOutput{{
		Satoshis:      200,
		LockingScript: bountyScript,
	}}, "test fastlane relay bounty", []string{"relay-bounty"})
	if err != nil {
		t.Fatalf("BuildFundedTxWithMeta: %v", err)
	}
	if _, err := senderPort.Broadcast(ctx, bountyTx, feeSats, spendSats); err != nil {
		t.Fatalf("Broadcast bountyTx: %v", err)
	}
	bountyBEEF, err := bountyTx.AtomicBEEF(false)
	if err != nil {
		t.Fatalf("bountyTx.AtomicBEEF: %v", err)
	}
	hdrVal, err := hub.EncodeRelayBountyHeader(hub.RelayBountyWire{
		BountyBEEFB64: base64.StdEncoding.EncodeToString(bountyBEEF),
	})
	if err != nil {
		t.Fatalf("EncodeRelayBountyHeader: %v", err)
	}
	paidBody, _ := json.Marshal(map[string]any{
		"office":      office,
		"envCborB64":  base64.StdEncoding.EncodeToString(envCBOR),
		"relayBounty": hdrVal,
	})
	respPaid, err := senderAF.Fetch(ctx, ts.URL+"/v1/bbox/fastlane", &authhttp.SimplifiedFetchRequestOptions{
		Method:  http.MethodPost,
		Headers: map[string]string{"content-type": "application/json"},
		Body:    paidBody,
	})
	if err != nil {
		t.Fatalf("paid fastlane POST: %v", err)
	}
	rawPaid, _ := io.ReadAll(respPaid.Body)
	respPaid.Body.Close()
	if respPaid.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 for paid fastlane, got %d: %s", respPaid.StatusCode, string(rawPaid))
	}

	ackBody, _ := json.Marshal(map[string]string{
		"envCommitHex":      hex.EncodeToString(envCommit[:]),
		"deliverySecretHex": hex.EncodeToString(secret[:]),
	})
	respAck, err := recipAF.Fetch(ctx, ts.URL+"/v1/bbox/fastlane/ack", &authhttp.SimplifiedFetchRequestOptions{
		Method:  http.MethodPost,
		Headers: map[string]string{"content-type": "application/json"},
		Body:    ackBody,
	})
	if err != nil {
		t.Fatalf("recip ack: %v", err)
	}
	respAck.Body.Close()
	if respAck.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 ACK, got %d", respAck.StatusCode)
	}
	rStats := hubNode.RelayBountyStats()
	if rStats.Claimed != 1 || rStats.SatsClaimed == 0 || claimBroadcasts != 1 {
		t.Fatalf("expected Hub to claim relay bounty on fastlane ACK, got stats=%+v broadcasts=%d", rStats, claimBroadcasts)
	}

	// --- PART 2: Volumetric Hub bstore BRC-105 Auto-Pay ---
	hubStartBal := hubPort.BalanceSats()

	objStore := bstack.NewMemoryObjectStore()
	// 2a. Small closure (8 KiB <= 64 KiB free tier) uploads FREE (0 sats).
	smallPayload := bytes.Repeat([]byte("S"), 8<<10)
	_, smallRoot, smallHashes, err := bstack.StoreChirpWithHashes(objStore, smallPayload)
	if err != nil {
		t.Fatalf("StoreChirpWithHashes small: %v", err)
	}
	if err := bstack.UploadChirpClosure(ctx, senderPort.WalletInterface(), ts.Client(), ts.URL, smallRoot, objStore, smallHashes, 3600); err != nil {
		t.Fatalf("UploadChirpClosure small (free tier): %v", err)
	}
	if st := hubNode.BstoreRevenueStats(); st.PaidUploads != 0 || st.SatsEarned != 0 {
		t.Fatalf("expected 0 paid uploads for <=64 KiB free tier, got %+v", st)
	}

	// 2b. Large closure (128 KiB > 64 KiB) triggers HTTP 402 -> authhttp auto-pays BRC-105 (10 sats) -> Hub internalizes!
	largePayload := bytes.Repeat([]byte("L"), 128<<10)
	_, largeRoot, largeHashes, err := bstack.StoreChirpWithHashes(objStore, largePayload)
	if err != nil {
		t.Fatalf("StoreChirpWithHashes large: %v", err)
	}
	if err := bstack.UploadChirpClosure(ctx, senderPort.WalletInterface(), ts.Client(), ts.URL, largeRoot, objStore, largeHashes, 3600); err != nil {
		t.Fatalf("UploadChirpClosure large (BRC-105 auto-pay): %v", err)
	}
	bStats := hubNode.BstoreRevenueStats()
	if bStats.PaidUploads != 1 || bStats.SatsEarned != 10 || bStats.Refused402 != 1 {
		t.Fatalf("expected PaidUploads=1 SatsEarned=10 Refused402=1, got %+v", bStats)
	}
	hubEndBal := hubPort.BalanceSats()
	if hubEndBal < hubStartBal+10 {
		t.Fatalf("expected Hub wallet balance to increase by >=10 sats from bstore BRC-105 payment, before=%d after=%d", hubStartBal, hubEndBal)
	}
}
