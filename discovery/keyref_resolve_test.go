package discovery

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/lightwebinc/bcommon/keyref"
)

func TestKeyRefEdgeResolutionKeyAliasPinAndDomain(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()

	alicePriv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	alicePubHex := hex.EncodeToString(alicePriv.PubKey().Compressed())

	bobPriv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	bobPubHex := hex.EncodeToString(bobPriv.PubKey().Compressed())

	evilPriv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	evilPubHex := hex.EncodeToString(evilPriv.PubKey().Compressed())

	var srv *httptest.Server
	currentServedPub := bobPubHex
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/manifest.json":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"brc":     "180",
				"version": "1.0",
				"metanet": map[string]any{
					"handles": map[string]any{
						"version":    "1.0",
						"messagebox": "nektar_evdbdfnqhr",
					},
				},
			})
		case "/.well-known/metanet-handles/resolve":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"metanetHandles": "1.0",
				"handle":         r.URL.Query().Get("handle"),
				"domain":         "example.com",
				"identityKey":    currentServedPub,
				"messagebox":     "nektar_evdbdfnqhr",
				"ttl":            300,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	parsedSrv, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	testHC := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			clone := req.Clone(req.Context())
			clone.URL.Scheme = parsedSrv.Scheme
			clone.URL.Host = parsedSrv.Host
			return http.DefaultTransport.RoundTrip(clone)
		}),
	}

	aliasesPath := filepath.Join(tmpDir, "aliases")
	if err := os.WriteFile(aliasesPath, []byte(
		"# local contact aliases\n"+
			"alice-key "+alicePubHex+"\n"+
			"bob-local bob@example.com\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}
	kkPath := filepath.Join(tmpDir, "known_keys")

	opts := EdgeKeyRefOptions{
		Network:       "memory",
		DataDir:       tmpDir,
		AliasesPath:   aliasesPath,
		KnownKeysPath: kkPath,
		PinOnDomain:   true,
		HTTPClient:    testHC,
	}

	// 1. Raw 66-hex compressed pubkey resolves offline with ViaKey.
	rKey, err := ResolveEdgeKeyRef(ctx, alicePubHex, opts)
	if err != nil {
		t.Fatalf("ResolveEdgeKeyRef(raw key): %v", err)
	}
	if rKey.PubHex != alicePubHex || rKey.Via != keyref.ViaKey {
		t.Fatalf("unexpected raw key result: %+v", rKey)
	}

	// 2. Contact alias -> key resolves offline with ViaKey.
	rAliasKey, err := ResolveEdgeKeyRef(ctx, "alice-key", opts)
	if err != nil {
		t.Fatalf("ResolveEdgeKeyRef(alias->key): %v", err)
	}
	if rAliasKey.PubHex != alicePubHex || rAliasKey.Alias != "alice-key" || rAliasKey.Via != keyref.ViaKey {
		t.Fatalf("unexpected alias->key result: %+v", rAliasKey)
	}

	// 3. Contact alias -> handle@domain resolves via domain on first sight (ViaDomain) and TOFU-pins in known_keys!
	rDomain, err := ResolveEdgeKeyRef(ctx, "bob-local", opts)
	if err != nil {
		t.Fatalf("ResolveEdgeKeyRef(bob-local): %v", err)
	}
	if rDomain.PubHex != bobPubHex || rDomain.Via != keyref.ViaDomain || rDomain.Acct != "bob@example.com" {
		t.Fatalf("unexpected domain resolution: %+v", rDomain)
	}

	// 4. Subsequent lookup of bob@example.com answers strictly from TOFU pin (ViaPin) without contacting domain!
	currentServedPub = evilPubHex
	rPinned, err := ResolveEdgeKeyRef(ctx, "bob@example.com", opts)
	if err != nil {
		t.Fatalf("ResolveEdgeKeyRef(pinned bob): %v", err)
	}
	if rPinned.PubHex != bobPubHex || rPinned.Via != keyref.ViaPin {
		t.Fatalf("expected ViaPin with bobPubHex, got %+v", rPinned)
	}

	// 5. With AlwaysAsk=true (before paying), a domain key swap MUST fail closed with keyref.ErrPinMismatch!
	optsAlways := opts
	optsAlways.AlwaysAsk = true
	if _, err := ResolveEdgeKeyRef(ctx, "bob@example.com", optsAlways); !errors.Is(err, keyref.ErrPinMismatch) {
		t.Fatalf("expected keyref.ErrPinMismatch on silent domain key swap under AlwaysAsk, got %v", err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
