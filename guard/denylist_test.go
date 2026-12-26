package guard

import (
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestDenyListExactBlindHotReloadAnd451(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "deny.txt")
	dl := NewDenyList(p, "https://nektar.run/legal/takedown", "abuse@nektar.run")

	txid := strings.Repeat("a1", 32)
	blob := strings.Repeat("b2", 32)
	pub := "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"

	// Off-curve 66-hex point (X >= field prime p) MUST fail closed (F-06).
	if _, err := dl.AddRule("owner:02"+strings.Repeat("ff", 32), "bad curve point", false); err == nil {
		t.Fatal("expected off-curve owner pubkey to be rejected")
	}
	if _, err := dl.AddRule("domain:evil.example.org", "phishing domain", false); err != nil {
		t.Fatalf("AddRule domain failed: %v", err)
	}

	if _, err := dl.AddRule("txid:"+txid, "DMCA notice #42", false); err != nil {
		t.Fatalf("AddRule txid failed: %v", err)
	}
	if _, err := dl.AddRule("sha256:"+blob, "blinded CSAM hash", true); err != nil {
		t.Fatalf("AddRule blinded sha256 failed: %v", err)
	}
	if _, err := dl.AddRule("owner:"+pub, "abusive publisher", false); err != nil {
		t.Fatalf("AddRule owner alias failed: %v", err)
	}
	if _, err := dl.AddRule("handle:badactor@nektar.run", "handle suspended", false); err != nil {
		t.Fatalf("AddRule handle failed: %v", err)
	}

	// Reload in a fresh instance to prove disk persistence and blinded matching.
	dl2 := NewDenyList(p, "", "")
	if reason, blocked := dl2.Check(DenyKindTxID, txid); !blocked || reason != "DMCA notice #42" {
		t.Fatalf("expected txid blocked, got blocked=%v reason=%q", blocked, reason)
	}
	if reason, blocked := dl2.Check(DenyKindSHA256, blob); !blocked || reason != "blinded CSAM hash" {
		t.Fatalf("expected blinded sha256 blocked, got blocked=%v reason=%q", blocked, reason)
	}
	if _, blocked := dl2.Check(DenyKindPubKey, pub); !blocked {
		t.Fatal("expected owner/pubkey blocked")
	}
	if _, blocked := dl2.Check(DenyKindHandle, "badactor@nektar.run"); !blocked {
		t.Fatal("expected handle blocked")
	}
	if _, blocked := dl2.Check(DenyKindTxID, strings.Repeat("ff", 32)); blocked {
		t.Fatal("unexpected block on innocent txid")
	}

	rec := httptest.NewRecorder()
	dl2.WriteHTTP451(rec, "DMCA notice #42")
	if rec.Code != 451 {
		t.Fatalf("expected HTTP 451, got %d", rec.Code)
	}
	if !strings.Contains(rec.Header().Get("Link"), `rel="blocked-by"`) {
		t.Fatalf("expected RFC 7725 Link header, got %q", rec.Header().Get("Link"))
	}
}
