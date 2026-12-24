package sysutil

import (
	"strings"
	"testing"
)

func TestClientDockTokenDeriveAndVerify(t *testing.T) {
	master := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	claudeTok := DeriveClientDockToken(master, "Claude")
	cursorTok := DeriveClientDockToken(master, "cursor")

	if !strings.HasPrefix(claudeTok, "nktd1.claude.") {
		t.Fatalf("expected nktd1.claude.* prefix, got %q", claudeTok)
	}
	if claudeTok == cursorTok {
		t.Fatal("distinct clients produced identical dock tokens")
	}
	// Idempotent if already derived:
	if DeriveClientDockToken(claudeTok, "cursor") != claudeTok {
		t.Fatal("DeriveClientDockToken must not re-wrap an existing nktd1.* token")
	}

	cid, ok := VerifyClientDockToken(master, claudeTok)
	if !ok || cid != "claude" {
		t.Fatalf("VerifyClientDockToken(claudeTok) = (%q, %v), want (claude, true)", cid, ok)
	}

	// Swapping client ID in token string MUST fail HMAC verification!
	forged := strings.Replace(cursorTok, "nktd1.cursor.", "nktd1.claude.", 1)
	if gotID, valid := VerifyClientDockToken(master, forged); valid {
		t.Fatalf("SECURITY BREACH: forged client ID verified as %q", gotID)
	}

	// Wrong master secret MUST fail!
	if _, valid := VerifyClientDockToken("wrong-master-secret", claudeTok); valid {
		t.Fatal("VerifyClientDockToken accepted wrong master secret")
	}

	// Raw master token is NOT a client-bound nktd1.* token:
	if _, valid := VerifyClientDockToken(master, master); valid {
		t.Fatal("raw master token must not verify as client-bound nktd1.* token")
	}
}
