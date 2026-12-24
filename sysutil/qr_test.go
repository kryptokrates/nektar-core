package sysutil

import (
	"strings"
	"testing"
)

func TestEncodeQRMatrixMatchesStandardISOMainnetAddress(t *testing.T) {
	const uri = "bitcoin:1VfG93rEHxEX2tUdyxHNdMyZzf6EPrLz3"
	m, err := EncodeQRMatrix(uri, 4)
	if err != nil {
		t.Fatalf("EncodeQRMatrix: %v", err)
	}
	// Version 3 (29x29) + 4-module quiet zone on each side = 37x37.
	if len(m) != 37 || len(m[0]) != 37 {
		t.Fatalf("matrix size = %dx%d, want 37x37", len(m), len(m[0]))
	}
	// Verify 4-module light quiet zone border.
	for i := range 37 {
		for b := range 4 {
			if m[b][i] || m[36-b][i] || m[i][b] || m[i][36-b] {
				t.Fatalf("quiet zone violation at border=%d idx=%d", b, i)
			}
		}
	}
	// Verify top-left, top-right, and bottom-left 7x7 ISO/IEC 18004 finder patterns.
	checkFinder := func(ox, oy int) {
		for y := range 7 {
			for x := range 7 {
				want := y == 0 || y == 6 || x == 0 || x == 6 || (x >= 2 && x <= 4 && y >= 2 && y <= 4)
				if m[oy+y][ox+x] != want {
					t.Fatalf("finder mismatch at origin (%d,%d) cell (%d,%d): got %v want %v", ox, oy, x, y, m[oy+y][ox+x], want)
				}
			}
		}
	}
	checkFinder(4, 4)
	checkFinder(37-4-7, 4)
	checkFinder(4, 37-4-7)

	// Verify >106-byte payloads (QR v7+) now succeed (previously capped at v6 / 106 bytes).
	longURI := "nektar://pub/" + strings.Repeat("ab", 33) + "@overlay.nektar.run/v1/market/direct?token=" + strings.Repeat("c", 80)
	longM, err := EncodeQRMatrix(longURI, 2)
	if err != nil || len(longM) < 45 {
		t.Fatalf("expected long URI QR v7+ to succeed, got err=%v size=%d", err, len(longM))
	}

	svg, err := RenderQRSVG("1VfG93rEHxEX2tUdyxHNdMyZzf6EPrLz3")
	if err != nil || !strings.HasPrefix(svg, "<svg ") || !strings.Contains(svg, `<path d="M`) {
		t.Fatalf("unexpected SVG output: err=%v len=%d", err, len(svg))
	}
	term, err := RenderTerminalQR(uri)
	if err != nil || len(strings.Split(strings.TrimSpace(term), "\n")) < 15 {
		t.Fatalf("unexpected terminal QR output: err=%v", err)
	}
}
