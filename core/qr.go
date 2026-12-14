//go:build !nektar_lite

package core

import (
	"fmt"
	"strings"

	qrcode "github.com/skip2/go-qrcode"
)

// Pure-Go ISO/IEC 18004 QR Code encoder backed by github.com/skip2/go-qrcode (Versions 1–40,
// ECC level M, zero CGO, zero transitive dependencies) — used by CLI (`nektar wallet address --qr`,
// `nektar serve`, `nektar hub up`) and Dashboard (`GET /v1/wallet/qr`).

// EncodeQRMatrix encodes text into an ISO/IEC 18004 ECC-M QR matrix (including border quiet-zone modules).
// Returns a square matrix where true = dark module and false = light module.
func EncodeQRMatrix(text string, border int) ([][]bool, error) {
	if len(text) == 0 {
		return nil, fmt.Errorf("qr: empty payload")
	}
	if border < 0 {
		border = 0
	}
	q, err := qrcode.New(text, qrcode.Medium)
	if err != nil {
		return nil, fmt.Errorf("qr: encode: %w", err)
	}
	q.DisableBorder = true
	return qrAddBorder(q.Bitmap(), border), nil
}

func qrAddBorder(grid [][]bool, border int) [][]bool {
	n := len(grid)
	if border == 0 {
		return grid
	}
	outSize := n + 2*border
	out := make([][]bool, outSize)
	for y := range outSize {
		out[y] = make([]bool, outSize)
	}
	for y := range n {
		copy(out[y+border][border:border+n], grid[y])
	}
	return out
}

// RenderTerminalQR renders text as a compact scannable Unicode half-block QR code for terminals.
func RenderTerminalQR(text string) (string, error) {
	m, err := EncodeQRMatrix(text, 2)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	h := len(m)
	w := len(m[0])
	for y := 0; y < h; y += 2 {
		for x := range w {
			topLight := !m[y][x]
			botLight := true
			if y+1 < h {
				botLight = !m[y+1][x]
			}
			switch {
			case topLight && botLight:
				b.WriteRune('█')
			case topLight && !botLight:
				b.WriteRune('▀')
			case !topLight && botLight:
				b.WriteRune('▄')
			default:
				b.WriteRune(' ')
			}
		}
		b.WriteByte('\n')
	}
	return b.String(), nil
}

// RenderQRSVG renders text as a crisp self-contained SVG QR code with a 4-module white quiet zone.
func RenderQRSVG(text string) (string, error) {
	m, err := EncodeQRMatrix(text, 4)
	if err != nil {
		return "", err
	}
	size := len(m)
	var d strings.Builder
	for y := range size {
		for x := range size {
			if m[y][x] {
				fmt.Fprintf(&d, "M%d,%dh1v1h-1z", x, y)
			}
		}
	}
	return fmt.Sprintf(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" shape-rendering="crispEdges"><rect width="%d" height="%d" fill="#ffffff"/><path d="%s" fill="#000000"/></svg>`,
		size, size, size, size, d.String()), nil
}
