//go:build ct_timing

package wallet

import (
	"crypto/rand"
	"math"
	"os"
	"testing"
	"time"
)

func TestDudectGF256Inv(t *testing.T) {
	samples := 200_000
	if os.Getenv("CT_STRICT") == "1" {
		samples = 1_000_000
	}
	var n [2]float64
	var mean [2]float64
	var m2 [2]float64
	var coin [2]byte
	var sink byte
	for i := range samples {
		if _, err := rand.Read(coin[:]); err != nil {
			t.Fatal(err)
		}
		class := int(coin[0] & 1)
		in := byte(0) // zero edge case vs non-zero random
		if class == 1 {
			in = coin[1] | 1
		}
		start := time.Now()
		sink ^= gf256Inv(in)
		el := float64(time.Since(start).Nanoseconds())
		if i < 500 {
			continue
		}
		n[class]++
		delta := el - mean[class]
		mean[class] += delta / n[class]
		m2[class] += delta * (el - mean[class])
	}
	_ = sink
	denom := math.Sqrt((m2[0]/(n[0]-1))/n[0] + (m2[1]/(n[1]-1))/n[1])
	tv := 0.0
	if denom > 0 {
		tv = (mean[0] - mean[1]) / denom
	}
	t.Logf("dudect gf256Inv: samples=%d t=%.3f (mean0=%.1fns mean1=%.1fns)", samples, tv, mean[0], mean[1])
	if os.Getenv("CT_STRICT") == "1" && math.Abs(tv) > 4.5 {
		t.Fatalf("TIMING LEAK SUSPECTED in gf256Inv: |t|=%.3f > 4.5", math.Abs(tv))
	}
}
