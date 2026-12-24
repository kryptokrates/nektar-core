//go:build ct_timing

package core

import (
	"crypto/rand"
	"math"
	"os"
	"testing"
	"time"

	dsecp "github.com/decred/dcrd/dcrec/secp256k1/v4"
)

// onlineWelch implements Welford online mean/variance for two timing classes (dudect methodology).
type onlineWelch struct {
	n    [2]float64
	mean [2]float64
	m2   [2]float64
}

func (w *onlineWelch) add(class int, val float64) {
	w.n[class]++
	delta := val - w.mean[class]
	w.mean[class] += delta / w.n[class]
	w.m2[class] += delta * (val - w.mean[class])
}

func (w *onlineWelch) tValue() float64 {
	if w.n[0] < 2 || w.n[1] < 2 {
		return 0
	}
	v0 := w.m2[0] / (w.n[0] - 1)
	v1 := w.m2[1] / (w.n[1] - 1)
	denom := math.Sqrt(v0/w.n[0] + v1/w.n[1])
	if denom == 0 {
		return 0
	}
	return (w.mean[0] - w.mean[1]) / denom
}

func runDudectScalar(t *testing.T, name string, samples int, fn func(*dsecp.ModNScalar)) {
	t.Helper()
	var fixedLow, rnd dsecp.ModNScalar
	fixedLow.SetInt(1) // minimal Hamming weight class 0

	var w onlineWelch
	var coin [1]byte
	var raw [32]byte
	for i := range samples {
		if _, err := rand.Read(coin[:]); err != nil {
			t.Fatal(err)
		}
		class := int(coin[0] & 1)
		var k *dsecp.ModNScalar
		if class == 0 {
			k = &fixedLow
		} else {
			if _, err := rand.Read(raw[:]); err != nil {
				t.Fatal(err)
			}
			raw[0] |= 0x80 // high Hamming weight bias class 1
			rnd.SetBytes(&raw)
			k = &rnd
		}
		start := time.Now()
		fn(k)
		elapsed := float64(time.Since(start).Nanoseconds())
		// Skip warmup samples (JIT/CPU turbo ramp).
		if i >= 200 {
			w.add(class, elapsed)
		}
	}
	tv := w.tValue()
	t.Logf("dudect %s: samples=%d t=%.3f (mean0=%.1fns mean1=%.1fns)", name, samples, tv, w.mean[0], w.mean[1])
	if os.Getenv("CT_STRICT") == "1" && math.Abs(tv) > 4.5 {
		t.Fatalf("TIMING LEAK SUSPECTED in %s: |t|=%.3f > 4.5", name, math.Abs(tv))
	}
}

func TestDudectScalarMultConstTime(t *testing.T) {
	samples := 20_000
	if os.Getenv("CT_STRICT") == "1" {
		samples = 100_000
	}
	var gen, out dsecp.JacobianPoint
	var one dsecp.ModNScalar
	one.SetInt(1)
	dsecp.ScalarBaseMultNonConst(&one, &gen)

	runDudectScalar(t, "ScalarBaseMultConstTime", samples, func(k *dsecp.ModNScalar) {
		ScalarBaseMultConstTime(k, &out)
	})
	runDudectScalar(t, "ScalarMultConstTime", samples, func(k *dsecp.ModNScalar) {
		ScalarMultConstTime(k, &gen, &out)
	})
}
