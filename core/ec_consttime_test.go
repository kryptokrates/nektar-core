package core

import (
	"crypto/rand"
	"testing"

	dsecp "github.com/decred/dcrd/dcrec/secp256k1/v4"
)

func TestScalarMultConstTimeMatchesNonConst(t *testing.T) {
	edgeScalars := []*dsecp.ModNScalar{
		new(dsecp.ModNScalar).SetInt(0),
		new(dsecp.ModNScalar).SetInt(1),
		new(dsecp.ModNScalar).SetInt(2),
		new(dsecp.ModNScalar).SetInt(3),
		new(dsecp.ModNScalar).SetInt(7),
		func() *dsecp.ModNScalar { var s dsecp.ModNScalar; s.SetInt(1).Negate(); return &s }(), // N-1
		func() *dsecp.ModNScalar { var s dsecp.ModNScalar; s.SetInt(2).Negate(); return &s }(), // N-2
	}
	for i := range 24 {
		var b [32]byte
		if _, err := rand.Read(b[:]); err != nil {
			t.Fatal(err)
		}
		var s dsecp.ModNScalar
		s.SetBytes(&b)
		edgeScalars = append(edgeScalars, &s)
		_ = i
	}
	var gen dsecp.JacobianPoint
	var one dsecp.ModNScalar
	one.SetInt(1)
	dsecp.ScalarBaseMultNonConst(&one, &gen)

	for idx, k := range edgeScalars {
		var want, got dsecp.JacobianPoint
		dsecp.ScalarBaseMultNonConst(k, &want)
		ScalarBaseMultConstTime(k, &got)
		if isJacobianInfinity(&want) != isJacobianInfinity(&got) {
			t.Fatalf("scalar[%d] base infinity mismatch: want=%v got=%v", idx, isJacobianInfinity(&want), isJacobianInfinity(&got))
		}
		if !isJacobianInfinity(&want) {
			if jacobianToCompressed33(&want) != jacobianToCompressed33(&got) {
				t.Fatalf("scalar[%d] base mismatch", idx)
			}
		}

		var wantP, gotP dsecp.JacobianPoint
		dsecp.ScalarMultNonConst(k, &gen, &wantP)
		ScalarMultConstTime(k, &gen, &gotP)
		if isJacobianInfinity(&wantP) != isJacobianInfinity(&gotP) {
			t.Fatalf("scalar[%d] point infinity mismatch", idx)
		}
		if !isJacobianInfinity(&wantP) {
			if jacobianToCompressed33(&wantP) != jacobianToCompressed33(&gotP) {
				t.Fatalf("scalar[%d] point mismatch", idx)
			}
		}
	}
	// Infinity input must remain infinity.
	var inf, out dsecp.JacobianPoint
	var five dsecp.ModNScalar
	five.SetInt(5)
	ScalarMultConstTime(&five, &inf, &out)
	if !isJacobianInfinity(&out) {
		t.Fatal("expected k * O == O")
	}
}
