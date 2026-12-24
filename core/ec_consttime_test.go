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

func FuzzScalarMultConstTime(f *testing.F) {
	f.Add([]byte{0})
	f.Add([]byte{1})
	f.Add([]byte{0xff, 0xff, 0xff, 0xff})
	var gen dsecp.JacobianPoint
	var one dsecp.ModNScalar
	one.SetInt(1)
	dsecp.ScalarBaseMultNonConst(&one, &gen)
	f.Fuzz(func(t *testing.T, raw []byte) {
		var kb [32]byte
		copy(kb[max(0, 32-len(raw)):], raw[:min(len(raw), 32)])
		var k dsecp.ModNScalar
		k.SetBytes(&kb)
		var wantB, gotB, wantP, gotP dsecp.JacobianPoint
		dsecp.ScalarBaseMultNonConst(&k, &wantB)
		ScalarBaseMultConstTime(&k, &gotB)
		if isJacobianInfinity(&wantB) != isJacobianInfinity(&gotB) || (!isJacobianInfinity(&wantB) && jacobianToCompressed33(&wantB) != jacobianToCompressed33(&gotB)) {
			t.Fatal("ScalarBaseMultConstTime diverged from reference")
		}
		dsecp.ScalarMultNonConst(&k, &gen, &wantP)
		ScalarMultConstTime(&k, &gen, &gotP)
		if isJacobianInfinity(&wantP) != isJacobianInfinity(&gotP) || (!isJacobianInfinity(&wantP) && jacobianToCompressed33(&wantP) != jacobianToCompressed33(&gotP)) {
			t.Fatal("ScalarMultConstTime diverged from reference")
		}
	})
}

func TestComputeLeafTamperGovernanceRejected(t *testing.T) {
	base := Fragment{
		HDP:            SHA256([]byte("hdp")),
		MPERoot:        SHA256([]byte("mpe")),
		ContentSHA256:  SHA256([]byte("content")),
		CommitHash:     SHA256([]byte("commit")),
		TransitionHash: SHA256([]byte("transition")),
		RecordClass:    RecordClassFragment,
		Level:          25,
		Public:         false,
		Tainted:        true,
		Distilled:      false,
		DeltaPatchHash: SHA256([]byte("delta")),
	}
	baseLeaf := ComputeLeaf(base)
	for name, mut := range map[string]func(*Fragment){
		"recordClass":    func(f *Fragment) { f.RecordClass = RecordClassTrace },
		"level":          func(f *Fragment) { f.Level = 0 },
		"public":         func(f *Fragment) { f.Public = true },
		"tainted":        func(f *Fragment) { f.Tainted = false },
		"distilled":      func(f *Fragment) { f.Distilled = true },
		"deltaPatchHash": func(f *Fragment) { f.DeltaPatchHash = SHA256([]byte("delta-other")) },
	} {
		alt := base
		mut(&alt)
		if EqualBytes(baseLeaf, ComputeLeaf(alt)) {
			t.Fatalf("ComputeLeaf failed to commit to %s", name)
		}
	}
}
