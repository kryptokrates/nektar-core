package core

import (
	"crypto/subtle"

	dsecp "github.com/decred/dcrd/dcrec/secp256k1/v4"
)

// projPoint holds projective secp256k1 coordinates (X:Y:Z) representing affine (X/Z, Y/Z),
// with (0:1:0) as the point at infinity. Used for branchless complete addition (ePrint 2015/1060 Alg. 7).
type projPoint struct {
	x, y, z dsecp.FieldVal
}

var (
	secpB3 = func() dsecp.FieldVal {
		var v dsecp.FieldVal
		v.SetInt(21) // 3 * b for secp256k1 (y^2 = x^3 + 7)
		return v
	}()
	secpGenProj = func() projPoint {
		var g dsecp.JacobianPoint
		var one dsecp.ModNScalar
		one.SetInt(1)
		dsecp.ScalarBaseMultNonConst(&one, &g)
		g.ToAffine()
		return projPoint{x: g.X, y: g.Y, z: g.Z}
	}()
)

func projInfinity() projPoint {
	var p projPoint
	p.y.SetInt(1)
	return p
}

func jacobianToProj(j *dsecp.JacobianPoint) projPoint {
	// Jacobian (X:Y:Z) represents (X/Z^2, Y/Z^3) -> projective (X*Z : Y : Z^3).
	var p projPoint
	var z2, z3 dsecp.FieldVal
	z2.SquareVal(&j.Z)
	z3.Mul2(&z2, &j.Z)
	p.x.Mul2(&j.X, &j.Z).Normalize()
	p.y.Set(&j.Y).Normalize()
	p.z.Set(&z3).Normalize()
	var zb [32]byte
	p.z.PutBytes(&zb)
	var acc byte
	for _, b := range zb {
		acc |= b
	}
	inf := projInfinity()
	cmovProjPoint(&p, &inf, subtle.ConstantTimeByteEq(acc, 0))
	return p
}

func projToJacobian(p *projPoint, out *dsecp.JacobianPoint) {
	// Projective (X:Y:Z) represents (X/Z, Y/Z) -> Jacobian (X*Z : Y*Z^2 : Z).
	var z2 dsecp.FieldVal
	z2.SquareVal(&p.z)
	out.X.Mul2(&p.x, &p.z).Normalize()
	out.Y.Mul2(&p.y, &z2).Normalize()
	out.Z.Set(&p.z).Normalize()
}

func cmovFieldVal(dst, src *dsecp.FieldVal, cond int) {
	var db, sb [32]byte
	dst.PutBytes(&db)
	src.PutBytes(&sb)
	subtle.ConstantTimeCopy(cond, db[:], sb[:])
	dst.SetByteSlice(db[:])
	Zero32Array(&db)
	Zero32Array(&sb)
}

func cmovProjPoint(dst, src *projPoint, cond int) {
	cmovFieldVal(&dst.x, &src.x, cond)
	cmovFieldVal(&dst.y, &src.y, cond)
	cmovFieldVal(&dst.z, &src.z, cond)
}

// rcbAdd implements Renes-Costello-Batina (ePrint 2015/1060, Algorithm 7): complete,
// exception-free projective addition for y^2 = x^3 + b (a = 0, b3 = 21).
func rcbAdd(p, q *projPoint) projPoint {
	var t0, t1, t2, t3, t4, t5, x3, y3, z3, u, v dsecp.FieldVal
	t0.Mul2(&p.x, &q.x)
	t1.Mul2(&p.y, &q.y)
	t2.Mul2(&p.z, &q.z)
	t3.Add2(&p.x, &p.y)
	t4.Add2(&q.x, &q.y)
	t3.Mul(&t4)
	t4.Add2(&t0, &t1).Negate(2)
	t3.Add(&t4)
	t4.Add2(&p.y, &p.z)
	t5.Add2(&q.y, &q.z)
	t4.Mul(&t5)
	t5.Add2(&t1, &t2).Negate(2)
	t4.Add(&t5)
	x3.Add2(&p.x, &p.z)
	y3.Add2(&q.x, &q.z)
	x3.Mul(&y3)
	t5.Add2(&t0, &t2).Negate(2)
	x3.Add(&t5)

	t5.Mul2(&t2, &secpB3)
	u.Set(&t5).Negate(1).Add(&t1)
	v.Add2(&t1, &t5)
	y3.Mul2(&u, &v)
	t1.Add2(&t0, &t0).Add(&t0)
	x3.Mul(&secpB3)
	t0.Mul2(&t1, &x3)
	y3.Add(&t0)
	t0.Mul2(&t4, &x3).Negate(1)
	x3.Mul2(&t3, &u).Add(&t0)
	z3.Mul2(&t4, &v)
	t0.Mul2(&t1, &t3)
	z3.Add(&t0)

	x3.Normalize()
	y3.Normalize()
	z3.Normalize()
	return projPoint{x: x3, y: y3, z: z3}
}

func scalarMultProjConstTime(k *dsecp.ModNScalar, p projPoint) projPoint {
	var kb [32]byte
	k.PutBytes(&kb)
	defer Zero32Array(&kb)

	r0 := projInfinity()
	r1 := p
	for byteIdx := range 32 {
		curByte := kb[byteIdx]
		for bit := 7; bit >= 0; bit-- {
			b := int((curByte >> uint(bit)) & 1)
			tmp := r0
			cmovProjPoint(&r0, &r1, b)
			cmovProjPoint(&r1, &tmp, b)

			r1 = rcbAdd(&r0, &r1)
			r0 = rcbAdd(&r0, &r0)

			tmp = r0
			cmovProjPoint(&r0, &r1, b)
			cmovProjPoint(&r1, &tmp, b)
		}
	}
	return r0
}

// ScalarMultConstTime computes out = k * p on secp256k1 using a branchless Montgomery ladder
// with Renes-Costello-Batina complete projective addition (pure Go, CGO_ENABLED=0).
func ScalarMultConstTime(k *dsecp.ModNScalar, p, out *dsecp.JacobianPoint) {
	if k == nil || p == nil || out == nil {
		return
	}
	res := scalarMultProjConstTime(k, jacobianToProj(p))
	projToJacobian(&res, out)
}

// ScalarBaseMultConstTime computes out = k * G on secp256k1 using a branchless Montgomery ladder
// with Renes-Costello-Batina complete projective addition (pure Go, CGO_ENABLED=0).
func ScalarBaseMultConstTime(k *dsecp.ModNScalar, out *dsecp.JacobianPoint) {
	if k == nil || out == nil {
		return
	}
	res := scalarMultProjConstTime(k, secpGenProj)
	projToJacobian(&res, out)
}
