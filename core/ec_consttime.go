package core

import (
	"crypto/subtle"
	"sync"

	dsecp "github.com/decred/dcrd/dcrec/secp256k1/v4"
)

// projPoint holds projective secp256k1 coordinates (X:Y:Z) representing affine (X/Z, Y/Z),
// with (0:1:0) as the point at infinity (ePrint 2015/1060 Alg. 7 & 9).
type projPoint struct {
	x, y, z dsecp.FieldVal
}

var (
	secpB3       = func() (v dsecp.FieldVal) { v.SetInt(21); return }()
	secpGenOnce  sync.Once
	secpGenTable [64][16]projPoint // table[i][j] = j * 16^i * G (affine-normalized for faster base mult)
	secpGenProj  = func() projPoint {
		var g dsecp.JacobianPoint
		var one dsecp.ModNScalar
		one.SetInt(1)
		dsecp.ScalarBaseMultNonConst(&one, &g)
		g.ToAffine()
		return projPoint{x: g.X, y: g.Y, z: g.Z}
	}()
)

func initSecpGenTable() {
	secpGenOnce.Do(func() {
		base := secpGenProj
		for i := range 64 {
			secpGenTable[i][0] = projInfinity()
			secpGenTable[i][1] = base
			for j := 2; j < 16; j++ {
				secpGenTable[i][j] = rcbAdd(&secpGenTable[i][j-1], &base)
			}
			for j := 1; j < 16; j++ {
				var inv dsecp.FieldVal
				inv.Set(&secpGenTable[i][j].z).Inverse()
				secpGenTable[i][j].x.Mul(&inv).Normalize()
				secpGenTable[i][j].y.Mul(&inv).Normalize()
				secpGenTable[i][j].z.SetInt(1)
			}
			base = rcbDouble(&base)
			base = rcbDouble(&base)
			base = rcbDouble(&base)
			base = rcbDouble(&base)
		}
	})
}

func projInfinity() (p projPoint) { p.y.SetInt(1); return }

func jacobianToProj(j *dsecp.JacobianPoint) projPoint {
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
	var z2 dsecp.FieldVal
	z2.SquareVal(&p.z)
	out.X.Mul2(&p.x, &p.z).Normalize()
	out.Y.Mul2(&p.y, &z2).Normalize()
	out.Z.Set(&p.z).Normalize()
}

func cmovProjPoint(dst, src *projPoint, cond int) {
	var m, db dsecp.FieldVal
	m.SetInt(uint16(cond & 1)) // #nosec G115 -- cond masked to 0 or 1
	db.Set(&dst.x).Negate(1).Add(&src.x).Mul(&m)
	dst.x.Add(&db)
	db.Set(&dst.y).Negate(1).Add(&src.y).Mul(&m)
	dst.y.Add(&db)
	db.Set(&dst.z).Negate(1).Add(&src.z).Mul(&m)
	dst.z.Add(&db)
}

func normProj(p *projPoint) { p.x.Normalize(); p.y.Normalize(); p.z.Normalize() }

// rcbAdd implements Renes-Costello-Batina (2015/1060, Alg. 7): complete projective addition for a = 0, b3 = 21.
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

// rcbDouble implements Renes-Costello-Batina (2015/1060, Alg. 9): exception-free projective doubling for a = 0, b3 = 21.
func rcbDouble(p *projPoint) projPoint {
	var t0, t1, t2, x3, y3, z3 dsecp.FieldVal
	t0.SquareVal(&p.y)
	z3.Add2(&t0, &t0)
	z3.Add(&z3)
	z3.Add(&z3)
	t1.Mul2(&p.y, &p.z)
	t2.SquareVal(&p.z).Mul(&secpB3)
	x3.Mul2(&t2, &z3)
	y3.Add2(&t0, &t2)
	z3.Mul(&t1)
	t1.Add2(&t2, &t2).Add(&t2)
	t0.Add(t1.Negate(3))
	y3.Mul(&t0).Add(&x3)
	t1.Mul2(&p.x, &p.y)
	x3.Mul2(&t0, &t1)
	x3.Add(&x3)
	x3.Normalize()
	y3.Normalize()
	z3.Normalize()
	return projPoint{x: x3, y: y3, z: z3}
}

// ScalarMultConstTime computes out = k * p using a 4-bit fixed-window constant-time algorithm.
func ScalarMultConstTime(k *dsecp.ModNScalar, p, out *dsecp.JacobianPoint) {
	if k == nil || p == nil || out == nil {
		return
	}
	var kb [32]byte
	k.PutBytes(&kb)
	defer Zero32Array(&kb)

	pp := jacobianToProj(p)
	var tbl [16]projPoint
	tbl[0] = projInfinity()
	tbl[1] = pp
	for j := 2; j < 16; j++ {
		tbl[j] = rcbAdd(&tbl[j-1], &pp)
	}
	acc := projInfinity()
	for i := 63; i >= 0; i-- {
		if i < 63 {
			acc = rcbDouble(&acc)
			acc = rcbDouble(&acc)
			acc = rcbDouble(&acc)
			acc = rcbDouble(&acc)
		}
		nib := (kb[31-i/2] >> uint(4*(i&1))) & 0x0f
		sel := tbl[0]
		for j := 1; j < 16; j++ {
			cmovProjPoint(&sel, &tbl[j], subtle.ConstantTimeByteEq(nib, uint8(j)))
			if j&3 == 0 {
				normProj(&sel)
			}
		}
		normProj(&sel)
		acc = rcbAdd(&acc, &sel)
	}
	projToJacobian(&acc, out)
}

// ScalarBaseMultConstTime computes out = k * G using a precomputed 64x16 constant-time table (0 doublings).
func ScalarBaseMultConstTime(k *dsecp.ModNScalar, out *dsecp.JacobianPoint) {
	if k == nil || out == nil {
		return
	}
	initSecpGenTable()
	var kb [32]byte
	k.PutBytes(&kb)
	defer Zero32Array(&kb)

	acc := projInfinity()
	for i := range 64 {
		nib := (kb[31-i/2] >> uint(4*(i&1))) & 0x0f
		sel := secpGenTable[i][0]
		for j := 1; j < 16; j++ {
			cmovProjPoint(&sel, &secpGenTable[i][j], subtle.ConstantTimeByteEq(nib, uint8(j)))
			if j&3 == 0 {
				normProj(&sel)
			}
		}
		normProj(&sel)
		acc = rcbAdd(&acc, &sel)
	}
	projToJacobian(&acc, out)
}
