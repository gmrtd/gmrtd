// Package primecurve implements the prime-field elliptic curves that gmrtd needs and the Go
// standard library does not provide: the Brainpool curves of RFC 5639 and NIST P-192.
//
// A Curve works on points in the uncompressed encoding of SEC 1 (0x04 || X || Y, each
// coordinate as long as the field). Every operation checks that its input is a point on the
// curve, and returns an error if it is not or if the result is the point at infinity, which
// has no such encoding.
//
// The arithmetic uses math/big and is not constant-time. gmrtd only verifies signatures on
// these curves and only uses private keys that are generated for a single session.
package primecurve

import (
	"crypto/elliptic"
	"errors"
	"math/big"
)

var (
	errEncoding   = errors.New("primecurve: not an uncompressed point of the curve's length")
	errNotOnCurve = errors.New("primecurve: point is not on the curve")
	errInfinity   = errors.New("primecurve: result is the point at infinity")
)

// Curve is the short Weierstrass curve y² = x³ + ax + b over the prime field of params.P.
// elliptic.CurveParams has no field for a, as its own arithmetic assumes a = -3, which does
// not hold for the Brainpool curves.
type Curve struct {
	params *elliptic.CurveParams
	a      *big.Int
	size   int
}

// point is a point in Jacobian coordinates: the affine point (x/z², y/z³), or the point at
// infinity when z is zero.
type point struct {
	x, y, z *big.Int
}

func infinity() point {
	return point{new(big.Int), big.NewInt(1), new(big.Int)}
}

// newCurve builds a curve from hexadecimal parameters. It panics if one is malformed, which
// only a mistake in this package's own constants can cause.
func newCurve(name, p, a, b, gx, gy, n string) *Curve {
	prime := mustHex(p)
	return &Curve{
		params: &elliptic.CurveParams{
			Name:    name,
			BitSize: prime.BitLen(),
			P:       prime,
			N:       mustHex(n),
			B:       mustHex(b),
			Gx:      mustHex(gx),
			Gy:      mustHex(gy),
		},
		a:    mustHex(a),
		size: (prime.BitLen() + 7) / 8,
	}
}

func mustHex(s string) *big.Int {
	v, ok := new(big.Int).SetString(s, 16)
	if !ok {
		panic("primecurve: invalid curve parameter")
	}
	return v
}

// The field operations take and return values in the range [0, p), which lets addition and
// subtraction correct their result with a comparison instead of a division.
func (c *Curve) mulMod(a, b *big.Int) *big.Int {
	r := new(big.Int).Mul(a, b)
	return r.Mod(r, c.params.P)
}

func (c *Curve) addMod(a, b *big.Int) *big.Int {
	r := new(big.Int).Add(a, b)
	if r.Cmp(c.params.P) >= 0 {
		r.Sub(r, c.params.P)
	}
	return r
}

func (c *Curve) subMod(a, b *big.Int) *big.Int {
	r := new(big.Int).Sub(a, b)
	if r.Sign() < 0 {
		r.Add(r, c.params.P)
	}
	return r
}

// isOnCurve reports whether (x, y) is a point on the curve with both coordinates in the
// range [0, p). It is false for (0, 0), which crypto/elliptic uses for the point at infinity.
func (c *Curve) isOnCurve(x, y *big.Int) bool {
	p := c.params.P
	if x.Sign() < 0 || x.Cmp(p) >= 0 || y.Sign() < 0 || y.Cmp(p) >= 0 {
		return false
	}

	rhs := c.addMod(c.mulMod(x, x), c.a)
	rhs = c.addMod(c.mulMod(rhs, x), c.params.B)

	return c.mulMod(y, y).Cmp(rhs) == 0
}

func (c *Curve) generator() point {
	return point{c.params.Gx, c.params.Gy, big.NewInt(1)}
}

func (c *Curve) affine(pt point) (x, y *big.Int) {
	if pt.z.Sign() == 0 {
		return new(big.Int), new(big.Int)
	}

	zInv := new(big.Int).ModInverse(pt.z, c.params.P)
	zInv2 := c.mulMod(zInv, zInv)

	return c.mulMod(pt.x, zInv2), c.mulMod(pt.y, c.mulMod(zInv2, zInv))
}

// double uses the formulas "dbl-2007-bl" of the Explicit-Formulas Database, which hold for
// any a. They also map the point at infinity to itself.
func (c *Curve) double(pt point) point {
	xx := c.mulMod(pt.x, pt.x)
	yy := c.mulMod(pt.y, pt.y)
	yyyy := c.mulMod(yy, yy)
	zz := c.mulMod(pt.z, pt.z)

	t := c.addMod(pt.x, yy)
	s := c.subMod(c.subMod(c.mulMod(t, t), xx), yyyy)
	s = c.addMod(s, s)

	m := c.addMod(c.addMod(xx, xx), xx)
	m = c.addMod(m, c.mulMod(c.a, c.mulMod(zz, zz)))

	x3 := c.subMod(c.mulMod(m, m), c.addMod(s, s))

	yyyy8 := c.addMod(yyyy, yyyy)
	yyyy8 = c.addMod(yyyy8, yyyy8)
	yyyy8 = c.addMod(yyyy8, yyyy8)
	y3 := c.subMod(c.mulMod(m, c.subMod(s, x3)), yyyy8)

	t = c.addMod(pt.y, pt.z)
	z3 := c.subMod(c.subMod(c.mulMod(t, t), yy), zz)

	return point{x3, y3, z3}
}

// add uses the formulas "add-2007-bl" of the Explicit-Formulas Database. They do not cover
// the point at infinity, equal points or opposite points, which are handled first.
func (c *Curve) add(p1, p2 point) point {
	if p1.z.Sign() == 0 {
		return p2
	}
	if p2.z.Sign() == 0 {
		return p1
	}

	z1z1 := c.mulMod(p1.z, p1.z)
	z2z2 := c.mulMod(p2.z, p2.z)
	u1 := c.mulMod(p1.x, z2z2)
	u2 := c.mulMod(p2.x, z1z1)
	s1 := c.mulMod(p1.y, c.mulMod(p2.z, z2z2))
	s2 := c.mulMod(p2.y, c.mulMod(p1.z, z1z1))

	h := c.subMod(u2, u1)
	r := c.subMod(s2, s1)
	if h.Sign() == 0 {
		if r.Sign() == 0 {
			return c.double(p1)
		}
		return infinity()
	}

	i := c.addMod(h, h)
	i = c.mulMod(i, i)
	j := c.mulMod(h, i)
	r = c.addMod(r, r)
	v := c.mulMod(u1, i)

	x3 := c.subMod(c.subMod(c.mulMod(r, r), j), c.addMod(v, v))

	s1j := c.mulMod(s1, j)
	y3 := c.subMod(c.mulMod(r, c.subMod(v, x3)), c.addMod(s1j, s1j))

	t := c.addMod(p1.z, p2.z)
	z3 := c.mulMod(c.subMod(c.subMod(c.mulMod(t, t), z1z1), z2z2), h)

	return point{x3, y3, z3}
}

func (c *Curve) scalarMult(base point, k []byte) point {
	acc := infinity()
	for _, b := range k {
		for bit := 7; bit >= 0; bit-- {
			acc = c.double(acc)
			if b>>bit&1 == 1 {
				acc = c.add(acc, base)
			}
		}
	}
	return acc
}

// reduce bounds the cost of a multiplication, which grows with the scalar's length: a scalar
// longer than the group order is replaced by its value modulo the order.
func (c *Curve) reduce(k []byte) []byte {
	if len(k) <= (c.params.N.BitLen()+7)/8 {
		return k
	}
	v := new(big.Int).SetBytes(k)
	return v.Mod(v, c.params.N).Bytes()
}

func (c *Curve) decode(p []byte) (point, error) {
	if len(p) != 1+2*c.size || p[0] != 4 {
		return point{}, errEncoding
	}

	x := new(big.Int).SetBytes(p[1 : 1+c.size])
	y := new(big.Int).SetBytes(p[1+c.size:])
	if !c.isOnCurve(x, y) {
		return point{}, errNotOnCurve
	}

	return point{x, y, big.NewInt(1)}, nil
}

func (c *Curve) encode(pt point) ([]byte, error) {
	if pt.z.Sign() == 0 {
		return nil, errInfinity
	}

	x, y := c.affine(pt)
	out := make([]byte, 1+2*c.size)
	out[0] = 4
	x.FillBytes(out[1 : 1+c.size])
	y.FillBytes(out[1+c.size:])

	return out, nil
}

// Name returns the curve's name, such as BrainpoolP256r1 or P-192.
func (c *Curve) Name() string {
	return c.params.Name
}

// A returns the coefficient a of the curve equation.
func (c *Curve) A() *big.Int {
	return new(big.Int).Set(c.a)
}

// Validate returns an error unless p is the uncompressed encoding of a point on the curve.
func (c *Curve) Validate(p []byte) error {
	_, err := c.decode(p)
	return err
}

// Add returns the sum of the points p and q.
func (c *Curve) Add(p, q []byte) ([]byte, error) {
	p1, err := c.decode(p)
	if err != nil {
		return nil, err
	}
	p2, err := c.decode(q)
	if err != nil {
		return nil, err
	}
	return c.encode(c.add(p1, p2))
}

// ScalarMult returns k*p, where k is an integer in big-endian form of any length.
func (c *Curve) ScalarMult(p, k []byte) ([]byte, error) {
	base, err := c.decode(p)
	if err != nil {
		return nil, err
	}
	return c.encode(c.scalarMult(base, c.reduce(k)))
}

// ScalarBaseMult returns k*G, where G is the curve's base point and k is an integer in
// big-endian form of any length.
func (c *Curve) ScalarBaseMult(k []byte) ([]byte, error) {
	return c.encode(c.scalarMult(c.generator(), c.reduce(k)))
}
