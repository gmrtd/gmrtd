package primecurve

import (
	"crypto/elliptic"
	"math/big"
)

// ellipticCurve presents a Curve through the interface of crypto/elliptic, whose methods
// cannot return an error. As in the standard library, (0, 0) stands for the point at
// infinity, and Add, Double and ScalarMult panic when given any other point that is not on
// the curve: decode untrusted points with elliptic.Unmarshal, which checks them, first.
type ellipticCurve struct {
	curve *Curve
}

var _ elliptic.Curve = ellipticCurve{}

// Elliptic returns the curve as an elliptic.Curve, for code that still uses crypto/elliptic
// or passes the curve to crypto/ecdsa. Every call on one Curve returns an equal value.
func (c *Curve) Elliptic() elliptic.Curve {
	return ellipticCurve{c}
}

// Params returns the curve's parameters. Its methods must not be used: they assume a = -3.
func (e ellipticCurve) Params() *elliptic.CurveParams {
	return e.curve.params
}

// IsOnCurve reports whether (x, y) is a point on the curve with both coordinates in the
// range [0, p). It is false for (0, 0), the point at infinity.
func (e ellipticCurve) IsOnCurve(x, y *big.Int) bool {
	return e.curve.isOnCurve(x, y)
}

// jacobian converts an affine point for arithmetic. It panics if the point is neither on the
// curve nor (0, 0): the formulas give meaningless results for any other input, and a caller
// that got one from a chip without checking it must not get a shared secret back.
func (e ellipticCurve) jacobian(x, y *big.Int) point {
	if x.Sign() == 0 && y.Sign() == 0 {
		return infinity()
	}
	if !e.curve.isOnCurve(x, y) {
		panic("primecurve: attempted operation on invalid point")
	}
	return point{x, y, big.NewInt(1)}
}

// Add returns the sum of (x1, y1) and (x2, y2).
func (e ellipticCurve) Add(x1, y1, x2, y2 *big.Int) (x, y *big.Int) {
	return e.curve.affine(e.curve.add(e.jacobian(x1, y1), e.jacobian(x2, y2)))
}

// Double returns 2*(x1, y1).
func (e ellipticCurve) Double(x1, y1 *big.Int) (x, y *big.Int) {
	return e.curve.affine(e.curve.double(e.jacobian(x1, y1)))
}

// ScalarMult returns k*(x1, y1), where k is an integer in big-endian form of any length.
func (e ellipticCurve) ScalarMult(x1, y1 *big.Int, k []byte) (x, y *big.Int) {
	return e.curve.affine(e.curve.scalarMult(e.jacobian(x1, y1), k))
}

// ScalarBaseMult returns k*G, where G is the curve's base point and k is an integer in
// big-endian form of any length.
func (e ellipticCurve) ScalarBaseMult(k []byte) (x, y *big.Int) {
	return e.curve.affine(e.curve.scalarMult(e.curve.generator(), k))
}
