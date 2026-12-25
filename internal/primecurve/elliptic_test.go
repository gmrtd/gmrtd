package primecurve

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"math/big"
	"testing"

	"github.com/gmrtd/gmrtd/utils"
)

// This file tests the crypto/elliptic view of the curves (see elliptic.go), which gmrtd keeps
// for callers of its deprecated functions. Its subject is the deprecated API, so every test
// here has to call it.
//
//lint:file-ignore SA1019 the crypto/elliptic view under test is the deprecated API itself

func isInfinity(x, y *big.Int) bool {
	return x.Sign() == 0 && y.Sign() == 0
}

func samePoint(x1, y1, x2, y2 *big.Int) bool {
	return x1.Cmp(x2) == 0 && y1.Cmp(y2) == 0
}

func TestEllipticIsStable(t *testing.T) {
	for _, tc := range allCurves() {
		first, second := tc.curve.Elliptic(), tc.curve.Elliptic()
		if first != second {
			t.Errorf("%s: Elliptic returned two different curves", tc.name)
		}
		if got := first.Params().Name; got != tc.name {
			t.Errorf("%s: Params().Name = %q", tc.name, got)
		}
	}
}

func TestEllipticGroupLaw(t *testing.T) {
	zero := new(big.Int)

	for _, tc := range allCurves() {
		c := tc.curve.Elliptic()
		gx, gy, n := c.Params().Gx, c.Params().Gy, c.Params().N

		twoX, twoY := c.ScalarBaseMult([]byte{2})
		if x, y := c.Double(gx, gy); !samePoint(x, y, twoX, twoY) {
			t.Errorf("%s: Double(G) differs from 2*G", tc.name)
		}
		if x, y := c.Add(gx, gy, gx, gy); !samePoint(x, y, twoX, twoY) {
			t.Errorf("%s: G+G differs from 2*G", tc.name)
		}
		if x, y := c.Add(gx, gy, zero, zero); !samePoint(x, y, gx, gy) {
			t.Errorf("%s: G+infinity differs from G", tc.name)
		}
		if x, y := c.Add(zero, zero, gx, gy); !samePoint(x, y, gx, gy) {
			t.Errorf("%s: infinity+G differs from G", tc.name)
		}
		if x, y := c.Add(zero, zero, zero, zero); !isInfinity(x, y) {
			t.Errorf("%s: infinity+infinity is not the point at infinity", tc.name)
		}
		if x, y := c.Double(zero, zero); !isInfinity(x, y) {
			t.Errorf("%s: Double(infinity) is not the point at infinity", tc.name)
		}

		negX, negY := c.ScalarBaseMult(new(big.Int).Sub(n, big.NewInt(1)).Bytes())
		if negX.Cmp(gx) != 0 || new(big.Int).Add(negY, gy).Cmp(c.Params().P) != 0 {
			t.Errorf("%s: (N-1)*G is not -G", tc.name)
		}
		if x, y := c.Add(negX, negY, gx, gy); !isInfinity(x, y) {
			t.Errorf("%s: -G+G is not the point at infinity", tc.name)
		}

		for _, k := range [][]byte{nil, {}, {0}, {0, 0, 0}} {
			if x, y := c.ScalarMult(gx, gy, k); !isInfinity(x, y) {
				t.Errorf("%s: %x*G is not the point at infinity", tc.name, k)
			}
		}
		if x, y := c.ScalarMult(zero, zero, []byte{0x12, 0x34}); !isInfinity(x, y) {
			t.Errorf("%s: k*infinity is not the point at infinity", tc.name)
		}
	}
}

func TestEllipticScalarArithmetic(t *testing.T) {
	a, b := big.NewInt(0x1F2E3D4C5B6A7988), big.NewInt(0x0123456789ABCDEF)

	for _, tc := range allCurves() {
		c := tc.curve.Elliptic()
		n := c.Params().N

		ax, ay := c.ScalarBaseMult(a.Bytes())
		bx, by := c.ScalarBaseMult(b.Bytes())

		sumX, sumY := c.ScalarBaseMult(new(big.Int).Add(a, b).Bytes())
		if x, y := c.Add(ax, ay, bx, by); !samePoint(x, y, sumX, sumY) {
			t.Errorf("%s: a*G + b*G differs from (a+b)*G", tc.name)
		}

		prodX, prodY := c.ScalarBaseMult(new(big.Int).Mul(a, b).Bytes())
		if x, y := c.ScalarMult(ax, ay, b.Bytes()); !samePoint(x, y, prodX, prodY) {
			t.Errorf("%s: b*(a*G) differs from (a*b)*G", tc.name)
		}
		if x, y := c.ScalarMult(bx, by, a.Bytes()); !samePoint(x, y, prodX, prodY) {
			t.Errorf("%s: a*(b*G) differs from (a*b)*G", tc.name)
		}

		// scalars are not reduced by callers: one above the group order, or with leading
		// zero bytes, must give the same point
		if x, y := c.ScalarBaseMult(new(big.Int).Add(a, n).Bytes()); !samePoint(x, y, ax, ay) {
			t.Errorf("%s: (a+N)*G differs from a*G", tc.name)
		}
		if x, y := c.ScalarBaseMult(append([]byte{0, 0}, a.Bytes()...)); !samePoint(x, y, ax, ay) {
			t.Errorf("%s: a scalar with leading zero bytes gives another point", tc.name)
		}
	}
}

func TestEllipticIsOnCurve(t *testing.T) {
	for _, tc := range allCurves() {
		c := tc.curve.Elliptic()
		gx, gy, p := c.Params().Gx, c.Params().Gy, c.Params().P
		one := big.NewInt(1)

		testCases := []struct {
			name string
			x, y *big.Int
			want bool
		}{
			{"base point", gx, gy, true},
			{"negated base point", gx, new(big.Int).Sub(p, gy), true},
			{"point at infinity", new(big.Int), new(big.Int), false},
			{"y off by one", gx, new(big.Int).Add(gy, one), false},
			{"x off by one", new(big.Int).Add(gx, one), gy, false},
			{"x not reduced", new(big.Int).Add(gx, p), gy, false},
			{"y not reduced", gx, new(big.Int).Add(gy, p), false},
			{"x equal to p", p, gy, false},
			{"negative x", new(big.Int).Neg(gx), gy, false},
			{"negative y", gx, new(big.Int).Neg(gy), false},
		}
		for _, point := range testCases {
			if got := c.IsOnCurve(point.x, point.y); got != point.want {
				t.Errorf("%s: IsOnCurve(%s) = %t, want %t", tc.name, point.name, got, point.want)
			}
		}
	}
}

// A point that is not on the curve must never produce a result: these methods have no error
// to return, so the documented contract is a panic, as for the standard library's curves.
func TestEllipticInvalidPointPanics(t *testing.T) {
	for _, tc := range allCurves() {
		c := tc.curve.Elliptic()
		gx, gy := c.Params().Gx, c.Params().Gy
		badY := new(big.Int).Add(gy, big.NewInt(1))

		testCases := []struct {
			name string
			call func()
		}{
			{"Add (first)", func() { c.Add(gx, badY, gx, gy) }},
			{"Add (second)", func() { c.Add(gx, gy, gx, badY) }},
			{"Double", func() { c.Double(gx, badY) }},
			{"ScalarMult", func() { c.ScalarMult(gx, badY, []byte{1}) }},
			{"ScalarMult (not reduced)", func() { c.ScalarMult(new(big.Int).Add(gx, c.Params().P), gy, []byte{1}) }},
		}
		for _, op := range testCases {
			func() {
				defer func() {
					if r := recover(); r != "primecurve: attempted operation on invalid point" {
						t.Errorf("%s: %s recovered %v, want the invalid point panic", tc.name, op.name, r)
					}
				}()
				op.call()
			}()
		}
	}
}

func TestEllipticResultsDoNotAliasParams(t *testing.T) {
	for _, tc := range allCurves() {
		c := tc.curve.Elliptic()
		wantX := new(big.Int).Set(c.Params().Gx)

		x, y := c.ScalarBaseMult([]byte{1})
		x.SetInt64(7)
		y.SetInt64(7)
		x, y = c.Add(c.Params().Gx, c.Params().Gy, new(big.Int), new(big.Int))
		x.SetInt64(7)
		y.SetInt64(7)

		if c.Params().Gx.Cmp(wantX) != 0 || !c.IsOnCurve(c.Params().Gx, c.Params().Gy) {
			t.Errorf("%s: changing a result changed the base point", tc.name)
		}
	}
}

// The deprecated functions of cryptoutils and cms still hand these curves to crypto/elliptic
// and crypto/ecdsa.
func TestStandardLibraryInterop(t *testing.T) {
	for _, tc := range allCurves() {
		c := tc.curve.Elliptic()
		size := (tc.bitSize + 7) / 8

		priv1, x1, y1, err := elliptic.GenerateKey(c, rand.Reader)
		if err != nil {
			t.Fatalf("%s: GenerateKey error: %s", tc.name, err)
		}
		priv2, x2, y2, err := elliptic.GenerateKey(c, rand.Reader)
		if err != nil {
			t.Fatalf("%s: GenerateKey error: %s", tc.name, err)
		}

		encoded := elliptic.Marshal(c, x1, y1)
		if len(encoded) != 1+2*size {
			t.Errorf("%s: encoded point is %d bytes, want %d", tc.name, len(encoded), 1+2*size)
		}
		if x, y := elliptic.Unmarshal(c, encoded); x == nil || !samePoint(x, y, x1, y1) {
			t.Errorf("%s: point does not survive Marshal and Unmarshal", tc.name)
		}

		offCurve := bytes.Clone(encoded)
		offCurve[len(offCurve)-1] ^= 1
		if x, _ := elliptic.Unmarshal(c, offCurve); x != nil {
			t.Errorf("%s: Unmarshal accepted a point that is not on the curve", tc.name)
		}
		if x, _ := elliptic.Unmarshal(c, encoded[:len(encoded)-1]); x != nil {
			t.Errorf("%s: Unmarshal accepted a truncated point", tc.name)
		}

		sx1, sy1 := c.ScalarMult(x2, y2, priv1)
		sx2, sy2 := c.ScalarMult(x1, y1, priv2)
		if isInfinity(sx1, sy1) || !samePoint(sx1, sy1, sx2, sy2) {
			t.Errorf("%s: key agreement gives different points", tc.name)
		}

		key := &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: c, X: x1, Y: y1}, D: new(big.Int).SetBytes(priv1)}
		digest := sha256.Sum256([]byte(tc.name))
		sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
		if err != nil {
			t.Fatalf("%s: SignASN1 error: %s", tc.name, err)
		}
		if !ecdsa.VerifyASN1(&key.PublicKey, digest[:], sig) {
			t.Errorf("%s: signature did not verify", tc.name)
		}
		if ecdsa.VerifyASN1(&ecdsa.PublicKey{Curve: c, X: x2, Y: y2}, digest[:], sig) {
			t.Errorf("%s: signature verified under another key", tc.name)
		}
	}
}

// checkElliptic checks that the crypto/elliptic view of the curve gives the shared point that
// check computed.
func (ka knownAnswer) checkElliptic(t *testing.T, shared []byte) {
	t.Helper()

	c := ka.curve
	xB, yB := new(big.Int).SetBytes(utils.HexToBytes(ka.xB)), new(big.Int).SetBytes(utils.HexToBytes(ka.yB))
	if x, y := c.Elliptic().ScalarMult(xB, yB, utils.HexToBytes(ka.dA)); !bytes.Equal(encodeXY(c, x, y), shared) {
		t.Errorf("%s: Elliptic().ScalarMult gives another shared point", ka.name)
	}
}

// The deprecated crypto/elliptic view and the checked operations share their arithmetic but
// not their handling of scalars and points.
func TestOperationsMatchElliptic(t *testing.T) {
	t.Parallel()

	for _, tc := range allCurves() {
		c := tc.curve
		legacy := c.Elliptic()

		for range 2 {
			k1, k2 := make([]byte, c.size+1), make([]byte, c.size)
			rand.Read(k1)
			rand.Read(k2)

			x1, y1 := legacy.ScalarBaseMult(k1)
			p1, err := c.ScalarBaseMult(k1)
			if err != nil || !bytes.Equal(p1, encodeXY(c, x1, y1)) {
				t.Fatalf("%s: ScalarBaseMult(%X) = %X (%v), want (%X, %X)", tc.name, k1, p1, err, x1, y1)
			}

			x2, y2 := legacy.ScalarMult(x1, y1, k2)
			p2, err := c.ScalarMult(p1, k2)
			if err != nil || !bytes.Equal(p2, encodeXY(c, x2, y2)) {
				t.Fatalf("%s: ScalarMult(%X) = %X (%v), want (%X, %X)", tc.name, k2, p2, err, x2, y2)
			}

			x3, y3 := legacy.Add(x1, y1, x2, y2)
			if p3, err := c.Add(p1, p2); err != nil || !bytes.Equal(p3, encodeXY(c, x3, y3)) {
				t.Fatalf("%s: Add = %X (%v), want (%X, %X)", tc.name, p3, err, x3, y3)
			}
		}
	}
}
