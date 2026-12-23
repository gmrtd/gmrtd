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

type namedCurve struct {
	name    string
	curve   elliptic.Curve
	bitSize int
}

func allCurves() []namedCurve {
	return []namedCurve{
		{"brainpoolP160r1", BrainpoolP160r1(), 160},
		{"brainpoolP192r1", BrainpoolP192r1(), 192},
		{"brainpoolP224r1", BrainpoolP224r1(), 224},
		{"brainpoolP256r1", BrainpoolP256r1(), 256},
		{"brainpoolP320r1", BrainpoolP320r1(), 320},
		{"brainpoolP384r1", BrainpoolP384r1(), 384},
		{"brainpoolP512r1", BrainpoolP512r1(), 512},
		{"P-192", P192(), 192},
	}
}

func isInfinity(x, y *big.Int) bool {
	return x.Sign() == 0 && y.Sign() == 0
}

func samePoint(x1, y1, x2, y2 *big.Int) bool {
	return x1.Cmp(x2) == 0 && y1.Cmp(y2) == 0
}

// knownAnswer is one ECDH exchange, and optionally an ECDSA signature by party A over msg
// (hashed with SHA-256), computed by an independent implementation.
type knownAnswer struct {
	name           string
	curve          elliptic.Curve
	dA, xA, yA     string
	dB, xB, yB     string
	xZ, yZ         string // yZ is empty where the source only gives the shared x-coordinate
	msg, signature string
}

func (ka knownAnswer) check(t *testing.T) {
	t.Helper()

	c := ka.curve
	xA, yA := new(big.Int).SetBytes(utils.HexToBytes(ka.xA)), new(big.Int).SetBytes(utils.HexToBytes(ka.yA))
	xB, yB := new(big.Int).SetBytes(utils.HexToBytes(ka.xB)), new(big.Int).SetBytes(utils.HexToBytes(ka.yB))

	if x, y := c.ScalarBaseMult(utils.HexToBytes(ka.dA)); !samePoint(x, y, xA, yA) {
		t.Errorf("%s: dA*G = (%X, %X), want (%s, %s)", ka.name, x, y, ka.xA, ka.yA)
	}
	if x, y := c.ScalarBaseMult(utils.HexToBytes(ka.dB)); !samePoint(x, y, xB, yB) {
		t.Errorf("%s: dB*G = (%X, %X), want (%s, %s)", ka.name, x, y, ka.xB, ka.yB)
	}

	xZ := new(big.Int).SetBytes(utils.HexToBytes(ka.xZ))
	x1, y1 := c.ScalarMult(xB, yB, utils.HexToBytes(ka.dA))
	x2, y2 := c.ScalarMult(xA, yA, utils.HexToBytes(ka.dB))
	if x1.Cmp(xZ) != 0 || !samePoint(x1, y1, x2, y2) {
		t.Errorf("%s: shared point (%X, %X) and (%X, %X), want x = %s", ka.name, x1, y1, x2, y2, ka.xZ)
	}
	if ka.yZ != "" && y1.Cmp(new(big.Int).SetBytes(utils.HexToBytes(ka.yZ))) != 0 {
		t.Errorf("%s: shared y = %X, want %s", ka.name, y1, ka.yZ)
	}

	if ka.signature == "" {
		return
	}
	pub := &ecdsa.PublicKey{Curve: c, X: xA, Y: yA}
	digest := sha256.Sum256([]byte(ka.msg))
	if !ecdsa.VerifyASN1(pub, digest[:], utils.HexToBytes(ka.signature)) {
		t.Errorf("%s: signature did not verify", ka.name)
	}
	digest[0] ^= 1
	if ecdsa.VerifyASN1(pub, digest[:], utils.HexToBytes(ka.signature)) {
		t.Errorf("%s: signature verified for another digest", ka.name)
	}
}

func TestCurveParams(t *testing.T) {
	for _, tc := range allCurves() {
		params := tc.curve.Params()

		if params.BitSize != tc.bitSize || params.P.BitLen() != tc.bitSize {
			t.Errorf("%s: BitSize = %d and P has %d bits, want %d", tc.name, params.BitSize, params.P.BitLen(), tc.bitSize)
		}
		if !params.P.ProbablyPrime(32) || !params.N.ProbablyPrime(32) {
			t.Errorf("%s: P and N must both be prime", tc.name)
		}
		if !tc.curve.IsOnCurve(params.Gx, params.Gy) {
			t.Errorf("%s: base point is not on the curve", tc.name)
		}
		if x, y := tc.curve.ScalarBaseMult(params.N.Bytes()); !isInfinity(x, y) {
			t.Errorf("%s: N*G = (%X, %X), want the point at infinity", tc.name, x, y)
		}
	}
}

// A malformed parameter can only be a mistake in this package's constants, which newCurve
// documents as a panic rather than returning a curve that silently computes nonsense.
func TestNewCurveBadParameterPanics(t *testing.T) {
	defer func() {
		if r := recover(); r != "primecurve: invalid curve parameter" {
			t.Errorf("recovered %v, want the invalid parameter panic", r)
		}
	}()

	newCurve("", "FF", "01", "0G", "01", "01", "FF")
}

func TestCurveNames(t *testing.T) {
	for _, tc := range allCurves() {
		want := ""
		if tc.name == "P-192" {
			want = "P-192"
		}
		if got := tc.curve.Params().Name; got != want {
			t.Errorf("%s: Params().Name = %q, want %q", tc.name, got, want)
		}
	}
}

func TestGroupLaw(t *testing.T) {
	zero := new(big.Int)

	for _, tc := range allCurves() {
		c := tc.curve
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

func TestScalarArithmetic(t *testing.T) {
	a, b := big.NewInt(0x1F2E3D4C5B6A7988), big.NewInt(0x0123456789ABCDEF)

	for _, tc := range allCurves() {
		c := tc.curve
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

func TestIsOnCurve(t *testing.T) {
	for _, tc := range allCurves() {
		c := tc.curve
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
func TestInvalidPointPanics(t *testing.T) {
	for _, tc := range allCurves() {
		c := tc.curve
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

func TestResultsDoNotAliasParams(t *testing.T) {
	for _, tc := range allCurves() {
		c := tc.curve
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

// gmrtd reaches these curves through crypto/elliptic and crypto/ecdsa.
func TestStandardLibraryInterop(t *testing.T) {
	for _, tc := range allCurves() {
		c := tc.curve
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
