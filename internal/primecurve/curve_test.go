package primecurve

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"math/big"
	"testing"

	"github.com/gmrtd/gmrtd/utils"
)

type namedCurve struct {
	name    string
	curve   *Curve
	bitSize int
}

func allCurves() []namedCurve {
	return []namedCurve{
		{"BrainpoolP160r1", BrainpoolP160r1(), 160},
		{"BrainpoolP192r1", BrainpoolP192r1(), 192},
		{"BrainpoolP224r1", BrainpoolP224r1(), 224},
		{"BrainpoolP256r1", BrainpoolP256r1(), 256},
		{"BrainpoolP320r1", BrainpoolP320r1(), 320},
		{"BrainpoolP384r1", BrainpoolP384r1(), 384},
		{"BrainpoolP512r1", BrainpoolP512r1(), 512},
		{"P-192", P192(), 192},
	}
}

// encodeXY returns the uncompressed encoding of (x, y) without checking the point.
func encodeXY(c *Curve, x, y *big.Int) []byte {
	out := make([]byte, 1+2*c.size)
	out[0] = 4
	x.FillBytes(out[1 : 1+c.size])
	y.FillBytes(out[1+c.size:])
	return out
}

func basePoint(c *Curve) []byte {
	return encodeXY(c, c.params.Gx, c.params.Gy)
}

func negate(c *Curve, p []byte) []byte {
	y := new(big.Int).SetBytes(p[1+c.size:])
	return encodeXY(c, new(big.Int).SetBytes(p[1:1+c.size]), y.Sub(c.params.P, y))
}

// knownAnswer is one ECDH exchange, and optionally an ECDSA signature by party A over msg
// (hashed with SHA-256), computed by an independent implementation.
type knownAnswer struct {
	name           string
	curve          *Curve
	dA, xA, yA     string
	dB, xB, yB     string
	xZ, yZ         string // yZ is empty where the source only gives the shared x-coordinate
	msg, signature string
}

func (ka knownAnswer) check(t *testing.T) {
	t.Helper()

	c := ka.curve
	pubA := append(append([]byte{4}, utils.HexToBytes(ka.xA)...), utils.HexToBytes(ka.yA)...)
	pubB := append(append([]byte{4}, utils.HexToBytes(ka.xB)...), utils.HexToBytes(ka.yB)...)

	if got, err := c.ScalarBaseMult(utils.HexToBytes(ka.dA)); err != nil || !bytes.Equal(got, pubA) {
		t.Errorf("%s: dA*G = %X (%v), want %X", ka.name, got, err, pubA)
	}
	if got, err := c.ScalarBaseMult(utils.HexToBytes(ka.dB)); err != nil || !bytes.Equal(got, pubB) {
		t.Errorf("%s: dB*G = %X (%v), want %X", ka.name, got, err, pubB)
	}

	shared1, err1 := c.ScalarMult(pubB, utils.HexToBytes(ka.dA))
	shared2, err2 := c.ScalarMult(pubA, utils.HexToBytes(ka.dB))
	if err1 != nil || err2 != nil || !bytes.Equal(shared1, shared2) {
		t.Fatalf("%s: shared points %X (%v) and %X (%v) differ", ka.name, shared1, err1, shared2, err2)
	}
	if x := shared1[1 : 1+c.size]; !bytes.Equal(x, utils.HexToBytes(ka.xZ)) {
		t.Errorf("%s: shared x = %X, want %s", ka.name, x, ka.xZ)
	}
	if y := shared1[1+c.size:]; ka.yZ != "" && !bytes.Equal(y, utils.HexToBytes(ka.yZ)) {
		t.Errorf("%s: shared y = %X, want %s", ka.name, y, ka.yZ)
	}

	// the crypto/elliptic view of the curve must give the same point
	xB, yB := new(big.Int).SetBytes(utils.HexToBytes(ka.xB)), new(big.Int).SetBytes(utils.HexToBytes(ka.yB))
	if x, y := c.Elliptic().ScalarMult(xB, yB, utils.HexToBytes(ka.dA)); !bytes.Equal(encodeXY(c, x, y), shared1) {
		t.Errorf("%s: Elliptic().ScalarMult gives another shared point", ka.name)
	}

	if ka.signature == "" {
		return
	}
	digest := sha256.Sum256([]byte(ka.msg))
	if !c.VerifyECDSAASN1(pubA, digest[:], utils.HexToBytes(ka.signature)) {
		t.Errorf("%s: signature did not verify", ka.name)
	}
	if c.VerifyECDSAASN1(pubB, digest[:], utils.HexToBytes(ka.signature)) {
		t.Errorf("%s: signature verified under another key", ka.name)
	}
	digest[0] ^= 1
	if c.VerifyECDSAASN1(pubA, digest[:], utils.HexToBytes(ka.signature)) {
		t.Errorf("%s: signature verified for another digest", ka.name)
	}
}

func TestCurveParams(t *testing.T) {
	for _, tc := range allCurves() {
		c := tc.curve

		if c.params.BitSize != tc.bitSize || c.params.P.BitLen() != tc.bitSize || c.size != (tc.bitSize+7)/8 {
			t.Errorf("%s: BitSize = %d, P has %d bits and size = %d, want %d bits", tc.name, c.params.BitSize, c.params.P.BitLen(), c.size, tc.bitSize)
		}
		if !c.params.P.ProbablyPrime(32) || !c.params.N.ProbablyPrime(32) {
			t.Errorf("%s: P and N must both be prime", tc.name)
		}
		if err := c.Validate(basePoint(c)); err != nil {
			t.Errorf("%s: base point: %s", tc.name, err)
		}
		if got, err := c.ScalarBaseMult(c.params.N.Bytes()); !errors.Is(err, errInfinity) {
			t.Errorf("%s: N*G = %X (%v), want the point at infinity", tc.name, got, err)
		}
		if c.Name() != tc.name {
			t.Errorf("%s: Name() = %q", tc.name, c.Name())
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

// invalidPoints returns encodings that every operation must reject, with the error expected.
func invalidPoints(c *Curve) []struct {
	name  string
	point []byte
	want  error
} {
	base := basePoint(c)
	gx, gy, p := c.params.Gx, c.params.Gy, c.params.P
	one := big.NewInt(1)

	compressed := append([]byte{2 + byte(gy.Bit(0))}, base[1:1+c.size]...)
	prefixed := func(prefix byte) []byte {
		out := bytes.Clone(base)
		out[0] = prefix
		return out
	}

	return []struct {
		name  string
		point []byte
		want  error
	}{
		{"nil", nil, errEncoding},
		{"empty", []byte{}, errEncoding},
		{"point at infinity", []byte{0}, errEncoding},
		{"compressed", compressed, errEncoding},
		{"compressed prefix at full length", prefixed(2), errEncoding},
		{"hybrid prefix", prefixed(6), errEncoding},
		{"zero prefix", prefixed(0), errEncoding},
		{"one byte short", base[:len(base)-1], errEncoding},
		{"one byte long", append(bytes.Clone(base), 0), errEncoding},
		{"leading zero byte", append([]byte{0}, base...), errEncoding},
		{"all-zero coordinates", encodeXY(c, new(big.Int), new(big.Int)), errNotOnCurve},
		{"y off by one", encodeXY(c, gx, new(big.Int).Add(gy, one)), errNotOnCurve},
		{"x off by one", encodeXY(c, new(big.Int).Add(gx, one), gy), errNotOnCurve},
		{"x equal to p", encodeXY(c, p, gy), errNotOnCurve},
		{"y equal to p", encodeXY(c, gx, p), errNotOnCurve},
		{"coordinates of all ones", bytes.Repeat([]byte{0xFF}, len(base)), errEncoding},
		{"all ones after the prefix", append([]byte{4}, bytes.Repeat([]byte{0xFF}, 2*c.size)...), errNotOnCurve},
	}
}

func TestValidate(t *testing.T) {
	for _, tc := range allCurves() {
		c := tc.curve
		base := basePoint(c)

		if err := c.Validate(base); err != nil {
			t.Errorf("%s: base point: %s", tc.name, err)
		}
		if err := c.Validate(negate(c, base)); err != nil {
			t.Errorf("%s: negated base point: %s", tc.name, err)
		}
		for _, bad := range invalidPoints(c) {
			if err := c.Validate(bad.point); !errors.Is(err, bad.want) {
				t.Errorf("%s: Validate(%s) = %v, want %v", tc.name, bad.name, err, bad.want)
			}
		}
	}
}

// No operation may give a result for a point that is not on the curve: a caller that got one
// from a chip without checking it must not get a shared secret back.
func TestOperationsRejectInvalidPoints(t *testing.T) {
	for _, tc := range allCurves() {
		c := tc.curve
		base := basePoint(c)

		for _, bad := range invalidPoints(c) {
			if got, err := c.Add(bad.point, base); got != nil || !errors.Is(err, bad.want) {
				t.Errorf("%s: Add(%s, G) = %X, %v, want %v", tc.name, bad.name, got, err, bad.want)
			}
			if got, err := c.Add(base, bad.point); got != nil || !errors.Is(err, bad.want) {
				t.Errorf("%s: Add(G, %s) = %X, %v, want %v", tc.name, bad.name, got, err, bad.want)
			}
			if got, err := c.ScalarMult(bad.point, []byte{1}); got != nil || !errors.Is(err, bad.want) {
				t.Errorf("%s: ScalarMult(%s) = %X, %v, want %v", tc.name, bad.name, got, err, bad.want)
			}
			if c.VerifyECDSA(bad.point, []byte{1}, big.NewInt(1), big.NewInt(1)) {
				t.Errorf("%s: VerifyECDSA accepted the key %s", tc.name, bad.name)
			}
		}
	}
}

func TestAdd(t *testing.T) {
	a, b := big.NewInt(0x1F2E3D4C5B6A7988), big.NewInt(0x0123456789ABCDEF)

	for _, tc := range allCurves() {
		c := tc.curve
		base := basePoint(c)

		twoG, err := c.ScalarBaseMult([]byte{2})
		if err != nil {
			t.Fatalf("%s: 2*G: %s", tc.name, err)
		}
		if got, err := c.Add(base, base); err != nil || !bytes.Equal(got, twoG) {
			t.Errorf("%s: G+G = %X (%v), want 2*G", tc.name, got, err)
		}
		if got, err := c.Add(base, negate(c, base)); got != nil || !errors.Is(err, errInfinity) {
			t.Errorf("%s: G+(-G) = %X (%v), want the point at infinity", tc.name, got, err)
		}

		aG, _ := c.ScalarBaseMult(a.Bytes())
		bG, _ := c.ScalarBaseMult(b.Bytes())
		sum, _ := c.ScalarBaseMult(new(big.Int).Add(a, b).Bytes())
		if got, err := c.Add(aG, bG); err != nil || !bytes.Equal(got, sum) {
			t.Errorf("%s: a*G + b*G = %X (%v), want (a+b)*G", tc.name, got, err)
		}
		if got, err := c.Add(bG, aG); err != nil || !bytes.Equal(got, sum) {
			t.Errorf("%s: b*G + a*G = %X (%v), want (a+b)*G", tc.name, got, err)
		}
	}
}

func TestScalarMult(t *testing.T) {
	t.Parallel()

	a, b := big.NewInt(0x1F2E3D4C5B6A7988), big.NewInt(0x0123456789ABCDEF)

	for _, tc := range allCurves() {
		c := tc.curve
		n := c.params.N
		base := basePoint(c)

		if got, err := c.ScalarBaseMult([]byte{1}); err != nil || !bytes.Equal(got, base) {
			t.Errorf("%s: 1*G = %X (%v), want G", tc.name, got, err)
		}
		if got, err := c.ScalarBaseMult(new(big.Int).Sub(n, big.NewInt(1)).Bytes()); err != nil || !bytes.Equal(got, negate(c, base)) {
			t.Errorf("%s: (N-1)*G = %X (%v), want -G", tc.name, got, err)
		}

		aG, _ := c.ScalarBaseMult(a.Bytes())
		bG, _ := c.ScalarBaseMult(b.Bytes())
		product, _ := c.ScalarBaseMult(new(big.Int).Mul(a, b).Bytes())
		if got, err := c.ScalarMult(aG, b.Bytes()); err != nil || !bytes.Equal(got, product) {
			t.Errorf("%s: b*(a*G) = %X (%v), want (a*b)*G", tc.name, got, err)
		}
		if got, err := c.ScalarMult(bG, a.Bytes()); err != nil || !bytes.Equal(got, product) {
			t.Errorf("%s: a*(b*G) = %X (%v), want (a*b)*G", tc.name, got, err)
		}
		if got, err := c.ScalarMult(base, a.Bytes()); err != nil || !bytes.Equal(got, aG) {
			t.Errorf("%s: ScalarMult(G, a) = %X (%v), want a*G", tc.name, got, err)
		}

		// a scalar is taken modulo the group order, whatever its length
		aPlusN := new(big.Int).Add(a, n)
		long := new(big.Int).Lsh(n, 4096)
		long.Add(long, a)
		equivalent := map[string][]byte{
			"a+N":                aPlusN.Bytes(),
			"leading zero bytes": append([]byte{0, 0}, a.Bytes()...),
			"a + N*2^4096":       long.Bytes(),
		}
		for name, k := range equivalent {
			if got, err := c.ScalarBaseMult(k); err != nil || !bytes.Equal(got, aG) {
				t.Errorf("%s: ScalarBaseMult(%s) = %X (%v), want a*G", tc.name, name, got, err)
			}
			if got, err := c.ScalarMult(base, k); err != nil || !bytes.Equal(got, aG) {
				t.Errorf("%s: ScalarMult(G, %s) = %X (%v), want a*G", tc.name, name, got, err)
			}
		}

		zero := map[string][]byte{
			"nil":           nil,
			"empty":         {},
			"zero":          {0},
			"zero bytes":    {0, 0, 0},
			"N":             n.Bytes(),
			"N with zeros":  append([]byte{0}, n.Bytes()...),
			"a multiple of": new(big.Int).Lsh(n, 4096).Bytes(),
		}
		for name, k := range zero {
			if got, err := c.ScalarBaseMult(k); got != nil || !errors.Is(err, errInfinity) {
				t.Errorf("%s: ScalarBaseMult(%s) = %X (%v), want the point at infinity", tc.name, name, got, err)
			}
			if got, err := c.ScalarMult(aG, k); got != nil || !errors.Is(err, errInfinity) {
				t.Errorf("%s: ScalarMult(%s) = %X (%v), want the point at infinity", tc.name, name, got, err)
			}
		}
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

func TestResultsDoNotAliasInput(t *testing.T) {
	for _, tc := range allCurves() {
		c := tc.curve
		base := basePoint(c)
		want := bytes.Clone(base)

		for _, op := range []func() ([]byte, error){
			func() ([]byte, error) { return c.ScalarBaseMult([]byte{1}) },
			func() ([]byte, error) { return c.ScalarMult(base, []byte{1}) },
		} {
			got, err := op()
			if err != nil {
				t.Fatalf("%s: %s", tc.name, err)
			}
			clear(got)
		}

		if again, err := c.ScalarBaseMult([]byte{1}); err != nil || !bytes.Equal(again, want) || !bytes.Equal(base, want) {
			t.Errorf("%s: changing a result changed the base point", tc.name)
		}
	}
}
