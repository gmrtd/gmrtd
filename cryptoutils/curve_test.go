package cryptoutils

import (
	"bytes"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/asn1"
	"math/big"
	"strings"
	"testing"
)

type namedCurve struct {
	name      string
	curve     *Curve
	fieldBits int
	orderBits int
}

func allCurves() []namedCurve {
	return []namedCurve{
		{"P-192", P192(), 192, 192},
		{"P-224", P224(), 224, 224},
		{"P-256", P256(), 256, 256},
		{"P-384", P384(), 384, 384},
		{"P-521", P521(), 521, 521},
		{"BrainpoolP160r1", BrainpoolP160r1(), 160, 160},
		{"BrainpoolP192r1", BrainpoolP192r1(), 192, 192},
		{"BrainpoolP224r1", BrainpoolP224r1(), 224, 224},
		{"BrainpoolP256r1", BrainpoolP256r1(), 256, 256},
		{"BrainpoolP320r1", BrainpoolP320r1(), 320, 320},
		{"BrainpoolP384r1", BrainpoolP384r1(), 384, 384},
		{"BrainpoolP512r1", BrainpoolP512r1(), 512, 512},
	}
}

// mustBasePoint returns the curve's base point.
func mustBasePoint(tb testing.TB, curve *Curve) *EcPoint {
	tb.Helper()

	base, err := curve.ScalarBaseMult([]byte{1})
	if err != nil {
		tb.Fatalf("%s: base point: %s", curve, err)
	}
	return base
}

// mustEncodeBasePoint returns the uncompressed encoding of the curve's base point.
func mustEncodeBasePoint(tb testing.TB, curve *Curve) []byte {
	tb.Helper()

	encoded, err := curve.EncodePoint(mustBasePoint(tb, curve))
	if err != nil {
		tb.Fatalf("%s: encoding the base point: %s", curve, err)
	}
	return encoded
}

func negatePoint(curve *Curve, point *EcPoint) *EcPoint {
	return &EcPoint{X: new(big.Int).Set(point.X), Y: new(big.Int).Sub(curve.prime, point.Y)}
}

// testScalar returns a scalar that is valid for every curve and depends on seed.
func testScalar(seed string) []byte {
	digest := sha256.Sum256([]byte(seed))
	return digest[:19]
}

func TestCurves(t *testing.T) {
	testCases := allCurves()

	curves := Curves()
	if len(curves) != len(testCases) {
		t.Fatalf("Curves() has %d curves, want %d", len(curves), len(testCases))
	}

	for i, tc := range testCases {
		c := tc.curve

		if c != curves[i] {
			t.Errorf("%s: Curves()[%d] is %s", tc.name, i, curves[i])
		}
		if c.Name() != tc.name || c.String() != tc.name {
			t.Errorf("%s: Name() = %q, String() = %q", tc.name, c.Name(), c.String())
		}
		if c.Prime().BitLen() != tc.fieldBits || c.OrderBits() != tc.orderBits || c.Order().BitLen() != tc.orderBits {
			t.Errorf("%s: field of %d bits and order of %d bits, want %d and %d", tc.name, c.Prime().BitLen(), c.OrderBits(), tc.fieldBits, tc.orderBits)
		}
		if c.fieldSize != (tc.fieldBits+7)/8 || c.orderSize != (tc.orderBits+7)/8 {
			t.Errorf("%s: fieldSize = %d, orderSize = %d", tc.name, c.fieldSize, c.orderSize)
		}

		// the base point satisfies y² = x³ + ax + b
		a, b := c.Coefficients()
		rhs := new(big.Int).Mul(c.params.Gx, c.params.Gx)
		rhs.Add(rhs, a).Mul(rhs, c.params.Gx).Add(rhs, b).Mod(rhs, c.Prime())
		if lhs := new(big.Int).Mul(c.params.Gy, c.params.Gy); lhs.Mod(lhs, c.Prime()).Cmp(rhs) != 0 {
			t.Errorf("%s: base point does not satisfy the equation with the coefficients", tc.name)
		}

		// callers may change what they are given without changing the curve
		c.Prime().SetInt64(1)
		c.Order().SetInt64(1)
		a.SetInt64(1)
		b.SetInt64(1)
		if a, b = c.Coefficients(); a.BitLen() == 1 || b.BitLen() == 1 {
			t.Errorf("%s: changing the result of Coefficients changed the curve", tc.name)
		}
		if c.Prime().BitLen() != tc.fieldBits || c.OrderBits() != tc.orderBits {
			t.Errorf("%s: changing the result of Prime or Order changed the curve", tc.name)
		}
	}

	clear(curves)
	if again := Curves(); len(again) != len(testCases) || again[0] != P192() {
		t.Errorf("changing the result of Curves changed the list of curves")
	}
}

func TestCurvesAreSingletons(t *testing.T) {
	constructors := []func() *Curve{
		P192, P224, P256, P384, P521,
		BrainpoolP160r1, BrainpoolP192r1, BrainpoolP224r1, BrainpoolP256r1,
		BrainpoolP320r1, BrainpoolP384r1, BrainpoolP512r1,
	}

	seen := map[*Curve]bool{}
	for i, constructor := range constructors {
		first, second := constructor(), constructor()
		if first != second {
			t.Errorf("constructor %d returned two different curves", i)
		}
		if seen[first] {
			t.Errorf("constructor %d returned another constructor's curve", i)
		}
		seen[first] = true
	}
}

// foreignCurve is a curve that only has parameters, as another package's implementation of
// elliptic.Curve would look to CurveFromElliptic.
type foreignCurve struct {
	elliptic.Curve
	params *elliptic.CurveParams
}

func (f foreignCurve) Params() *elliptic.CurveParams { return f.params }

func TestCurveFromElliptic(t *testing.T) {
	for _, tc := range allCurves() {
		if got := CurveFromElliptic(tc.curve.Elliptic()); got != tc.curve {
			t.Errorf("%s: CurveFromElliptic(Elliptic()) = %v", tc.name, got)
		}

		// another implementation of the same curve is the same curve
		copied := *tc.curve.Elliptic().Params()
		if got := CurveFromElliptic(foreignCurve{params: &copied}); got != tc.curve {
			t.Errorf("%s: CurveFromElliptic(copy) = %v", tc.name, got)
		}
	}

	p256 := elliptic.P256().Params()
	changed := func(change func(params *elliptic.CurveParams)) elliptic.Curve {
		params := *p256
		change(&params)
		return foreignCurve{params: &params}
	}

	testCases := []struct {
		name  string
		curve elliptic.Curve
		want  *Curve
	}{
		{"P-224 of the standard library", elliptic.P224(), P224()},
		{"P-256 of the standard library", elliptic.P256(), P256()},
		{"P-384 of the standard library", elliptic.P384(), P384()},
		{"P-521 of the standard library", elliptic.P521(), P521()},
		{"nil", nil, nil},
		{"no parameters", foreignCurve{}, nil},
		{"empty parameters", foreignCurve{params: &elliptic.CurveParams{}}, nil},
		{"another base point", changed(func(p *elliptic.CurveParams) { p.Gx = big.NewInt(1) }), nil},
		{"another coefficient b", changed(func(p *elliptic.CurveParams) { p.B = big.NewInt(7) }), nil},
		{"another order", changed(func(p *elliptic.CurveParams) { p.N = elliptic.P224().Params().N }), nil},
		{"another prime", changed(func(p *elliptic.CurveParams) { p.P = elliptic.P384().Params().P }), nil},
		{"missing order", changed(func(p *elliptic.CurveParams) { p.N = nil }), nil},
		{"another name only", changed(func(p *elliptic.CurveParams) { p.Name = "other" }), P256()},
	}
	for _, tc := range testCases {
		if got := CurveFromElliptic(tc.curve); got != tc.want {
			t.Errorf("%s: CurveFromElliptic = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestCurveDecodePoint(t *testing.T) {
	t.Parallel()

	for _, tc := range allCurves() {
		c := tc.curve
		base := mustBasePoint(t, c)

		encoded, err := c.EncodePoint(base)
		if err != nil {
			t.Fatalf("%s: EncodePoint: %s", tc.name, err)
		}
		if len(encoded) != 1+2*c.fieldSize || encoded[0] != 4 {
			t.Errorf("%s: encoded point %X is not an uncompressed point of the field's length", tc.name, encoded)
		}
		if decoded, err := c.DecodePoint(encoded); err != nil || !decoded.Equal(*base) {
			t.Errorf("%s: DecodePoint(EncodePoint(G)) = %v (%v), want %v", tc.name, decoded, err, base)
		}

		offCurve := bytes.Clone(encoded)
		offCurve[len(offCurve)-1] ^= 1
		prefixed := func(prefix byte) []byte {
			out := bytes.Clone(encoded)
			out[0] = prefix
			return out
		}

		malformed := map[string][]byte{
			"nil":                   nil,
			"empty":                 {},
			"point at infinity":     {0},
			"random bytes":          {0x04, 0x01, 0x02, 0x03, 0x04},
			"truncated":             encoded[:len(encoded)-1],
			"one byte long":         append(bytes.Clone(encoded), 0),
			"compressed":            append([]byte{2 + byte(base.Y.Bit(0))}, encoded[1:1+c.fieldSize]...),
			"compressed prefix":     prefixed(3),
			"hybrid prefix":         prefixed(7),
			"unknown prefix":        prefixed(5),
			"not on the curve":      offCurve,
			"all-zero coordinates":  append([]byte{4}, make([]byte, 2*c.fieldSize)...),
			"coordinates above p":   append([]byte{4}, bytes.Repeat([]byte{0xFF}, 2*c.fieldSize)...),
			"another curve's point": pointOfAnotherCurve(t, c),
		}
		for name, data := range malformed {
			if point, err := c.DecodePoint(data); point != nil || err == nil {
				t.Errorf("%s: DecodePoint(%s) = %v, %v, want an error", tc.name, name, point, err)
			}
		}
	}
}

// pointOfAnotherCurve returns the base point of a curve whose field has the same length as
// curve's, or of any other curve if there is none.
func pointOfAnotherCurve(t *testing.T, curve *Curve) []byte {
	t.Helper()

	other := P256()
	for _, candidate := range Curves() {
		if candidate != curve && candidate.fieldSize == curve.fieldSize {
			other = candidate
		}
	}
	if other == curve {
		other = P384()
	}

	encoded, err := other.EncodePoint(mustBasePoint(t, other))
	if err != nil {
		t.Fatalf("%s: EncodePoint: %s", other, err)
	}
	return encoded
}

// invalidPoints returns points that every operation must reject.
func invalidPoints(curve *Curve, base *EcPoint) map[string]*EcPoint {
	tooLong := new(big.Int).Lsh(big.NewInt(1), uint(curve.fieldSize*8))

	return map[string]*EcPoint{
		"nil":                   nil,
		"no coordinates":        {},
		"no x":                  {Y: base.Y},
		"no y":                  {X: base.X},
		"point at infinity":     {X: new(big.Int), Y: new(big.Int)},
		"y off by one":          {X: base.X, Y: new(big.Int).Add(base.Y, big.NewInt(1))},
		"x off by one":          {X: new(big.Int).Add(base.X, big.NewInt(1)), Y: base.Y},
		"negative x":            {X: new(big.Int).Neg(base.X), Y: base.Y},
		"negative y":            {X: base.X, Y: new(big.Int).Neg(base.Y)},
		"x not reduced":         {X: new(big.Int).Add(base.X, curve.prime), Y: base.Y},
		"x longer than a field": {X: tooLong, Y: base.Y},
		"y longer than a field": {X: base.X, Y: tooLong},
	}
}

// A point that is not on the curve must never produce a result: an attacker who can make
// the terminal multiply one learns about the terminal's private key from the product.
func TestCurveRejectsInvalidPoints(t *testing.T) {
	t.Parallel()

	for _, tc := range allCurves() {
		c := tc.curve
		base := mustBasePoint(t, c)

		for name, bad := range invalidPoints(c, base) {
			if got, err := c.EncodePoint(bad); got != nil || err == nil {
				t.Errorf("%s: EncodePoint(%s) = %X, %v", tc.name, name, got, err)
			}
			if got, err := c.Add(bad, base); got != nil || err == nil {
				t.Errorf("%s: Add(%s, G) = %v, %v", tc.name, name, got, err)
			}
			if got, err := c.Add(base, bad); got != nil || err == nil {
				t.Errorf("%s: Add(G, %s) = %v, %v", tc.name, name, got, err)
			}
			if got, err := c.ScalarMult(bad, []byte{2}); got != nil || err == nil {
				t.Errorf("%s: ScalarMult(%s) = %v, %v", tc.name, name, got, err)
			}
			if got, err := c.SharedSecret([]byte{2}, bad); got != nil || err == nil {
				t.Errorf("%s: SharedSecret(%s) = %X, %v", tc.name, name, got, err)
			}
			if c.VerifyECDSA(bad, []byte{1}, big.NewInt(1), big.NewInt(1)) {
				t.Errorf("%s: VerifyECDSA accepted the key %s", tc.name, name)
			}
			if c.VerifyECDSAASN1(bad, []byte{1}, []byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01}) {
				t.Errorf("%s: VerifyECDSAASN1 accepted the key %s", tc.name, name)
			}
		}
	}
}

func TestCurveArithmetic(t *testing.T) {
	t.Parallel()

	for _, tc := range allCurves() {
		c := tc.curve
		base := mustBasePoint(t, c)
		a, b := testScalar("a"), testScalar("b")

		aG, err := c.ScalarBaseMult(a)
		if err != nil {
			t.Fatalf("%s: a*G: %s", tc.name, err)
		}
		bG, err := c.ScalarBaseMult(b)
		if err != nil {
			t.Fatalf("%s: b*G: %s", tc.name, err)
		}

		if got, err := c.ScalarMult(base, a); err != nil || !got.Equal(*aG) {
			t.Errorf("%s: ScalarMult(G, a) = %v (%v), want a*G", tc.name, got, err)
		}

		sum := new(big.Int).Add(new(big.Int).SetBytes(a), new(big.Int).SetBytes(b))
		wantSum, _ := c.ScalarBaseMult(sum.Bytes())
		if got, err := c.Add(aG, bG); err != nil || !got.Equal(*wantSum) {
			t.Errorf("%s: a*G + b*G = %v (%v), want (a+b)*G", tc.name, got, err)
		}

		product := new(big.Int).Mul(new(big.Int).SetBytes(a), new(big.Int).SetBytes(b))
		wantProduct, _ := c.ScalarBaseMult(product.Bytes())
		if got, err := c.ScalarMult(aG, b); err != nil || !got.Equal(*wantProduct) {
			t.Errorf("%s: b*(a*G) = %v (%v), want (a*b)*G", tc.name, got, err)
		}

		if got, err := c.Add(base, base); err != nil {
			t.Errorf("%s: G+G: %s", tc.name, err)
		} else if twoG, _ := c.ScalarBaseMult([]byte{2}); !got.Equal(*twoG) {
			t.Errorf("%s: G+G = %v, want 2*G", tc.name, got)
		}

		// results at the point at infinity are errors
		if got, err := c.Add(base, negatePoint(c, base)); got != nil || err == nil {
			t.Errorf("%s: G+(-G) = %v, %v, want an error", tc.name, got, err)
		}
		for name, k := range map[string][]byte{"nil": nil, "zero": {0}, "the order": c.order.Bytes(), "twice the order": new(big.Int).Lsh(c.order, 1).Bytes()} {
			if got, err := c.ScalarBaseMult(k); got != nil || err == nil {
				t.Errorf("%s: ScalarBaseMult(%s) = %v, %v, want an error", tc.name, name, got, err)
			}
			if got, err := c.ScalarMult(aG, k); got != nil || err == nil {
				t.Errorf("%s: ScalarMult(%s) = %v, %v, want an error", tc.name, name, got, err)
			}
			if got, err := c.SharedSecret(k, aG); got != nil || err == nil {
				t.Errorf("%s: SharedSecret(%s) = %X, %v, want an error", tc.name, name, got, err)
			}
		}

		// a scalar is taken modulo the order
		aPlusN := new(big.Int).Add(new(big.Int).SetBytes(a), c.order)
		if got, err := c.ScalarBaseMult(aPlusN.Bytes()); err != nil || !got.Equal(*aG) {
			t.Errorf("%s: (a+N)*G = %v (%v), want a*G", tc.name, got, err)
		}
		if got, err := c.ScalarBaseMult(append(make([]byte, 100), a...)); err != nil || !got.Equal(*aG) {
			t.Errorf("%s: a with leading zero bytes gives %v (%v), want a*G", tc.name, got, err)
		}
	}
}

// The operations must agree with the deprecated functions that they replace.
func TestCurveMatchesDeprecatedFunctions(t *testing.T) {
	t.Parallel()

	for _, tc := range allCurves() {
		c := tc.curve
		legacy := c.Elliptic()

		local := KeyGeneratorEc(legacy)
		remote, err := c.GenerateKey()
		if err != nil {
			t.Fatalf("%s: GenerateKey: %s", tc.name, err)
		}

		encoded, err := c.EncodePoint(local.Pub)
		if err != nil || !bytes.Equal(encoded, EncodeX962EcPoint(legacy, local.Pub)) {
			t.Errorf("%s: EncodePoint = %X (%v), EncodeX962EcPoint = %X", tc.name, encoded, err, EncodeX962EcPoint(legacy, local.Pub))
		}
		oldPoint, oldErr := DecodeX962EcPoint(legacy, encoded)
		if point, err := c.DecodePoint(encoded); err != nil || oldErr != nil || !point.Equal(*oldPoint) {
			t.Errorf("%s: DecodePoint = %v (%v), DecodeX962EcPoint = %v (%v)", tc.name, point, err, oldPoint, oldErr)
		}

		if got, err := c.ScalarMult(remote.Pub, local.Pri); err != nil || !got.Equal(*DoEcDh(local.Pri, remote.Pub, legacy)) {
			t.Errorf("%s: ScalarMult = %v (%v), DoEcDh = %v", tc.name, got, err, DoEcDh(local.Pri, remote.Pub, legacy))
		}

		secret, err := c.SharedSecret(local.Pri, remote.Pub)
		if err != nil || !bytes.Equal(secret, EcDhSharedSecret(local.Pri, remote.Pub, legacy)) {
			t.Errorf("%s: SharedSecret = %X (%v), EcDhSharedSecret = %X", tc.name, secret, err, EcDhSharedSecret(local.Pri, remote.Pub, legacy))
		}
		if other, err := c.SharedSecret(remote.Pri, local.Pub); err != nil || !bytes.Equal(other, secret) {
			t.Errorf("%s: the two sides compute %X and %X (%v)", tc.name, secret, other, err)
		}

		for _, length := range []int{0, 1, c.orderSize, c.orderSize + 1, 2 * c.orderSize} {
			k := make([]byte, length)
			if (c.CheckScalarLen(k) == nil) != (CheckScalarLen(legacy, k) == nil) || (c.CheckScalarLen(k) == nil) != (length <= c.orderSize) {
				t.Errorf("%s: CheckScalarLen of %d bytes = %v, deprecated = %v", tc.name, length, c.CheckScalarLen(k), CheckScalarLen(legacy, k))
			}
		}
	}
}

func TestCurveGenerateKey(t *testing.T) {
	t.Parallel()

	for _, tc := range allCurves() {
		c := tc.curve

		seen := map[string]bool{}
		for range 3 {
			keypair, err := c.GenerateKey()
			if err != nil {
				t.Fatalf("%s: GenerateKey: %s", tc.name, err)
			}

			k := new(big.Int).SetBytes(keypair.Pri)
			if len(keypair.Pri) != c.orderSize || k.Sign() == 0 || k.Cmp(c.order) >= 0 {
				t.Errorf("%s: private key %X is not a scalar in [1, N-1] of the order's length", tc.name, keypair.Pri)
			}
			if want, err := c.ScalarBaseMult(keypair.Pri); err != nil || !keypair.Pub.Equal(*want) {
				t.Errorf("%s: public key %v is not the private key's (%v, %v)", tc.name, keypair.Pub, want, err)
			}
			if seen[string(keypair.Pri)] {
				t.Errorf("%s: the same private key was generated twice", tc.name)
			}
			seen[string(keypair.Pri)] = true
		}
	}
}

func TestCurveGenerateKeyRandomSource(t *testing.T) {
	filled := func(b byte) RandomBytesFn {
		return func(length int) []byte { return bytes.Repeat([]byte{b}, length) }
	}

	for _, tc := range allCurves() {
		c := tc.curve

		// candidates that are zero, or not below the order, are not keys
		for name, random := range map[string]RandomBytesFn{"zero": filled(0x00), "all ones": filled(0xFF)} {
			if c == P521() && name == "all ones" {
				// 2^521 - 1 masked to 521 bits is above the order too, but only just: covered below
				continue
			}
			keypair, err := c.generateKey(random)
			if err == nil || keypair.Pri != nil || keypair.Pub != nil || !strings.Contains(err.Error(), "no usable private key") {
				t.Errorf("%s: generateKey from a source of %s bytes = %v, %v", tc.name, name, keypair, err)
			}
		}

		// unusable candidates are skipped
		calls := 0
		keypair, err := c.generateKey(func(length int) []byte {
			calls++
			switch calls {
			case 1:
				return make([]byte, length)
			case 2:
				return c.order.FillBytes(make([]byte, length))
			default:
				return bytes.Repeat([]byte{0x01}, length)
			}
		})
		if err != nil || calls != 3 {
			t.Fatalf("%s: generateKey = %v after %d candidates, want the third", tc.name, err, calls)
		}
		if want, _ := c.ScalarBaseMult(keypair.Pri); !keypair.Pub.Equal(*want) || keypair.Pri[len(keypair.Pri)-1] != 0x01 {
			t.Errorf("%s: generateKey returned the keypair %X, %v", tc.name, keypair.Pri, keypair.Pub)
		}
	}

	// the bits above the order's length are dropped, not a reason to reject the candidate
	keypair, err := P521().generateKey(func(length int) []byte {
		out := bytes.Repeat([]byte{0x00}, length)
		out[0], out[length-1] = 0xFE, 0x07
		return out
	})
	if err != nil || keypair.Pri[0] != 0x00 || keypair.Pri[len(keypair.Pri)-1] != 0x07 {
		t.Errorf("P-521: generateKey = %X, %v, want the candidate with its top bits cleared", keypair.Pri, err)
	}
}

// The shared secret is as long as the field, even when the x-coordinate starts with zero
// bytes: a shorter secret would give session keys that the chip does not share.
func TestCurveSharedSecretKeepsLeadingZeroBytes(t *testing.T) {
	t.Parallel()

	for _, c := range []*Curve{P256(), BrainpoolP256r1(), P521()} {
		base := mustBasePoint(t, c)

		found := false
		for i := 1; i < 5000 && !found; i++ {
			pri := big.NewInt(int64(i)).Bytes()
			shared, err := c.ScalarMult(base, pri)
			if err != nil {
				t.Fatalf("%s: ScalarMult: %s", c, err)
			}
			if len(shared.X.Bytes()) == c.fieldSize {
				continue
			}
			found = true

			secret, err := c.SharedSecret(pri, base)
			if err != nil || len(secret) != c.fieldSize || secret[0] != 0 || new(big.Int).SetBytes(secret).Cmp(shared.X) != 0 {
				t.Errorf("%s: SharedSecret = %X (%v), want x = %X at %d bytes", c, secret, err, shared.X, c.fieldSize)
			}
		}
		if !found {
			t.Errorf("%s: no shared point with a short x-coordinate found", c)
		}
	}
}

func TestCurveCheckScalarLen(t *testing.T) {
	testCases := []struct {
		name   string
		curve  *Curve
		len    int
		expErr bool
	}{
		{name: "empty", curve: P256(), len: 0},
		{name: "P-256 at the order length", curve: P256(), len: 32},
		{name: "P-256 one byte longer", curve: P256(), len: 33, expErr: true},
		{name: "P-521 at the order length", curve: P521(), len: 66},
		{name: "P-521 one byte longer", curve: P521(), len: 67, expErr: true},
		{name: "brainpoolP512r1 at the order length", curve: BrainpoolP512r1(), len: 64},
		{name: "brainpoolP512r1 one byte longer", curve: BrainpoolP512r1(), len: 65, expErr: true},
	}

	for _, tc := range testCases {
		if err := tc.curve.CheckScalarLen(make([]byte, tc.len)); (err != nil) != tc.expErr {
			t.Errorf("%s: CheckScalarLen = %v, expErr = %t", tc.name, err, tc.expErr)
		}
	}
}

// testSign signs hash with ECDSA, using a nonce that is fixed: good enough for a test.
func testSign(t *testing.T, c *Curve, pri, hash []byte) (r, s *big.Int) {
	t.Helper()

	nonce := testScalar("nonce")
	point, err := c.ScalarBaseMult(nonce)
	if err != nil {
		t.Fatalf("%s: nonce: %s", c, err)
	}

	n := c.order
	e := new(big.Int).SetBytes(hash[:min(len(hash), c.orderSize)])
	e.Rsh(e, uint(max(0, min(len(hash), c.orderSize)*8-c.OrderBits())))

	r = new(big.Int).Mod(point.X, n)
	s = new(big.Int).Mul(r, new(big.Int).SetBytes(pri))
	s.Add(s, e)
	s.Mul(s, new(big.Int).ModInverse(new(big.Int).SetBytes(nonce), n))
	s.Mod(s, n)

	return r, s
}

func TestCurveVerifyECDSA(t *testing.T) {
	t.Parallel()

	digest := sha256.Sum256([]byte("gmrtd curve"))
	hash := digest[:]
	otherHash := bytes.Clone(hash)
	otherHash[0] ^= 1

	// every curve verifies a signature, by its own key and for its own hash only
	for _, tc := range allCurves() {
		c := tc.curve

		signer, err := c.GenerateKey()
		if err != nil {
			t.Fatalf("%s: GenerateKey: %s", tc.name, err)
		}
		r, s := testSign(t, c, signer.Pri, hash)
		sig, err := asn1.Marshal(struct{ R, S *big.Int }{r, s})
		if err != nil {
			t.Fatal(err)
		}

		if !c.VerifyECDSA(signer.Pub, hash, r, s) || !c.VerifyECDSAASN1(signer.Pub, hash, sig) {
			t.Errorf("%s: signature did not verify", tc.name)
		}
		if c.VerifyECDSA(signer.Pub, otherHash, r, s) || c.VerifyECDSAASN1(signer.Pub, otherHash, sig) {
			t.Errorf("%s: signature verified for another hash", tc.name)
		}
		if base := mustBasePoint(t, c); c.VerifyECDSA(base, hash, r, s) || c.VerifyECDSAASN1(base, hash, sig) {
			t.Errorf("%s: signature verified under another key", tc.name)
		}
	}
}

// One curve of each implementation stands for the others: what is and is not a signature
// does not depend on the curve, and the packages behind them test every curve.
func TestCurveVerifyECDSARejects(t *testing.T) {
	t.Parallel()

	digest := sha256.Sum256([]byte("gmrtd curve"))
	hash := digest[:]

	for _, c := range []*Curve{P256(), BrainpoolP256r1()} {
		signer, err := c.GenerateKey()
		if err != nil {
			t.Fatalf("%s: GenerateKey: %s", c, err)
		}

		r, s := testSign(t, c, signer.Pri, hash)
		sig, err := asn1.Marshal(struct{ R, S *big.Int }{r, s})
		if err != nil {
			t.Fatal(err)
		}
		extraElement, _ := asn1.Marshal(struct{ R, S, T *big.Int }{r, s, big.NewInt(0)})

		values := []struct {
			name string
			r, s *big.Int
			want bool
		}{
			{"valid", r, s, true},
			{"s negated modulo N", r, new(big.Int).Sub(c.order, s), true},
			{"r and s swapped", s, r, false},
			{"r zero", new(big.Int), s, false},
			{"s zero", r, new(big.Int), false},
			{"r plus N", new(big.Int).Add(r, c.order), s, false},
			{"s plus N", r, new(big.Int).Add(s, c.order), false},
			{"r negative", new(big.Int).Neg(r), s, false},
			{"r nil", nil, s, false},
			{"s nil", r, nil, false},
		}
		for _, sigCase := range values {
			if got := c.VerifyECDSA(signer.Pub, hash, sigCase.r, sigCase.s); got != sigCase.want {
				t.Errorf("%s: VerifyECDSA(%s) = %t, want %t", c, sigCase.name, got, sigCase.want)
			}
		}

		encodings := []struct {
			name string
			sig  []byte
			want bool
		}{
			{"valid", sig, true},
			{"trailing byte", append(bytes.Clone(sig), 0), false},
			{"extra element", extraElement, false},
			{"truncated", sig[:len(sig)-1], false},
			{"empty", nil, false},
		}
		for _, sigCase := range encodings {
			if got := c.VerifyECDSAASN1(signer.Pub, hash, sigCase.sig); got != sigCase.want {
				t.Errorf("%s: VerifyECDSAASN1(%s) = %t, want %t", c, sigCase.name, got, sigCase.want)
			}
		}
	}
}
