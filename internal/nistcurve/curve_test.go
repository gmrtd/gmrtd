package nistcurve

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"errors"
	"math/big"
	"testing"

	"filippo.io/nistec"
)

type namedCurve struct {
	name     string
	curve    *Curve
	elliptic elliptic.Curve
	ecdh     ecdh.Curve // nil for P-224, which crypto/ecdh does not provide
	size     int
}

func allCurves() []namedCurve {
	return []namedCurve{
		{"P-224", P224(), elliptic.P224(), nil, 28},
		{"P-256", P256(), elliptic.P256(), ecdh.P256(), 32},
		{"P-384", P384(), elliptic.P384(), ecdh.P384(), 48},
		{"P-521", P521(), elliptic.P521(), ecdh.P521(), 66},
	}
}

// encodeXY returns the uncompressed encoding of (x, y) without checking the point.
func encodeXY(size int, x, y *big.Int) []byte {
	out := make([]byte, 1+2*size)
	out[0] = 4
	x.FillBytes(out[1 : 1+size])
	y.FillBytes(out[1+size:])
	return out
}

func (tc namedCurve) basePoint() []byte {
	params := tc.elliptic.Params()
	return encodeXY(tc.size, params.Gx, params.Gy)
}

func (tc namedCurve) negate(p []byte) []byte {
	y := new(big.Int).SetBytes(p[1+tc.size:])
	return encodeXY(tc.size, new(big.Int).SetBytes(p[1:1+tc.size]), y.Sub(tc.elliptic.Params().P, y))
}

func TestCurves(t *testing.T) {
	for _, tc := range allCurves() {
		c := tc.curve

		if c.Name() != tc.name {
			t.Errorf("%s: Name() = %q", tc.name, c.Name())
		}
		if c.Elliptic() != tc.elliptic {
			t.Errorf("%s: Elliptic() is not the standard library's curve", tc.name)
		}
		if err := c.Validate(tc.basePoint()); err != nil {
			t.Errorf("%s: base point: %s", tc.name, err)
		}
		if err := c.Validate(tc.negate(tc.basePoint())); err != nil {
			t.Errorf("%s: negated base point: %s", tc.name, err)
		}
	}
}

// invalidPoints returns encodings that every operation must reject. wantEncoding is set
// where this package rejects the encoding itself rather than leaving it to nistec, which
// would accept the compressed and point-at-infinity forms.
func (tc namedCurve) invalidPoints() []struct {
	name         string
	point        []byte
	wantEncoding bool
} {
	base := tc.basePoint()
	params := tc.elliptic.Params()
	one := big.NewInt(1)

	prefixed := func(prefix byte) []byte {
		out := bytes.Clone(base)
		out[0] = prefix
		return out
	}

	return []struct {
		name         string
		point        []byte
		wantEncoding bool
	}{
		{"nil", nil, true},
		{"empty", []byte{}, true},
		{"point at infinity", []byte{0}, true},
		{"compressed", append([]byte{2 + byte(params.Gy.Bit(0))}, base[1:1+tc.size]...), true},
		{"compressed prefix at full length", prefixed(2), true},
		{"hybrid prefix", prefixed(6), true},
		{"zero prefix", prefixed(0), true},
		{"one byte short", base[:len(base)-1], true},
		{"one byte long", append(bytes.Clone(base), 0), true},
		{"all-zero coordinates", encodeXY(tc.size, new(big.Int), new(big.Int)), false},
		{"y off by one", encodeXY(tc.size, params.Gx, new(big.Int).Add(params.Gy, one)), false},
		{"x off by one", encodeXY(tc.size, new(big.Int).Add(params.Gx, one), params.Gy), false},
		{"x equal to p", encodeXY(tc.size, params.P, params.Gy), false},
		{"y equal to p", encodeXY(tc.size, params.Gx, params.P), false},
		{"all ones after the prefix", append([]byte{4}, bytes.Repeat([]byte{0xFF}, 2*tc.size)...), false},
	}
}

// No operation may give a result for a point that is not on the curve.
func TestOperationsRejectInvalidPoints(t *testing.T) {
	for _, tc := range allCurves() {
		c := tc.curve
		base := tc.basePoint()

		for _, bad := range tc.invalidPoints() {
			results := map[string]error{}
			results["Validate"] = c.Validate(bad.point)
			_, results["Add (first)"] = c.Add(bad.point, base)
			_, results["Add (second)"] = c.Add(base, bad.point)
			_, results["ScalarMult"] = c.ScalarMult(bad.point, []byte{1})

			for op, err := range results {
				if err == nil || errors.Is(err, errEncoding) != bad.wantEncoding {
					t.Errorf("%s: %s(%s) = %v (encoding error expected: %t)", tc.name, op, bad.name, err, bad.wantEncoding)
				}
			}

			if got, err := c.Add(bad.point, base); got != nil || err == nil {
				t.Errorf("%s: Add(%s, G) returned %X", tc.name, bad.name, got)
			}
			if got, err := c.ScalarMult(bad.point, []byte{1}); got != nil || err == nil {
				t.Errorf("%s: ScalarMult(%s) returned %X", tc.name, bad.name, got)
			}
			if c.VerifyECDSA(bad.point, []byte{1}, big.NewInt(1), big.NewInt(1)) {
				t.Errorf("%s: VerifyECDSA accepted the key %s", tc.name, bad.name)
			}
			if c.VerifyECDSAASN1(bad.point, []byte{1}, []byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01}) {
				t.Errorf("%s: VerifyECDSAASN1 accepted the key %s", tc.name, bad.name)
			}
		}
	}
}

// TestA checks a by the curve equation at the base point: y² = x³ + ax + b.
func TestA(t *testing.T) {
	for _, tc := range allCurves() {
		params := tc.curve.Elliptic().Params()
		rhs := new(big.Int).Mul(params.Gx, params.Gx)
		rhs.Add(rhs, tc.curve.A()).Mul(rhs, params.Gx).Add(rhs, params.B).Mod(rhs, params.P)
		lhs := new(big.Int).Mul(params.Gy, params.Gy)
		if lhs.Mod(lhs, params.P).Cmp(rhs) != 0 {
			t.Errorf("%s: base point does not satisfy the curve equation with a = %X", tc.name, tc.curve.A())
		}
	}
}

func TestAdd(t *testing.T) {
	a, b := big.NewInt(0x1F2E3D4C5B6A7988), big.NewInt(0x0123456789ABCDEF)

	for _, tc := range allCurves() {
		c := tc.curve
		base := tc.basePoint()

		twoG, err := c.ScalarBaseMult([]byte{2})
		if err != nil {
			t.Fatalf("%s: 2*G: %s", tc.name, err)
		}
		if got, err := c.Add(base, base); err != nil || !bytes.Equal(got, twoG) {
			t.Errorf("%s: G+G = %X (%v), want 2*G", tc.name, got, err)
		}
		if got, err := c.Add(base, tc.negate(base)); got != nil || !errors.Is(err, errInfinity) {
			t.Errorf("%s: G+(-G) = %X (%v), want the point at infinity", tc.name, got, err)
		}

		aG, _ := c.ScalarBaseMult(a.Bytes())
		bG, _ := c.ScalarBaseMult(b.Bytes())
		sum, _ := c.ScalarBaseMult(new(big.Int).Add(a, b).Bytes())
		if got, err := c.Add(aG, bG); err != nil || !bytes.Equal(got, sum) {
			t.Errorf("%s: a*G + b*G = %X (%v), want (a+b)*G", tc.name, got, err)
		}
	}
}

func TestScalarMult(t *testing.T) {
	a, b := big.NewInt(0x1F2E3D4C5B6A7988), big.NewInt(0x0123456789ABCDEF)

	for _, tc := range allCurves() {
		c := tc.curve
		n := tc.elliptic.Params().N
		base := tc.basePoint()

		if got, err := c.ScalarBaseMult([]byte{1}); err != nil || !bytes.Equal(got, base) {
			t.Errorf("%s: 1*G = %X (%v), want G", tc.name, got, err)
		}
		if got, err := c.ScalarBaseMult(new(big.Int).Sub(n, big.NewInt(1)).Bytes()); err != nil || !bytes.Equal(got, tc.negate(base)) {
			t.Errorf("%s: (N-1)*G = %X (%v), want -G", tc.name, got, err)
		}

		aG, _ := c.ScalarBaseMult(a.Bytes())
		product, _ := c.ScalarBaseMult(new(big.Int).Mul(a, b).Bytes())
		if got, err := c.ScalarMult(aG, b.Bytes()); err != nil || !bytes.Equal(got, product) {
			t.Errorf("%s: b*(a*G) = %X (%v), want (a*b)*G", tc.name, got, err)
		}

		// a scalar is taken modulo the group order, whatever its length
		long := new(big.Int).Lsh(n, 4096)
		long.Add(long, a)
		atOrderLength := new(big.Int).Add(a, n)
		equivalent := map[string][]byte{
			"a+N":                   atOrderLength.Bytes(),
			"a+N with zeros":        append([]byte{0, 0}, atOrderLength.Bytes()...),
			"leading zero bytes":    append([]byte{0, 0}, a.Bytes()...),
			"a + N*2^4096":          long.Bytes(),
			"at the order's length": a.FillBytes(make([]byte, (n.BitLen()+7)/8)),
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
			"nil":                  nil,
			"empty":                {},
			"zero":                 {0},
			"zero at order length": make([]byte, (n.BitLen()+7)/8),
			"N":                    n.Bytes(),
			"N with a zero":        append([]byte{0}, n.Bytes()...),
			"a multiple of N":      new(big.Int).Lsh(n, 4096).Bytes(),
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

// The standard library is the reference. crypto/ecdsa derives the public key d*G from a
// private scalar d on all four curves, so each point computed here is compared with the one
// it derives for the same scalar, worked out with math/big: k2*(k1*G) is (k1*k2 mod n)*G, and
// k1*G + k2*(k1*G) is (k1 + k1*k2 mod n)*G. crypto/ecdh is a second reference for the curves
// it provides.
func TestOperationsMatchStandardLibrary(t *testing.T) {
	for _, tc := range allCurves() {
		c := tc.curve
		n := tc.elliptic.Params().N

		// reference returns d*G as crypto/ecdsa derives it, for d already reduced mod n
		reference := func(d *big.Int) []byte {
			t.Helper()
			key, err := ecdsa.ParseRawPrivateKey(tc.elliptic, d.FillBytes(make([]byte, tc.size)))
			if err != nil {
				t.Fatalf("%s: ParseRawPrivateKey(%X): %s", tc.name, d, err)
			}
			point, err := key.PublicKey.Bytes()
			if err != nil {
				t.Fatalf("%s: PublicKey.Bytes: %s", tc.name, err)
			}
			return point
		}

		for range 8 {
			k1, k2 := make([]byte, tc.size), make([]byte, tc.size+3)
			rand.Read(k1)
			rand.Read(k2)
			// keep k1 below the order, which the top bits of P-521's 66 bytes would exceed
			k1[0] = 0

			d1 := new(big.Int).SetBytes(k1)
			d2 := new(big.Int).Mul(d1, new(big.Int).SetBytes(k2))
			d2.Mod(d2, n)
			d3 := new(big.Int).Add(d1, d2)
			d3.Mod(d3, n)

			p1, err := c.ScalarBaseMult(k1)
			if want := reference(d1); err != nil || !bytes.Equal(p1, want) {
				t.Fatalf("%s: ScalarBaseMult(%X) = %X (%v), want %X", tc.name, k1, p1, err, want)
			}

			// k2 is longer than the order, so this also covers its reduction
			p2, err := c.ScalarMult(p1, k2)
			if want := reference(d2); err != nil || !bytes.Equal(p2, want) {
				t.Fatalf("%s: ScalarMult(%X) = %X (%v), want %X", tc.name, k2, p2, err, want)
			}

			if p3, err := c.Add(p1, p2); err != nil || !bytes.Equal(p3, reference(d3)) {
				t.Fatalf("%s: Add = %X (%v), want %X", tc.name, p3, err, reference(d3))
			}

			if tc.ecdh == nil {
				continue
			}
			local, err := tc.ecdh.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatalf("%s: GenerateKey: %s", tc.name, err)
			}
			remote, err := tc.ecdh.NewPublicKey(p1)
			if err != nil {
				t.Fatalf("%s: NewPublicKey: %s", tc.name, err)
			}
			want, err := local.ECDH(remote)
			if err != nil {
				t.Fatalf("%s: ECDH: %s", tc.name, err)
			}
			if pub, err := c.ScalarBaseMult(local.Bytes()); err != nil || !bytes.Equal(pub, local.PublicKey().Bytes()) {
				t.Fatalf("%s: public key %X (%v), crypto/ecdh says %X", tc.name, pub, err, local.PublicKey().Bytes())
			}
			if shared, err := c.ScalarMult(p1, local.Bytes()); err != nil || !bytes.Equal(shared[1:1+tc.size], want) {
				t.Fatalf("%s: shared secret %X (%v), crypto/ecdh says %X", tc.name, shared, err, want)
			}
		}
	}
}

// nistec refuses a scalar of the wrong length, which normalize rules out: the error can only
// be reached below it.
func TestGroupScalarLength(t *testing.T) {
	group := nistGroup[*nistec.P256Point]{newPoint: nistec.NewP256Point, size: 32}
	base := allCurves()[1].basePoint()

	if got, err := group.scalarMult(base, []byte{1}); got != nil || err == nil {
		t.Errorf("scalarMult with a short scalar = %X, %v", got, err)
	}
	if got, err := group.scalarBaseMult([]byte{1}); got != nil || err == nil {
		t.Errorf("scalarBaseMult with a short scalar = %X, %v", got, err)
	}
}

func TestVerifyECDSA(t *testing.T) {
	digest := sha256.Sum256([]byte("gmrtd nistcurve"))
	hash := digest[:]
	otherHash := bytes.Clone(hash)
	otherHash[0] ^= 1

	for _, tc := range allCurves() {
		c := tc.curve
		n := tc.elliptic.Params().N

		key, err := ecdsa.GenerateKey(tc.elliptic, rand.Reader)
		if err != nil {
			t.Fatalf("%s: GenerateKey: %s", tc.name, err)
		}
		pub, err := key.PublicKey.Bytes()
		if err != nil {
			t.Fatalf("%s: public key: %s", tc.name, err)
		}
		otherKey, _ := ecdsa.GenerateKey(tc.elliptic, rand.Reader)
		otherPub, _ := otherKey.PublicKey.Bytes()

		r, s, err := ecdsa.Sign(rand.Reader, key, hash)
		if err != nil {
			t.Fatalf("%s: Sign: %s", tc.name, err)
		}
		sig, _ := asn1.Marshal(struct{ R, S *big.Int }{r, s})

		testCases := []struct {
			name string
			pub  []byte
			hash []byte
			r, s *big.Int
			want bool
		}{
			{"valid", pub, hash, r, s, true},
			{"another hash", pub, otherHash, r, s, false},
			{"another key", otherPub, hash, r, s, false},
			{"r and s swapped", pub, hash, s, r, false},
			{"s negated modulo N", pub, hash, r, new(big.Int).Sub(n, s), true},
			{"r plus N", pub, hash, new(big.Int).Add(r, n), s, false},
			{"r zero", pub, hash, new(big.Int), s, false},
			{"s zero", pub, hash, r, new(big.Int), false},
			{"r negative", pub, hash, new(big.Int).Neg(r), s, false},
			{"r nil", pub, hash, nil, s, false},
			{"s nil", pub, hash, r, nil, false},
			{"key truncated", pub[:len(pub)-1], hash, r, s, false},
		}
		for _, sigCase := range testCases {
			if got := c.VerifyECDSA(sigCase.pub, sigCase.hash, sigCase.r, sigCase.s); got != sigCase.want {
				t.Errorf("%s: VerifyECDSA(%s) = %t, want %t", tc.name, sigCase.name, got, sigCase.want)
			}
		}

		extraElement, _ := asn1.Marshal(struct{ R, S, T *big.Int }{r, s, big.NewInt(0)})
		encodings := []struct {
			name string
			pub  []byte
			hash []byte
			sig  []byte
			want bool
		}{
			{"valid", pub, hash, sig, true},
			{"another hash", pub, otherHash, sig, false},
			{"another key", otherPub, hash, sig, false},
			{"trailing byte", pub, hash, append(bytes.Clone(sig), 0), false},
			{"extra element", pub, hash, extraElement, false},
			{"truncated", pub, hash, sig[:len(sig)-1], false},
			{"empty", pub, hash, nil, false},
		}
		for _, sigCase := range encodings {
			if got := c.VerifyECDSAASN1(sigCase.pub, sigCase.hash, sigCase.sig); got != sigCase.want {
				t.Errorf("%s: VerifyECDSAASN1(%s) = %t, want %t", tc.name, sigCase.name, got, sigCase.want)
			}
		}
	}
}
