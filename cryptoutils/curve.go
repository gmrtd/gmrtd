package cryptoutils

import (
	"crypto/elliptic"
	"fmt"
	"math/big"
	"slices"
	"sync"

	"github.com/gmrtd/gmrtd/internal/nistcurve"
	"github.com/gmrtd/gmrtd/internal/primecurve"
)

// maxKeyAttempts bounds the private keys that GenerateKey draws. One in two is usable on the
// least favourable curve, so only a broken random source can exhaust them.
const maxKeyAttempts = 128

// Curve is one of the elliptic curves that travel documents use: NIST P-192 to P-521 and the
// Brainpool curves of RFC 5639. P192, BrainpoolP256r1 and the other functions return them;
// each returns the same *Curve on every call, so curves can be compared with ==.
//
// The operations check their input. A point that is not on the curve is an error, and so is
// a result at the point at infinity, so an EcPoint that an operation returns is always a
// point on the curve.
//
// P-224, P-256, P-384 and P-521 are constant-time. P-192 and the Brainpool curves are not:
// gmrtd only verifies signatures on them and only uses private keys that are generated for
// a single session.
type Curve struct {
	group     curveGroup
	params    *elliptic.CurveParams
	prime     *big.Int
	order     *big.Int
	fieldSize int
	orderSize int
}

// curveGroup is the arithmetic of a Curve, on points in the uncompressed encoding of SEC 1.
type curveGroup interface {
	Name() string
	Elliptic() elliptic.Curve
	A() *big.Int
	Validate(p []byte) error
	Add(p, q []byte) ([]byte, error)
	ScalarMult(p, k []byte) ([]byte, error)
	ScalarBaseMult(k []byte) ([]byte, error)
	VerifyECDSA(pub, hash []byte, r, s *big.Int) bool
	VerifyECDSAASN1(pub, hash, sig []byte) bool
}

func newCurve(group curveGroup) *Curve {
	params := group.Elliptic().Params()
	return &Curve{
		group:     group,
		params:    params,
		prime:     params.P,
		order:     params.N,
		fieldSize: (params.P.BitLen() + 7) / 8,
		orderSize: (params.N.BitLen() + 7) / 8,
	}
}

var (
	curveP192            = sync.OnceValue(func() *Curve { return newCurve(primecurve.P192()) })
	curveP224            = sync.OnceValue(func() *Curve { return newCurve(nistcurve.P224()) })
	curveP256            = sync.OnceValue(func() *Curve { return newCurve(nistcurve.P256()) })
	curveP384            = sync.OnceValue(func() *Curve { return newCurve(nistcurve.P384()) })
	curveP521            = sync.OnceValue(func() *Curve { return newCurve(nistcurve.P521()) })
	curveBrainpoolP160r1 = sync.OnceValue(func() *Curve { return newCurve(primecurve.BrainpoolP160r1()) })
	curveBrainpoolP192r1 = sync.OnceValue(func() *Curve { return newCurve(primecurve.BrainpoolP192r1()) })
	curveBrainpoolP224r1 = sync.OnceValue(func() *Curve { return newCurve(primecurve.BrainpoolP224r1()) })
	curveBrainpoolP256r1 = sync.OnceValue(func() *Curve { return newCurve(primecurve.BrainpoolP256r1()) })
	curveBrainpoolP320r1 = sync.OnceValue(func() *Curve { return newCurve(primecurve.BrainpoolP320r1()) })
	curveBrainpoolP384r1 = sync.OnceValue(func() *Curve { return newCurve(primecurve.BrainpoolP384r1()) })
	curveBrainpoolP512r1 = sync.OnceValue(func() *Curve { return newCurve(primecurve.BrainpoolP512r1()) })
)

// P192 returns the curve NIST P-192 (secp192r1, prime192v1).
func P192() *Curve { return curveP192() }

// P224 returns the curve NIST P-224 (secp224r1).
func P224() *Curve { return curveP224() }

// P256 returns the curve NIST P-256 (secp256r1, prime256v1).
func P256() *Curve { return curveP256() }

// P384 returns the curve NIST P-384 (secp384r1).
func P384() *Curve { return curveP384() }

// P521 returns the curve NIST P-521 (secp521r1).
func P521() *Curve { return curveP521() }

// BrainpoolP160r1 returns the curve brainpoolP160r1 (RFC 5639 section 3.1).
func BrainpoolP160r1() *Curve { return curveBrainpoolP160r1() }

// BrainpoolP192r1 returns the curve brainpoolP192r1 (RFC 5639 section 3.2).
func BrainpoolP192r1() *Curve { return curveBrainpoolP192r1() }

// BrainpoolP224r1 returns the curve brainpoolP224r1 (RFC 5639 section 3.3).
func BrainpoolP224r1() *Curve { return curveBrainpoolP224r1() }

// BrainpoolP256r1 returns the curve brainpoolP256r1 (RFC 5639 section 3.4).
func BrainpoolP256r1() *Curve { return curveBrainpoolP256r1() }

// BrainpoolP320r1 returns the curve brainpoolP320r1 (RFC 5639 section 3.5).
func BrainpoolP320r1() *Curve { return curveBrainpoolP320r1() }

// BrainpoolP384r1 returns the curve brainpoolP384r1 (RFC 5639 section 3.6).
func BrainpoolP384r1() *Curve { return curveBrainpoolP384r1() }

// BrainpoolP512r1 returns the curve brainpoolP512r1 (RFC 5639 section 3.7).
func BrainpoolP512r1() *Curve { return curveBrainpoolP512r1() }

var supportedCurves = sync.OnceValue(func() []*Curve {
	return []*Curve{
		P192(), P224(), P256(), P384(), P521(),
		BrainpoolP160r1(), BrainpoolP192r1(), BrainpoolP224r1(), BrainpoolP256r1(),
		BrainpoolP320r1(), BrainpoolP384r1(), BrainpoolP512r1(),
	}
})

// Curves returns every supported curve.
func Curves() []*Curve {
	return slices.Clone(supportedCurves())
}

// CurveFromElliptic returns the supported curve that has the domain parameters of ec, or nil
// if there is none. It is for code that still holds a curve of crypto/elliptic, whose
// arithmetic is deprecated.
func CurveFromElliptic(ec elliptic.Curve) *Curve {
	if ec == nil || ec.Params() == nil {
		return nil
	}
	params := ec.Params()

	// a curve that came from Elliptic, as most do, is found without comparing numbers
	for _, curve := range supportedCurves() {
		if params == curve.params {
			return curve
		}
	}
	for _, curve := range supportedCurves() {
		if sameParams(params, curve.params) {
			return curve
		}
	}
	return nil
}

// sameParams leaves out the coefficient a, which elliptic.CurveParams does not hold: the
// other parameters determine it, as the base point is on the curve.
func sameParams(a, b *elliptic.CurveParams) bool {
	for _, pair := range [][2]*big.Int{{a.P, b.P}, {a.N, b.N}, {a.B, b.B}, {a.Gx, b.Gx}, {a.Gy, b.Gy}} {
		if pair[0] == nil || pair[0].Cmp(pair[1]) != 0 {
			return false
		}
	}
	return true
}

// Elliptic returns the curve as an elliptic.Curve, for code that still uses crypto/elliptic,
// whose arithmetic is deprecated, or that passes the curve to crypto/ecdsa.
func (c *Curve) Elliptic() elliptic.Curve {
	return c.group.Elliptic()
}

// Name returns the curve's name, such as P-256 or BrainpoolP256r1.
func (c *Curve) Name() string {
	return c.group.Name()
}

// String returns the curve's name.
func (c *Curve) String() string {
	return c.Name()
}

// Prime returns the prime p of the field that the curve is defined over.
func (c *Curve) Prime() *big.Int {
	return new(big.Int).Set(c.prime)
}

// Coefficients returns the coefficients a and b of the curve equation y² = x³ + ax + b.
func (c *Curve) Coefficients() (a, b *big.Int) {
	return c.group.A(), new(big.Int).Set(c.params.B)
}

// Order returns the order n of the curve's base point.
func (c *Curve) Order() *big.Int {
	return new(big.Int).Set(c.order)
}

// OrderBits returns the length of the order in bits, which is the size of the curve's keys.
func (c *Curve) OrderBits() int {
	return c.order.BitLen()
}

// encode returns point in the uncompressed encoding. It does not check that the point is on
// the curve, which the arithmetic does.
func (c *Curve) encode(point *EcPoint) ([]byte, error) {
	if point == nil || point.X == nil || point.Y == nil {
		return nil, fmt.Errorf("missing point")
	}
	if point.X.Sign() < 0 || point.Y.Sign() < 0 || point.X.BitLen() > c.fieldSize*8 || point.Y.BitLen() > c.fieldSize*8 {
		return nil, fmt.Errorf("coordinate out of range")
	}

	out := make([]byte, 1+2*c.fieldSize)
	out[0] = 4
	point.X.FillBytes(out[1 : 1+c.fieldSize])
	point.Y.FillBytes(out[1+c.fieldSize:])

	return out, nil
}

func (c *Curve) decode(data []byte) *EcPoint {
	return NewEcPoint(data[1:1+c.fieldSize], data[1+c.fieldSize:])
}

// DecodePoint decodes a point in the uncompressed ANSI X9.62 form (0x04 || X || Y, each
// coordinate as long as the field). It returns an error if data is malformed or the point is
// not on the curve.
func (c *Curve) DecodePoint(data []byte) (*EcPoint, error) {
	if err := c.group.Validate(data); err != nil {
		return nil, fmt.Errorf("[Curve.DecodePoint] unable to decode X9.62 EC point: %w", err)
	}
	return c.decode(data), nil
}

// EncodePoint encodes point in the uncompressed ANSI X9.62 form (0x04 || X || Y, each
// coordinate padded to the length of the field). It returns an error if the point is not on
// the curve.
func (c *Curve) EncodePoint(point *EcPoint) ([]byte, error) {
	out, err := c.encode(point)
	if err == nil {
		err = c.group.Validate(out)
	}
	if err != nil {
		return nil, fmt.Errorf("[Curve.EncodePoint] %w", err)
	}
	return out, nil
}

// Add returns the sum of the points p and q.
func (c *Curve) Add(p, q *EcPoint) (*EcPoint, error) {
	p1, err := c.encode(p)
	if err != nil {
		return nil, fmt.Errorf("[Curve.Add] %w", err)
	}
	p2, err := c.encode(q)
	if err != nil {
		return nil, fmt.Errorf("[Curve.Add] %w", err)
	}
	sum, err := c.group.Add(p1, p2)
	if err != nil {
		return nil, fmt.Errorf("[Curve.Add] %w", err)
	}
	return c.decode(sum), nil
}

// ScalarMult returns k*point, where k is an integer in big-endian form. A scalar longer than
// the group order is reduced modulo the order.
func (c *Curve) ScalarMult(point *EcPoint, k []byte) (*EcPoint, error) {
	encoded, err := c.encode(point)
	if err != nil {
		return nil, fmt.Errorf("[Curve.ScalarMult] %w", err)
	}
	product, err := c.group.ScalarMult(encoded, k)
	if err != nil {
		return nil, fmt.Errorf("[Curve.ScalarMult] %w", err)
	}
	return c.decode(product), nil
}

// ScalarBaseMult returns k*G, where G is the curve's base point and k is an integer in
// big-endian form: the public key of the private key k. A scalar longer than the group order
// is reduced modulo the order.
func (c *Curve) ScalarBaseMult(k []byte) (*EcPoint, error) {
	product, err := c.group.ScalarBaseMult(k)
	if err != nil {
		return nil, fmt.Errorf("[Curve.ScalarBaseMult] %w", err)
	}
	return c.decode(product), nil
}

// GenerateKey returns a random keypair from crypto/rand. The private key is a scalar in the
// range [1, n-1], as long as the group order.
func (c *Curve) GenerateKey() (EcKeypair, error) {
	return c.generateKey(RandomBytes)
}

func (c *Curve) generateKey(random RandomBytesFn) (EcKeypair, error) {
	excessBits := c.orderSize*8 - c.order.BitLen()

	for range maxKeyAttempts {
		pri := random(c.orderSize)
		pri[0] &= 0xFF >> excessBits
		if k := new(big.Int).SetBytes(pri); k.Sign() == 0 || k.Cmp(c.order) >= 0 {
			continue
		}

		if pub, err := c.ScalarBaseMult(pri); err == nil {
			return EcKeypair{Pri: pri, Pub: pub}, nil
		}
	}

	return EcKeypair{}, fmt.Errorf("[Curve.GenerateKey] no usable private key in %d attempts", maxKeyAttempts)
}

// SharedSecret returns the ECDH shared secret of the private key localPrivate and the public
// key remotePublic: the x-coordinate of the shared point as an octet string of the length of
// the field (FE2OS, BSI TR-03111 / ICAO 9303-11 §9.6). big.Int.Bytes drops leading zero
// bytes, which would give a short secret, and so wrong session keys, whenever the
// x-coordinate starts with a zero byte (about 1 in 256 key agreements).
func (c *Curve) SharedSecret(localPrivate []byte, remotePublic *EcPoint) ([]byte, error) {
	shared, err := c.ScalarMult(remotePublic, localPrivate)
	if err != nil {
		return nil, fmt.Errorf("[Curve.SharedSecret] %w", err)
	}
	return shared.X.FillBytes(make([]byte, c.fieldSize)), nil
}

// CheckScalarLen returns an error if k, a big-endian scalar, is longer than the group order.
// Private keys and protocol scalars never are, so a longer one from a chip or an evidence
// file is malformed.
func (c *Curve) CheckScalarLen(k []byte) error {
	if len(k) > c.orderSize {
		return fmt.Errorf("[Curve.CheckScalarLen] scalar longer than the group order (len:%d, max:%d)", len(k), c.orderSize)
	}
	return nil
}

// VerifyECDSA reports whether (r, s) is a valid ECDSA signature of hash by the public key
// pub. It is false if pub is not a point on the curve.
func (c *Curve) VerifyECDSA(pub *EcPoint, hash []byte, r, s *big.Int) bool {
	key, err := c.encode(pub)
	return err == nil && c.group.VerifyECDSA(key, hash, r, s)
}

// VerifyECDSAASN1 is VerifyECDSA for a signature in the DER encoding of ECDSA-Sig-Value
// (RFC 3279 section 2.2.3), as certificates and CMS carry it.
func (c *Curve) VerifyECDSAASN1(pub *EcPoint, hash, sig []byte) bool {
	key, err := c.encode(pub)
	return err == nil && c.group.VerifyECDSAASN1(key, hash, sig)
}
