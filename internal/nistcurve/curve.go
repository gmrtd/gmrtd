// Package nistcurve gives the NIST curves P-224, P-256, P-384 and P-521 the operations of
// primecurve.Curve: they take and return points in the uncompressed encoding of SEC 1
// (0x04 || X || Y), and return an error for a point that is not on the curve and for a
// result at the point at infinity.
//
// The arithmetic is filippo.io/nistec, an exported copy of the standard library's own
// constant-time implementation, which the standard library only offers through the
// deprecated methods of crypto/elliptic. Signatures are verified by crypto/ecdsa.
package nistcurve

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"errors"
	"math/big"

	"filippo.io/nistec"
)

var (
	errEncoding = errors.New("nistcurve: not an uncompressed point of the curve's length")
	errInfinity = errors.New("nistcurve: result is the point at infinity")
)

// Curve is one of the NIST curves.
type Curve struct {
	curve elliptic.Curve
	group group
}

// group is the arithmetic of a Curve, which depends on the curve's nistec point type.
type group interface {
	validate(p []byte) error
	add(p, q []byte) ([]byte, error)
	scalarMult(p, k []byte) ([]byte, error)
	scalarBaseMult(k []byte) ([]byte, error)
}

// nistPoint is the part of a nistec point type that the arithmetic needs.
type nistPoint[T any] interface {
	Bytes() []byte
	SetBytes([]byte) (T, error)
	Add(T, T) T
	ScalarMult(T, []byte) (T, error)
	ScalarBaseMult([]byte) (T, error)
}

type nistGroup[P nistPoint[P]] struct {
	newPoint func() P
	size     int
}

func newCurve[P nistPoint[P]](curve elliptic.Curve, newPoint func() P) *Curve {
	return &Curve{
		curve: curve,
		group: nistGroup[P]{newPoint: newPoint, size: (curve.Params().BitSize + 7) / 8},
	}
}

var (
	p224 = newCurve(elliptic.P224(), nistec.NewP224Point)
	p256 = newCurve(elliptic.P256(), nistec.NewP256Point)
	p384 = newCurve(elliptic.P384(), nistec.NewP384Point)
	p521 = newCurve(elliptic.P521(), nistec.NewP521Point)
)

// P224 returns the curve NIST P-224 (secp224r1).
func P224() *Curve { return p224 }

// P256 returns the curve NIST P-256 (secp256r1, prime256v1).
func P256() *Curve { return p256 }

// P384 returns the curve NIST P-384 (secp384r1).
func P384() *Curve { return p384 }

// P521 returns the curve NIST P-521 (secp521r1).
func P521() *Curve { return p521 }

// decode rejects the compressed and point-at-infinity encodings, which nistec would accept.
func (g nistGroup[P]) decode(p []byte) (P, error) {
	if len(p) != 1+2*g.size || p[0] != 4 {
		var none P
		return none, errEncoding
	}
	return g.newPoint().SetBytes(p)
}

// encode relies on nistec encoding the point at infinity, and nothing else, as one byte.
func encode[P nistPoint[P]](p P) ([]byte, error) {
	out := p.Bytes()
	if len(out) == 1 {
		return nil, errInfinity
	}
	return out, nil
}

func (g nistGroup[P]) validate(p []byte) error {
	_, err := g.decode(p)
	return err
}

func (g nistGroup[P]) add(p, q []byte) ([]byte, error) {
	p1, err := g.decode(p)
	if err != nil {
		return nil, err
	}
	p2, err := g.decode(q)
	if err != nil {
		return nil, err
	}
	return encode(g.newPoint().Add(p1, p2))
}

func (g nistGroup[P]) scalarMult(p, k []byte) ([]byte, error) {
	base, err := g.decode(p)
	if err != nil {
		return nil, err
	}
	out, err := g.newPoint().ScalarMult(base, k)
	if err != nil {
		return nil, err
	}
	return encode(out)
}

func (g nistGroup[P]) scalarBaseMult(k []byte) ([]byte, error) {
	out, err := g.newPoint().ScalarBaseMult(k)
	if err != nil {
		return nil, err
	}
	return encode(out)
}

// normalize returns k at the length of the group order, which nistec requires, reducing a
// longer scalar modulo the order. A scalar that already has that length is passed on as it
// is, so that a private key never goes through math/big, which is not constant-time.
func (c *Curve) normalize(k []byte) []byte {
	n := c.curve.Params().N
	size := (n.BitLen() + 7) / 8
	if len(k) == size {
		return k
	}

	v := new(big.Int).SetBytes(k)
	if len(k) > size {
		v.Mod(v, n)
	}
	return v.FillBytes(make([]byte, size))
}

// Name returns the curve's name, such as P-256.
func (c *Curve) Name() string {
	return c.curve.Params().Name
}

// Elliptic returns the curve as the standard library's elliptic.Curve.
func (c *Curve) Elliptic() elliptic.Curve {
	return c.curve
}

// A returns the coefficient a of the curve equation, which is p - 3 for every NIST curve.
func (c *Curve) A() *big.Int {
	return new(big.Int).Sub(c.curve.Params().P, big.NewInt(3))
}

// Validate returns an error unless p is the uncompressed encoding of a point on the curve.
func (c *Curve) Validate(p []byte) error {
	return c.group.validate(p)
}

// Add returns the sum of the points p and q.
func (c *Curve) Add(p, q []byte) ([]byte, error) {
	return c.group.add(p, q)
}

// ScalarMult returns k*p, where k is an integer in big-endian form of any length.
func (c *Curve) ScalarMult(p, k []byte) ([]byte, error) {
	return c.group.scalarMult(p, c.normalize(k))
}

// ScalarBaseMult returns k*G, where G is the curve's base point and k is an integer in
// big-endian form of any length.
func (c *Curve) ScalarBaseMult(k []byte) ([]byte, error) {
	return c.group.scalarBaseMult(c.normalize(k))
}

// VerifyECDSA reports whether (r, s) is a valid ECDSA signature of hash by the public key
// pub, an uncompressed point.
func (c *Curve) VerifyECDSA(pub, hash []byte, r, s *big.Int) bool {
	key, err := ecdsa.ParseUncompressedPublicKey(c.curve, pub)
	return err == nil && r != nil && s != nil && ecdsa.Verify(key, hash, r, s)
}

// VerifyECDSAASN1 is VerifyECDSA for a signature in the DER encoding of ECDSA-Sig-Value
// (RFC 3279 section 2.2.3).
func (c *Curve) VerifyECDSAASN1(pub, hash, sig []byte) bool {
	key, err := ecdsa.ParseUncompressedPublicKey(c.curve, pub)
	return err == nil && ecdsa.VerifyASN1(key, hash, sig)
}
