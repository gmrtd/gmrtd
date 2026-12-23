package primecurve

import (
	"bytes"
	"encoding/asn1"
	"math/big"
)

// VerifyECDSA reports whether (r, s) is a valid ECDSA signature of hash by the public key
// pub, an uncompressed point (SEC 1 version 2.0 section 4.1.4). A hash longer than the group
// order is truncated to its leftmost bits.
func (c *Curve) VerifyECDSA(pub, hash []byte, r, s *big.Int) bool {
	key, err := c.decode(pub)
	if err != nil {
		return false
	}

	n := c.params.N
	if r == nil || s == nil || r.Sign() <= 0 || s.Sign() <= 0 || r.Cmp(n) >= 0 || s.Cmp(n) >= 0 {
		return false
	}

	e := c.hashToInt(hash)
	w := new(big.Int).ModInverse(s, n)
	u1 := e.Mul(e, w)
	u1.Mod(u1, n)
	u2 := w.Mul(r, w)
	u2.Mod(u2, n)

	sum := c.add(c.scalarMult(c.generator(), u1.Bytes()), c.scalarMult(key, u2.Bytes()))
	if sum.z.Sign() == 0 {
		return false
	}

	x, _ := c.affine(sum)
	return x.Mod(x, n).Cmp(r) == 0
}

// VerifyECDSAASN1 is VerifyECDSA for a signature in the DER encoding of ECDSA-Sig-Value
// (RFC 3279 section 2.2.3).
func (c *Curve) VerifyECDSAASN1(pub, hash, sig []byte) bool {
	r, s, ok := parseSignature(sig)
	return ok && c.VerifyECDSA(pub, hash, r, s)
}

func (c *Curve) hashToInt(hash []byte) *big.Int {
	orderBits := c.params.N.BitLen()
	if orderBytes := (orderBits + 7) / 8; len(hash) > orderBytes {
		hash = hash[:orderBytes]
	}

	e := new(big.Int).SetBytes(hash)
	if excess := len(hash)*8 - orderBits; excess > 0 {
		e.Rsh(e, uint(excess))
	}
	return e
}

// parseSignature accepts one encoding per signature, as crypto/ecdsa does. encoding/asn1
// alone would not: it ignores elements that follow the two integers inside the SEQUENCE.
// DER gives every value a single encoding, so comparing the input with it rules those out.
func parseSignature(sig []byte) (r, s *big.Int, ok bool) {
	var value struct {
		R, S *big.Int
	}

	rest, err := asn1.Unmarshal(sig, &value)
	if err != nil || len(rest) != 0 {
		return nil, nil, false
	}
	if der, err := asn1.Marshal(value); err != nil || !bytes.Equal(der, sig) {
		return nil, nil, false
	}

	return value.R, value.S, true
}
