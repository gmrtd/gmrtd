package pace

import (
	"encoding/asn1"
	"fmt"
	"log/slog"
	"math/big"

	"github.com/gmrtd/gmrtd/cryptoutils"
	"github.com/gmrtd/gmrtd/oid"
	"github.com/gmrtd/gmrtd/utils"
)

// Constants c0 and c1 of the pseudo-random function R(s,t) (ICAO 9303-11 §4.4.3.3.2), for the
// ciphers with l=128 (3DES and AES-128) and with l=256 (AES-192 and AES-256).
var (
	imC0L128 = utils.HexToBytes("a668892a7c41e3ca739f40b057d85904")
	imC1L128 = utils.HexToBytes("a4e136ac725f738b01c1f60217c188ad")
	imC0L256 = utils.HexToBytes("d463d65234124ef7897054986dca0a174e28df758cbaa03f240616414d5a1676")
	imC1L256 = utils.HexToBytes("54bd7255f0aaf831bec3423fcf39d69b6cbf066677d0faae5aadd99df8e53517")
)

// isEcdhIm reports whether paceOid is one of the id-PACE-ECDH-IM protocols, not id-PACE-DH-IM.
func isEcdhIm(paceOid asn1.ObjectIdentifier) bool {
	return oid.OidHasPrefix(paceOid, oid.OidPaceEcdhIm)
}

// checkIntegratedMappingCurve returns an error if the point encoding is not defined on ec: it
// needs p ≡ 3 (mod 4) (ICAO 9303-11 Appendix B.1). That leaves out P-224, which §9.5.1
// excludes from the Integrated Mapping.
func checkIntegratedMappingCurve(ec *cryptoutils.Curve) error {
	if p := ec.Prime(); p.Bit(0) != 1 || p.Bit(1) != 1 {
		return fmt.Errorf("%s cannot be used with the Integrated Mapping", ec.Name())
	}
	return nil
}

// imKeyLen returns the length in bytes of the key of the PACE cipher, which is also the length
// of the terminal's nonce t. For 3DES it is 16, as k is 128 there.
func (paceConfig *PaceConfig) imKeyLen() int {
	if paceConfig.cipher == cryptoutils.TDES {
		return 16
	}
	return paceConfig.keyLengthBits / 8
}

// imConstants returns c0 and c1 for the PACE cipher. Their length is also that of the chip's
// nonce s: the smallest multiple of the block size that is not shorter than the key.
func (paceConfig *PaceConfig) imConstants() (c0, c1 []byte) {
	if paceConfig.imKeyLen() > len(imC0L128) {
		return imC0L256, imC1L256
	}
	return imC0L128, imC1L128
}

// imEncrypt is the block cipher of the pseudo-random function: E in CBC mode with a zero IV.
// The key is truncated, as an AES-192 key is taken from a 32-byte output.
func (paceConfig *PaceConfig) imEncrypt(key, data []byte) ([]byte, error) {
	blockCipher, err := cryptoutils.CipherForKey(paceConfig.cipher, key[:paceConfig.imKeyLen()])
	if err != nil {
		return nil, fmt.Errorf("[imEncrypt] CipherForKey error: %w", err)
	}
	return cryptoutils.CryptCBC(blockCipher, make([]byte, blockCipher.BlockSize()), data, true)
}

// integratedMappingRandom is Rp(s,t), which maps the chip's nonce s and the terminal's nonce t
// to an element of GF(p) (ICAO 9303-11 §4.4.3.3.2, Figure 2).
func (paceConfig *PaceConfig) integratedMappingRandom(s, t []byte, p *big.Int) (*big.Int, error) {
	c0, c1 := paceConfig.imConstants()
	if len(s) != len(c0) {
		return nil, fmt.Errorf("[integratedMappingRandom] invalid nonce length (act:%d, exp:%d)", len(s), len(c0))
	}
	if len(t) != paceConfig.imKeyLen() {
		return nil, fmt.Errorf("[integratedMappingRandom] invalid terminal nonce length (act:%d, exp:%d)", len(t), paceConfig.imKeyLen())
	}

	key, err := paceConfig.imEncrypt(t, s)
	if err != nil {
		return nil, fmt.Errorf("[integratedMappingRandom] %w", err)
	}

	var x []byte
	for len(x)*8 < p.BitLen()+64 {
		xi, err := paceConfig.imEncrypt(key, c1)
		if err != nil {
			return nil, fmt.Errorf("[integratedMappingRandom] %w", err)
		}
		x = append(x, xi...)

		if key, err = paceConfig.imEncrypt(key, c0); err != nil {
			return nil, fmt.Errorf("[integratedMappingRandom] %w", err)
		}
	}

	out := new(big.Int).SetBytes(x)
	return out.Mod(out, p), nil
}

// integratedMappingPoint is fG, which maps the field element t to a point on ec (ICAO 9303-11
// Appendix B.2). The names are those of the specification. Step 10 is left out, as every
// curve here has cofactor 1.
//
// big.Int is not constant-time, but which of the two candidate points is used is only decided
// after the work for both.
func integratedMappingPoint(t *big.Int, ec *cryptoutils.Curve) (*cryptoutils.EcPoint, error) {
	if err := checkIntegratedMappingCurve(ec); err != nil {
		return nil, fmt.Errorf("[integratedMappingPoint] %w", err)
	}

	p := ec.Prime()
	a, b := ec.Coefficients()
	one := big.NewInt(1)
	mul := func(x, y *big.Int) *big.Int { z := new(big.Int).Mul(x, y); return z.Mod(z, p) }
	add := func(x, y *big.Int) *big.Int { z := new(big.Int).Add(x, y); return z.Mod(z, p) }
	neg := func(x *big.Int) *big.Int { z := new(big.Int).Neg(x); return z.Mod(z, p) }

	alpha := neg(mul(t, t))
	alphaSum := add(alpha, mul(alpha, alpha))

	// X2 = -b(1+α+α²) / a(α+α²); the denominator is only zero for t = 0 and t = ±1
	inverse := new(big.Int).ModInverse(mul(a, alphaSum), p)
	if inverse == nil {
		return nil, fmt.Errorf("[integratedMappingPoint] field element has no point encoding")
	}
	x2 := mul(neg(mul(b, add(one, alphaSum))), inverse)
	x3 := mul(alpha, x2)
	h2 := add(add(mul(mul(x2, x2), x2), mul(a, x2)), b)
	u := mul(mul(mul(t, t), t), h2)

	// A = h2^(p-1-(p+1)/4)
	exponent := new(big.Int).Add(p, one)
	exponent.Rsh(exponent, 2)
	exponent.Sub(new(big.Int).Sub(p, one), exponent)
	A := new(big.Int).Exp(h2, exponent, p)

	y2, y3 := mul(A, h2), mul(A, u)
	point := &cryptoutils.EcPoint{X: x3, Y: y3}
	if mul(mul(A, A), h2).Cmp(one) == 0 {
		point = &cryptoutils.EcPoint{X: x2, Y: y2}
	}

	// EncodePoint checks that the point is on the curve
	if _, err := ec.EncodePoint(point); err != nil {
		return nil, fmt.Errorf("[integratedMappingPoint] %w", err)
	}
	return point, nil
}

// mapNonceImEcDh sends the terminal's nonce t to the chip and returns the generator that s and
// t map to.
func (pace *Pace) mapNonceImEcDh(paceConfig *PaceConfig, domainParams *DomainParams, s []byte) (*cryptoutils.EcPoint, error) {
	t := pace.randomBytes(paceConfig.imKeyLen())

	rApduBytes, err := pace.nfcSession.GeneralAuthenticate(true, encodeDynAuthData(0x81, t))
	if err != nil {
		return nil, fmt.Errorf("[mapNonceImEcDh] GeneralAuthenticate error: %w", err)
	}

	// ICAO 9303-11 §4.4.5.2.2: the chip's mapping data SHALL be empty
	mappingData, err := decodeDynAuthData(0x82, rApduBytes)
	if err != nil {
		return nil, fmt.Errorf("[mapNonceImEcDh] %w", err)
	}
	if len(mappingData) != 0 {
		return nil, fmt.Errorf("[mapNonceImEcDh] unexpected mapping data from chip (len:%d)", len(mappingData))
	}

	element, err := paceConfig.integratedMappingRandom(s, t, domainParams.ec.Prime())
	if err != nil {
		return nil, fmt.Errorf("[mapNonceImEcDh] %w", err)
	}

	mappedG, err := integratedMappingPoint(element, domainParams.ec)
	if err != nil {
		return nil, fmt.Errorf("[mapNonceImEcDh] %w", err)
	}
	return mappedG, nil
}

// doIntegratedMapping performs PACE with the Integrated Mapping from the nonce mapping through
// to mutual authentication. Only the mapping differs from Generic Mapping.
func (pace *Pace) doIntegratedMapping(paceConfig *PaceConfig, domainParams *DomainParams, s []byte) error {
	slog.Debug("doIntegratedMapping")

	if !domainParams.isECDH {
		return fmt.Errorf("[doIntegratedMapping] PACE IM (DH) NOT IMPLEMENTED")
	}

	mappedG, err := pace.mapNonceImEcDh(paceConfig, domainParams, s)
	if err != nil {
		return fmt.Errorf("[doIntegratedMapping] mapNonceImEcDh error: %w", err)
	}

	sharedSecret, termKeypair, chipPub, err := pace.keyAgreementGmEcDh(domainParams, mappedG)
	if err != nil {
		return fmt.Errorf("[doIntegratedMapping] keyAgreementGmEcDh error: %w", err)
	}

	if _, err = pace.mutualAuthGmEcDh(paceConfig, domainParams, sharedSecret, termKeypair.Pub, chipPub); err != nil {
		return fmt.Errorf("[doIntegratedMapping] mutualAuthGmEcDh error: %w", err)
	}
	return nil
}
