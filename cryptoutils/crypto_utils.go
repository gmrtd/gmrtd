// Package cryptoutils provides cryptographic utility functions.
package cryptoutils

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/asn1"
	"fmt"
	"hash"
	"log"
	"log/slog"
	"math/big"
	"slices"

	"github.com/gmrtd/gmrtd/oid"
	"github.com/gmrtd/gmrtd/utils"
)

// BlockCipherAlg identifies a block cipher algorithm, as passed to CipherForKey and KDF.
type BlockCipherAlg int

// Supported block cipher algorithms.
const (
	DES  BlockCipherAlg = iota // single DES (8-byte key), as used by ISO9797RetailMacDes
	TDES                       // Triple DES (8-, 16- or 24-byte key, see CipherForKey)
	AES                        // AES-128, AES-192 or AES-256, selected by key length
)

// DES_BLOCK_SIZE_BYTES is the DES (and Triple DES) block size in bytes.
const DES_BLOCK_SIZE_BYTES = 8

// RandomBytesFn returns length random bytes; it allows the random source to be replaced
// (e.g. with fixed values in tests). RandomBytes is the production implementation.
type RandomBytesFn func(length int) []byte

// KeyGeneratorEcFn generates an EC keypair on the given curve; it allows key generation to
// be replaced (e.g. with fixed keys in tests). KeyGeneratorEc is the production implementation.
//
// Deprecated: it takes a curve of crypto/elliptic, whose arithmetic is deprecated. Use a
// function of a *Curve, such as (*Curve).GenerateKey.
type KeyGeneratorEcFn func(ec elliptic.Curve) EcKeypair

// EcKeypair is an EC keypair: Pri is the big-endian private scalar and Pub the public point.
type EcKeypair struct {
	Pri []byte
	Pub *EcPoint
}

// NewEcKeypair returns a keypair from a big-endian private scalar and public point
// coordinates. pri is copied; x and y are converted to big.Int values.
func NewEcKeypair(pri, x, y []byte) EcKeypair {
	var keypair EcKeypair

	keypair.Pri = bytes.Clone(pri)
	keypair.Pub = NewEcPoint(x, y)

	return keypair
}

// EcPoint is an affine elliptic curve point.
type EcPoint struct {
	X *big.Int
	Y *big.Int
}

// NewEcPoint returns the point whose coordinates are the unsigned big-endian integers x and y.
// It does not check that the point lies on any curve.
func NewEcPoint(x, y []byte) *EcPoint {
	var point EcPoint

	point.X = new(big.Int).SetBytes(x)
	point.Y = new(big.Int).SetBytes(y)

	return &point
}

// ECCurve is the ASN.1 Curve structure (coefficients a and b, optional seed) of explicit
// EC domain parameters, as defined in ANSI X9.62 / RFC 3279.
type ECCurve struct {
	A    []byte
	B    []byte
	Seed asn1.BitString `asn1:"optional"`
}

// ECField is the ASN.1 FieldID structure (field type OID and its parameters, e.g. the prime
// p for a prime field) of explicit EC domain parameters, as defined in ANSI X9.62 / RFC 3279.
type ECField struct {
	FieldType  asn1.ObjectIdentifier
	Parameters asn1.RawValue
}

// RFC 3279 (RSA Keys)
type RsaPublicKey struct {
	N *big.Int
	E int
}

// String omits the private key: keypairs end up in debug logs, which may be shared.
func (ecKeypair EcKeypair) String() string {
	return fmt.Sprintf("(Pub:%s)", ecKeypair.Pub.String())
}

// String returns the point's coordinates as minimal-length lower-case hex, for logging.
func (ec EcPoint) String() string {
	return fmt.Sprintf("(x:%x, y:%x)", ec.X.Bytes(), ec.Y.Bytes())
}

// Equal reports whether ec and ec2 have the same X and Y coordinate values.
func (ec EcPoint) Equal(ec2 EcPoint) bool {
	if !bytes.Equal(ec.X.Bytes(), ec2.X.Bytes()) || !bytes.Equal(ec.Y.Bytes(), ec2.Y.Bytes()) {
		return false
	}
	return true
}

// NB supports 8/16/24 byte key lengths for DES
func CipherForKey(alg BlockCipherAlg, key []byte) (cipher.Block, error) {
	var out cipher.Block
	var err error

	switch alg {
	case DES:
		// Note: suppress weak cipher warning in sonar
		//		 - DES is required as it is used by 'ISO9797RetailMacDes'
		out, err = des.NewCipher(key) // NOSONAR
	case TDES:
		var tmpTDesKey []byte
		tmpTDesKey, err = tdesKey(key)
		if err == nil {
			// Note: suppress weak cipher warning in sonar
			//		 - TDES is required as it is used by BAC/PACE
			out, err = des.NewTripleDESCipher(tmpTDesKey) // NOSONAR
		}
	case AES:
		out, err = aes.NewCipher(key)
	default:
		err = fmt.Errorf("unsupported cipher (%d)", alg)
	}

	if err != nil {
		return nil, fmt.Errorf("unable to get cipher (alg:%d) (%w)", alg, err)
	}

	return out, nil
}

// generate a TDES key (24 bytes) from a 8/16/24 byte key
// returns error if input key length is invalid
func tdesKey(key []byte) ([]byte, error) {
	out := make([]byte, 24)

	switch len(key) {
	case 8:
		copy(out[0:8], key[0:8])
		copy(out[8:16], key[0:8])
		copy(out[16:24], key[0:8])
	case 16:
		copy(out[0:16], key[0:16])
		copy(out[16:24], key[0:8])
	case 24:
		// just copy
		copy(out, key)
	default:
		return nil, fmt.Errorf("invalid input key length (ActBytes:%d, ExpBytes:8/16/24)", len(key))
	}

	return out, nil
}

// CryptCBC encrypts (encrypt=true) or decrypts data with blockCipher in CBC mode using iv.
// No padding is applied or removed. It returns a new slice, or an error if len(iv) is not
// the block size or len(data) is not a multiple of it.
func CryptCBC(blockCipher cipher.Block, iv, data []byte, encrypt bool) ([]byte, error) {
	// check that the IV length matches the block-size
	if len(iv) != blockCipher.BlockSize() {
		return nil, fmt.Errorf("[CryptCBC] IV length must match block-size (Act:%d, Exp:%d)", len(iv), blockCipher.BlockSize())
	}
	// check that data length is a multiple of the block-size
	if len(data)%blockCipher.BlockSize() != 0 {
		return nil, fmt.Errorf("[CryptCBC] Data must be a multiple of block-size (Data-len: %d) (Block-size: %d)", len(data), blockCipher.BlockSize())
	}

	out := make([]byte, len(data))

	var mode cipher.BlockMode
	if encrypt {
		// Note: suppress secure mode and padding scheme warning in sonar
		//		 - CBC is used by BAC/PACE
		mode = cipher.NewCBCEncrypter(blockCipher, iv) // NOSONAR
	} else {
		// Note: suppress secure mode and padding scheme warning in sonar
		//		 - CBC is used by BAC/PACE
		mode = cipher.NewCBCDecrypter(blockCipher, iv) // NOSONAR
	}
	mode.CryptBlocks(out, data)

	return out, nil

}

// Maps hash algorithm OIDs to crypto.Hash values
var oidHashAlgorithmToCryptoHash = map[string]crypto.Hash{
	oid.OidHashAlgorithmMD5.String():    crypto.MD5,
	oid.OidHashAlgorithmSHA1.String():   crypto.SHA1,
	oid.OidHashAlgorithmSHA224.String(): crypto.SHA224,
	oid.OidHashAlgorithmSHA256.String(): crypto.SHA256,
	oid.OidHashAlgorithmSHA384.String(): crypto.SHA384,
	oid.OidHashAlgorithmSHA512.String(): crypto.SHA512,
}

// error if hash algorithm is not supported
func CryptoHashOidToAlg(oid asn1.ObjectIdentifier) (crypto.Hash, error) {
	hash, ok := oidHashAlgorithmToCryptoHash[oid.String()]

	if !ok {
		return 0, fmt.Errorf("[CryptoHashOidToAlg] unable to resolve hash algorithm OID (oid: %s)", oid.String())
	}

	return hash, nil
}

// hashes the data using the hash algorithm specified by oid
// error if hash algorithm is not supported
func CryptoHashByOid(oid asn1.ObjectIdentifier, data []byte) ([]byte, error) {
	hashAlg, err := CryptoHashOidToAlg(oid)
	if err != nil {
		return nil, fmt.Errorf("[CryptoHashByOid] CryptoHashOidToAlg error: %w", err)
	}

	return CryptoHash(hashAlg, data), nil
}

// CryptoHash returns the digest of data using alg (MD5, SHA-1, SHA-224, SHA-256, SHA-384 or
// SHA-512). It panics if alg is any other algorithm.
func CryptoHash(alg crypto.Hash, data []byte) []byte {
	var hashFn hash.Hash

	// NB we manually call instead of using '(Hash).New()' to force the hash algorithms to be included in the binary
	switch alg {
	case crypto.MD5:
		hashFn = md5.New()
	case crypto.SHA1:
		hashFn = sha1.New()
	case crypto.SHA224:
		hashFn = sha256.New224()
	case crypto.SHA256:
		hashFn = sha256.New()
	case crypto.SHA384:
		hashFn = sha512.New384()
	case crypto.SHA512:
		hashFn = sha512.New()
	default:
		panic(fmt.Sprintf("[CryptoHash] Unsupported hash algorithm (alg:%d)", alg))
	}

	hashFn.Write(data)

	return hashFn.Sum(nil)
}

// CryptoHashDigestSize returns the digest length in bytes of alg. Like CryptoHash, it panics
// if alg is not one of the supported algorithms.
func CryptoHashDigestSize(alg crypto.Hash) int {
	// this is a bit of a hack, but we do a dummy hash to calculate the size
	return len(CryptoHash(alg, []byte{}))
}

// DesKeyAdjustParity returns a copy of key with each byte's least significant bit set so the
// byte has odd parity, as required for DES keys.
func DesKeyAdjustParity(key []byte) []byte {
	out := slices.Clone(key)

	for i := 0; i < len(out); i++ {
		y := byte(out[i] & 0xff)
		parity := 0

		for j := 0; j < 8; j++ {
			parity += int((y >> j) & 1)
		}

		if parity%2 == 0 {
			out[i] ^= 1
		}
	}

	return out
}

// RandomBytes returns length bytes from crypto/rand. It panics if the random source fails.
func RandomBytes(length int) []byte {
	out := make([]byte, length)
	if n, err := rand.Read(out); (err != nil) || (n != length) {
		log.Panic("Error generating random bytes")
	}
	return out
}

// KeyGeneratorEc generates a random keypair on curve ec using crypto/rand. It panics if key
// generation fails.
//
// Deprecated: use Curve.GenerateKey.
func KeyGeneratorEc(ec elliptic.Curve) EcKeypair {
	var err error
	var out EcKeypair

	out.Pub = new(EcPoint)

	pri, pubX, pubY, err := elliptic.GenerateKey(ec, rand.Reader)
	if err != nil {
		log.Panic(err)
	}

	out = NewEcKeypair(pri, pubX.Bytes(), pubY.Bytes())

	slog.Debug("KeyGeneratorEc", "Keypair", out.String())

	return out
}

// EncodeX962EcPoint encodes point in the uncompressed ANSI X9.62 form (0x04 || X || Y, each
// coordinate padded to the field size), as returned by elliptic.Marshal.
//
// Deprecated: use Curve.EncodePoint, which returns an error for a point that is not on the
// curve instead of panicking.
func EncodeX962EcPoint(ec elliptic.Curve, point *EcPoint) []byte {
	return elliptic.Marshal(ec, point.X, point.Y)
}

// DecodeX962EcPoint decodes an uncompressed ANSI X9.62 point (0x04 || X || Y) on curve ec.
// It returns an error if data is malformed or the point is not on the curve.
//
// Deprecated: use Curve.DecodePoint.
func DecodeX962EcPoint(ec elliptic.Curve, data []byte) (*EcPoint, error) {
	x, y := elliptic.Unmarshal(ec, data)

	if x == nil || y == nil {
		return nil, fmt.Errorf("[DecodeX962EcPoint] unable to decode X9.62 EC point")
	}

	return NewEcPoint(x.Bytes(), y.Bytes()), nil
}

// EcDhSharedSecret returns the ECDH shared secret: the x-coordinate of the shared point as a
// field-size octet string (FE2OS, BSI TR-03111 / ICAO 9303-11 §9.6). big.Int.Bytes drops
// leading zero bytes, which would give a short secret, and so wrong session keys, whenever
// the x-coordinate starts with a zero byte (about 1 in 256 key agreements).
//
// Deprecated: use Curve.SharedSecret, which returns an error for a public key that is not on
// the curve instead of panicking.
func EcDhSharedSecret(localPrivate []byte, remotePublic *EcPoint, ec elliptic.Curve) []byte {
	shared := DoEcDh(localPrivate, remotePublic, ec)
	return shared.X.FillBytes(make([]byte, (ec.Params().BitSize+7)/8))
}

// CheckScalarLen returns an error if k, a big-endian scalar for curve ec, is longer than the
// curve's group order. Private keys and protocol scalars never are, and the generic curve
// code takes time proportional to a scalar's length, so a long scalar from a chip or an
// evidence file would only be a cheap way to stall the caller.
//
// Deprecated: use Curve.CheckScalarLen.
func CheckScalarLen(ec elliptic.Curve, k []byte) error {
	if maxLen := (ec.Params().N.BitLen() + 7) / 8; len(k) > maxLen {
		return fmt.Errorf("[CheckScalarLen] scalar longer than the group order (len:%d, max:%d)", len(k), maxLen)
	}
	return nil
}

// DoEcDh returns the ECDH shared point: remotePublic multiplied by the big-endian scalar
// localPrivate on curve ec. It does not validate remotePublic; see also EcDhSharedSecret.
//
// Deprecated: use Curve.ScalarMult, which returns an error for a point that is not on the
// curve instead of panicking.
func DoEcDh(localPrivate []byte, remotePublic *EcPoint, ec elliptic.Curve) *EcPoint {
	var point EcPoint
	point.X, point.Y = ec.ScalarMult(remotePublic.X, remotePublic.Y, localPrivate)
	slog.Debug("DoECDH", "Pub", remotePublic, "EC.P", utils.BytesToHex(ec.Params().P.Bytes()))
	return &point
}

// RsaDecryptWithPublicKey applies the raw RSA public-key operation (ciphertext^E mod N) and
// returns the result left-padded with zeros to the modulus length. No padding is removed or
// checked. It returns an error if ciphertext is empty.
func RsaDecryptWithPublicKey(ciphertext []byte, publicKey RsaPublicKey) ([]byte, error) {
	if len(ciphertext) < 1 {
		return nil, fmt.Errorf("[RsaDecryptWithPublicKey] ciphertext too short (len:%01d)", len(ciphertext))
	}

	m := new(big.Int).SetBytes(ciphertext)
	e := big.NewInt(int64(publicKey.E))
	c := new(big.Int).Exp(m, e, publicKey.N)

	// Calculate the expected byte width from the RSA modulus
	// This preserves leading zeros which are required for PKCS#1 v1.5 padding
	keyWidth := (publicKey.N.BitLen() + 7) / 8
	result := c.Bytes()

	// Pad with leading zeros if necessary to match the RSA key width
	if len(result) < keyWidth {
		padded := make([]byte, keyWidth)
		copy(padded[keyWidth-len(result):], result)
		return padded, nil
	}

	return result, nil
}

// CryptoHashFromEcPubKey returns the hash matched to the size of pub's curve order, as
// CryptoHashForCurve does.
//
// Deprecated: use CryptoHashForCurve. An ecdsa.PublicKey on a curve that the standard library
// does not provide can only be built with fields that are deprecated.
func CryptoHashFromEcPubKey(pub *ecdsa.PublicKey) crypto.Hash {
	return cryptoHashForOrderBits(pub.Params().N.BitLen())
}

// CryptoHashForCurve returns the hash matched to the size of the curve's order: SHA-512 for
// 512 bits or more, SHA-384 for 384 or more, SHA-256 for 256 or more, otherwise SHA-224.
func CryptoHashForCurve(curve *Curve) crypto.Hash {
	return cryptoHashForOrderBits(curve.OrderBits())
}

func cryptoHashForOrderBits(nbits int) crypto.Hash {
	switch {
	case nbits >= 512:
		return crypto.SHA512
	case nbits >= 384:
		return crypto.SHA384
	case nbits >= 256:
		return crypto.SHA256
	default:
		// 224-bit curves or smaller
		return crypto.SHA224
	}
}

// CandidateAaHashes returns the hash algorithms permitted by ICAO 9303 for ECDSA Active
// Authentication with the given public key, as CandidateAaHashesForCurve does.
//
// Deprecated: use CandidateAaHashesForCurve. An ecdsa.PublicKey on a curve that the standard
// library does not provide can only be built with fields that are deprecated.
func CandidateAaHashes(pub *ecdsa.PublicKey) []crypto.Hash {
	return candidateAaHashes(pub.Params().N.BitLen())
}

// CandidateAaHashesForCurve returns the hash algorithms permitted by ICAO 9303 for
// ECDSA Active Authentication with a key on the given curve, ordered by preference
// (most likely first).
//
// ICAO 9303 (6.1.2.3) permits a hash whose output length is the same as, or
// shorter than, the length of the ECDSA key, restricted to SHA-224, SHA-256,
// SHA-384 and SHA-512. Which one a chip actually uses is only signalled via
// DG14's ActiveAuthenticationInfo; when that is absent (e.g. the Portuguese
// Cartão de Cidadão, which carries no DG14) the verifier cannot know the hash
// in advance and must try each permitted algorithm. The curve-matched default
// (see CryptoHashForCurve) is returned first so the common case still
// verifies on the first attempt, followed by the remaining permitted hashes
// from strongest to weakest.
func CandidateAaHashesForCurve(curve *Curve) []crypto.Hash {
	return candidateAaHashes(curve.OrderBits())
}

func candidateAaHashes(keyBits int) []crypto.Hash {
	// curve-matched default first (preserves prior behaviour for the common case)
	preferred := cryptoHashForOrderBits(keyBits)
	candidates := []crypto.Hash{preferred}

	// then any other ICAO-permitted hash (output length <= key length),
	// strongest first, so cards that sign with a hash shorter than the curve
	// (e.g. a P-384 key signed with SHA-256) still verify.
	for _, h := range []crypto.Hash{crypto.SHA512, crypto.SHA384, crypto.SHA256, crypto.SHA224} {
		if h == preferred {
			continue
		}
		if CryptoHashDigestSize(h)*8 <= keyBits {
			candidates = append(candidates, h)
		}
	}

	return candidates
}

// EllipticP192 returns the curve NIST P-192 (secp192r1), which some documents use and the
// standard library does not provide. Every call returns the same curve.
//
// Deprecated: use P192. The methods of an elliptic.Curve are deprecated.
func EllipticP192() elliptic.Curve {
	return P192().Elliptic()
}
