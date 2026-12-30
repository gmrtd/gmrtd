package compromisedkeys

import (
	"crypto/rand"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"

	"github.com/gmrtd/gmrtd/cms"
	"github.com/gmrtd/gmrtd/oid"
)

func TestIsProductOfClosePrimes(t *testing.T) {
	prime := func() *big.Int {
		p, err := rand.Prime(rand.Reader, 1024)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	p := prime()
	next := new(big.Int).Add(p, big.NewInt(2))
	for !next.ProbablyPrime(1) {
		next.Add(next, big.NewInt(2))
	}

	testCases := []struct {
		name string
		n    *big.Int
		want bool
	}{
		{"neighbouring primes", new(big.Int).Mul(p, next), true},
		{"the same prime twice", new(big.Int).Mul(p, p), true},
		{"independent primes", new(big.Int).Mul(p, prime()), false},
		{"a prime", big.NewInt(101), false},
		{"one", big.NewInt(1), false},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isProductOfClosePrimes(tc.n); got != tc.want {
				t.Errorf("got %t, want %t", got, tc.want)
			}
		})
	}
}

func TestHasClosePrimesUnusableKey(t *testing.T) {
	type rsaKey struct {
		N *big.Int
		E int
	}
	keyInfo := func(algorithm asn1.ObjectIdentifier, key any) []byte {
		der, err := asn1.Marshal(key)
		if err != nil {
			t.Fatal(err)
		}
		spki, err := asn1.Marshal(struct {
			Algorithm pkix.AlgorithmIdentifier
			PublicKey asn1.BitString
		}{pkix.AlgorithmIdentifier{Algorithm: algorithm}, asn1.BitString{Bytes: der, BitLength: 8 * len(der)}})
		if err != nil {
			t.Fatal(err)
		}
		return spki
	}

	// 1019 and 1021 are neighbouring primes
	n := big.NewInt(1019 * 1021)
	for name, tc := range map[string]struct {
		spki []byte
		want bool
	}{
		"usable":           {keyInfo(oid.OidRsaEncryption, rsaKey{n, 65537}), true},
		"even exponent":    {keyInfo(oid.OidRsaEncryption, rsaKey{n, 65536}), false},
		"negative modulus": {keyInfo(oid.OidRsaEncryption, rsaKey{new(big.Int).Neg(n), 65537}), false},
		"huge modulus":     {keyInfo(oid.OidRsaEncryption, rsaKey{new(big.Int).Lsh(n, 20000), 65537}), false},
		"not an RSA key":   {keyInfo(oid.OidEcPublicKey, rsaKey{n, 65537}), false},
		"not DER":          {[]byte{0x30, 0x84, 0xFF, 0xFF, 0xFF, 0xFF}, false},
	} {
		t.Run(name, func(t *testing.T) {
			var cert cms.Certificate
			cert.TbsCertificate.SubjectPublicKeyInfo.FullBytes = tc.spki
			if got := hasClosePrimes(&cert); got != tc.want {
				t.Errorf("got %t, want %t", got, tc.want)
			}
		})
	}
}
