package compromisedkeys

import (
	"math/big"

	"github.com/gmrtd/gmrtd/cms"
)

// maxFermatSteps bounds the search for close primes. The known weak keys need at most two
// steps, and for properly generated primes no feasible number would be enough.
const maxFermatSteps = 100

// hasClosePrimes reports whether the certificate has an RSA key whose primes are close
// enough together to be found by Fermat's factorisation method.
func hasClosePrimes(cert *cms.Certificate) bool {
	spki, err := cms.Asn1decodeSubjectPublicKeyInfo(cert.TbsCertificate.SubjectPublicKeyInfo.FullBytes)
	if err != nil || !spki.IsRSA() {
		return false
	}
	// This also bounds the size of the modulus.
	key, err := spki.RsaPubKey()
	if err != nil {
		return false
	}
	return isProductOfClosePrimes(key.N)
}

// isProductOfClosePrimes looks for a such that a²-n is a square b², starting from √n: then
// n = (a-b)(a+b). The closer the primes, the sooner it is found.
func isProductOfClosePrimes(n *big.Int) bool {
	one := big.NewInt(1)
	a := new(big.Int).Sqrt(n)
	if new(big.Int).Mul(a, a).Cmp(n) < 0 {
		a.Add(a, one)
	}

	remainder, root := new(big.Int), new(big.Int)
	for range maxFermatSteps {
		remainder.Mul(a, a)
		remainder.Sub(remainder, n)
		root.Sqrt(remainder)
		if new(big.Int).Mul(root, root).Cmp(remainder) == 0 {
			// n = 1·n is also found, for a tiny n, and says nothing about its primes.
			return new(big.Int).Sub(a, root).Cmp(one) > 0
		}
		a.Add(a, one)
	}
	return false
}
