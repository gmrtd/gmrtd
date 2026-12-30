package compromisedkeys

import (
	"crypto/rand"
	"math/big"
	"testing"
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
