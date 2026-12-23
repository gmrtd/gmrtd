package primecurve

import (
	"crypto/elliptic"
	"sync"
)

// Domain parameters: FIPS 186-4 appendix D.1.2.1 (Curve P-192, also secp192r1 and
// prime192v1), with a = p - 3. The standard library has no P-192, but it is standardised
// domain parameters 8 of ICAO Doc 9303 Part 11 and some documents use it.
var p192 = sync.OnceValue(func() *curve {
	return newCurve("P-192",
		"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFFFFFFFFFF",
		"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFFFFFFFFFC",
		"64210519E59C80E70FA7E9AB72243049FEB8DEECC146B9B1",
		"188DA80EB03090F67CBF20EB43A18800F4FF0AFD82FF1012",
		"07192B95FFC8DA78631011ED6B24CDD573F977A11E794811",
		"FFFFFFFFFFFFFFFFFFFFFFFF99DEF836146BC9B1B4D22831",
	)
})

// P192 returns the curve NIST P-192, also known as secp192r1 and prime192v1.
func P192() elliptic.Curve { return p192() }
