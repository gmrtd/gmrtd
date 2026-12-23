package primecurve

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"encoding/asn1"
	"math/big"
	"testing"
)

// testSigner signs with the standard library, which still accepts these curves through its
// deprecated path, so that verification is checked against another implementation of ECDSA.
type testSigner struct {
	curve *Curve
	key   *ecdsa.PrivateKey
	pub   []byte
}

func newTestSigner(t *testing.T, c *Curve) testSigner {
	t.Helper()

	key, err := ecdsa.GenerateKey(c.Elliptic(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %s", err)
	}
	return testSigner{curve: c, key: key, pub: encodeXY(c, key.X, key.Y)}
}

func (ts testSigner) sign(t *testing.T, hash []byte) (r, s *big.Int) {
	t.Helper()

	r, s, err := ecdsa.Sign(rand.Reader, ts.key, hash)
	if err != nil {
		t.Fatalf("Sign: %s", err)
	}
	return r, s
}

func TestVerifyECDSA(t *testing.T) {
	t.Parallel()

	// longer than every group order but brainpoolP512r1's, so most curves truncate it
	digest := sha512.Sum512([]byte("gmrtd primecurve"))
	hash := digest[:]

	for _, tc := range allCurves() {
		c := tc.curve
		n := c.params.N
		signer := newTestSigner(t, c)
		other := newTestSigner(t, c)
		r, s := signer.sign(t, hash)

		otherHash := bytes.Clone(hash)
		otherHash[0] ^= 1

		testCases := []struct {
			name string
			pub  []byte
			hash []byte
			r, s *big.Int
			want bool
		}{
			{"valid", signer.pub, hash, r, s, true},
			{"another hash", signer.pub, otherHash, r, s, false},
			{"empty hash", signer.pub, nil, r, s, false},
			{"another key", other.pub, hash, r, s, false},
			{"r and s swapped", signer.pub, hash, s, r, false},
			{"s negated modulo N", signer.pub, hash, r, new(big.Int).Sub(n, s), true},
			{"r off by one", signer.pub, hash, new(big.Int).Add(r, big.NewInt(1)), s, false},
			{"r plus N", signer.pub, hash, new(big.Int).Add(r, n), s, false},
			{"s plus N", signer.pub, hash, r, new(big.Int).Add(s, n), false},
			{"r zero", signer.pub, hash, new(big.Int), s, false},
			{"s zero", signer.pub, hash, r, new(big.Int), false},
			{"r equal to N", signer.pub, hash, n, s, false},
			{"s equal to N", signer.pub, hash, r, n, false},
			{"r negative", signer.pub, hash, new(big.Int).Neg(r), s, false},
			{"s negative", signer.pub, hash, r, new(big.Int).Neg(s), false},
			{"r nil", signer.pub, hash, nil, s, false},
			{"s nil", signer.pub, hash, r, nil, false},
			{"key off the curve", negateLastBit(signer.pub), hash, r, s, false},
			{"key truncated", signer.pub[:len(signer.pub)-1], hash, r, s, false},
			{"key missing", nil, hash, r, s, false},
		}
		for _, sig := range testCases {
			if got := c.VerifyECDSA(sig.pub, sig.hash, sig.r, sig.s); got != sig.want {
				t.Errorf("%s: VerifyECDSA(%s) = %t, want %t", tc.name, sig.name, got, sig.want)
			}
		}
	}
}

func negateLastBit(p []byte) []byte {
	out := bytes.Clone(p)
	out[len(out)-1] ^= 1
	return out
}

// Hashes of every length must be handled as crypto/ecdsa handles them: one longer than the
// group order is cut to its leftmost bits. The curves are a small, a medium and the largest
// one, so that each hash length is shorter than one order and longer than another.
func TestVerifyECDSAHashLengths(t *testing.T) {
	t.Parallel()

	for _, c := range []*Curve{BrainpoolP160r1(), BrainpoolP256r1(), BrainpoolP512r1()} {
		tc := namedCurve{name: c.Name(), curve: c}
		signer := newTestSigner(t, c)

		for _, length := range []int{1, 20, 32, 64, 100} {
			hash := make([]byte, length)
			rand.Read(hash)
			r, s := signer.sign(t, hash)

			if !c.VerifyECDSA(signer.pub, hash, r, s) {
				t.Errorf("%s: a signature of a %d-byte hash did not verify", tc.name, length)
			}

			changed := bytes.Clone(hash)
			changed[0] ^= 0x80
			want := ecdsa.Verify(&signer.key.PublicKey, changed, r, s)
			if got := c.VerifyECDSA(signer.pub, changed, r, s); got != want || got {
				t.Errorf("%s: %d-byte hash with its first bit changed: verified = %t, crypto/ecdsa says %t", tc.name, length, got, want)
			}

			changed = bytes.Clone(hash)
			changed[length-1] ^= 1
			want = ecdsa.Verify(&signer.key.PublicKey, changed, r, s)
			if got := c.VerifyECDSA(signer.pub, changed, r, s); got != want {
				t.Errorf("%s: %d-byte hash with its last bit changed: verified = %t, crypto/ecdsa says %t", tc.name, length, got, want)
			}
		}
	}
}

// Every order in this package is a whole number of bytes long, so only a made-up order shows
// that a hash is cut to the order's length in bits, not in bytes.
func TestHashToInt(t *testing.T) {
	testCases := []struct {
		name  string
		order int64
		hash  []byte
		want  int64
	}{
		{"shorter than the order", 0xFFFF, []byte{0x12}, 0x12},
		{"as long as the order", 0xFFFF, []byte{0x12, 0x34}, 0x1234},
		{"longer than the order", 0xFFFF, []byte{0x12, 0x34, 0x56}, 0x1234},
		{"order of 13 bits", 0x1FFF, []byte{0xFF, 0xFF, 0xFF}, 0x1FFF},
		{"order of 13 bits, short hash", 0x1FFF, []byte{0xFF}, 0xFF},
		{"order of 9 bits", 0x1FF, []byte{0x80, 0x80}, 0x101},
		{"empty", 0xFFFF, nil, 0},
	}

	for _, tc := range testCases {
		c := &Curve{params: &elliptic.CurveParams{N: big.NewInt(tc.order)}}
		if got := c.hashToInt(tc.hash); got.Int64() != tc.want {
			t.Errorf("%s: hashToInt(%X) = %X, want %X", tc.name, tc.hash, got, tc.want)
		}
	}
}

func TestVerifyECDSAASN1(t *testing.T) {
	digest := sha512.Sum512([]byte("gmrtd primecurve"))
	hash := digest[:32]

	for _, tc := range allCurves() {
		c := tc.curve
		signer := newTestSigner(t, c)
		r, s := signer.sign(t, hash)

		sig, err := asn1.Marshal(struct{ R, S *big.Int }{r, s})
		if err != nil {
			t.Fatal(err)
		}
		if !c.VerifyECDSAASN1(signer.pub, hash, sig) {
			t.Errorf("%s: signature did not verify", tc.name)
		}

		// the same two integers in an encoding that is not their DER encoding
		extraElement, _ := asn1.Marshal(struct{ R, S, T *big.Int }{r, s, big.NewInt(0)})
		longLength := append([]byte{0x30, 0x81, sig[1]}, sig[2:]...)
		paddedInteger, _ := asn1.Marshal(struct {
			R asn1.RawValue
			S *big.Int
		}{asn1.RawValue{Tag: asn1.TagInteger, Bytes: append([]byte{0}, positiveBytes(r)...)}, s})
		negative, _ := asn1.Marshal(struct{ R, S *big.Int }{new(big.Int).Neg(r), s})

		malformed := map[string][]byte{
			"nil":                        nil,
			"empty":                      {},
			"truncated":                  sig[:len(sig)-1],
			"trailing byte":              append(bytes.Clone(sig), 0),
			"extra element":              extraElement,
			"long-form length":           longLength,
			"integer with a zero prefix": paddedInteger,
			"negative r":                 negative,
			"not a sequence":             append([]byte{0x31}, sig[1:]...),
			"one integer":                {0x30, 0x03, 0x02, 0x01, 0x01},
		}
		for name, bad := range malformed {
			if c.VerifyECDSAASN1(signer.pub, hash, bad) {
				t.Errorf("%s: VerifyECDSAASN1 accepted a signature that is %s", tc.name, name)
			}
			// crypto/ecdsa is the reference for which encodings are signatures at all
			if ecdsa.VerifyASN1(&signer.key.PublicKey, hash, bad) {
				t.Errorf("%s: crypto/ecdsa accepts a signature that is %s, so the case is wrong", tc.name, name)
			}
		}
	}
}

// positiveBytes returns the content of the DER INTEGER for v, which is not negative.
func positiveBytes(v *big.Int) []byte {
	out := v.Bytes()
	if len(out) == 0 || out[0]&0x80 != 0 {
		out = append([]byte{0}, out...)
	}
	return out
}

func TestParseSignature(t *testing.T) {
	testCases := []struct {
		name   string
		sig    []byte
		wantR  int64
		wantS  int64
		wantOk bool
	}{
		{"smallest values", []byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02}, 1, 2, true},
		{"negative r", []byte{0x30, 0x06, 0x02, 0x01, 0xFF, 0x02, 0x01, 0x02}, -1, 2, true},
		{"high bit needs a zero byte", []byte{0x30, 0x07, 0x02, 0x02, 0x00, 0x80, 0x02, 0x01, 0x02}, 128, 2, true},
		{"needless zero byte", []byte{0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x02}, 0, 0, false},
		{"extra element in the sequence", []byte{0x30, 0x09, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x02, 0x01, 0x03}, 0, 0, false},
		{"bytes after the sequence", []byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x00}, 0, 0, false},
		{"long-form length", []byte{0x30, 0x81, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02}, 0, 0, false},
		{"indefinite length", []byte{0x30, 0x80, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x00, 0x00}, 0, 0, false},
		{"missing s", []byte{0x30, 0x03, 0x02, 0x01, 0x01}, 0, 0, false},
		{"empty integer", []byte{0x30, 0x05, 0x02, 0x00, 0x02, 0x01, 0x02}, 0, 0, false},
		{"octet string for r", []byte{0x30, 0x06, 0x04, 0x01, 0x01, 0x02, 0x01, 0x02}, 0, 0, false},
		{"empty", nil, 0, 0, false},
	}

	for _, tc := range testCases {
		r, s, ok := parseSignature(tc.sig)
		if ok != tc.wantOk {
			t.Errorf("%s: ok = %t, want %t", tc.name, ok, tc.wantOk)
			continue
		}
		if ok && (r.Int64() != tc.wantR || s.Int64() != tc.wantS) {
			t.Errorf("%s: (r, s) = (%s, %s), want (%d, %d)", tc.name, r, s, tc.wantR, tc.wantS)
		}
	}
}

// For altered signatures the verdict must be the one that crypto/ecdsa gave when cms and
// activeauth verified signatures on these curves through it. Altering a signature tests how
// it is parsed, which does not depend on the curve, so the smallest curve, which is the
// fastest, stands for all of them.
func TestVerifyECDSAMatchesStandardLibrary(t *testing.T) {
	t.Parallel()

	c := BrainpoolP160r1()
	signer := newTestSigner(t, c)

	hash := make([]byte, 20)
	rand.Read(hash)
	sig, err := ecdsa.SignASN1(rand.Reader, signer.key, hash)
	if err != nil {
		t.Fatalf("SignASN1: %s", err)
	}
	if !c.VerifyECDSAASN1(signer.pub, hash, sig) {
		t.Fatalf("signature %X did not verify", sig)
	}

	for i := range sig {
		altered := bytes.Clone(sig)
		altered[i] ^= 1 << (i % 8)
		want := ecdsa.VerifyASN1(&signer.key.PublicKey, hash, altered)
		if got := c.VerifyECDSAASN1(signer.pub, hash, altered); got != want {
			t.Fatalf("signature %X: verified = %t, crypto/ecdsa says %t", altered, got, want)
		}
	}
}
