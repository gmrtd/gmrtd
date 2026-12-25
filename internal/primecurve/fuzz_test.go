package primecurve

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"math/big"
	"testing"

	"github.com/gmrtd/gmrtd/utils"
)

// FuzzVerifyECDSAASN1 fuzzes the verification of a DER-encoded ECDSA signature. Signatures
// come from certificates and from the Document Security Object, so whoever made a document
// chooses their bytes. The seed is a signature made by OpenSSL (see brainpoolKnownAnswers):
// changing it reaches the encodings that hold the same two integers but are not DER, which
// must not verify.
//
// The verdict has to be the one of crypto/ecdsa, which has its own parser and still accepts
// the curve through the deprecated path that gmrtd used before. brainpoolP160r1 is the
// fastest curve, and neither parsing nor the arithmetic depends on which curve it is.
func FuzzVerifyECDSAASN1(f *testing.F) {
	var known knownAnswer
	for _, ka := range brainpoolKnownAnswers() {
		if ka.curve == BrainpoolP160r1() {
			known = ka
		}
	}
	if known.signature == "" {
		f.Fatal("no known answer with a signature for brainpoolP160r1")
	}

	c := known.curve
	x, y := new(big.Int).SetBytes(utils.HexToBytes(known.xA)), new(big.Int).SetBytes(utils.HexToBytes(known.yA))
	pub := encodeXY(c, x, y)
	//lint:ignore SA1019 crypto/ecdsa is the reference, and takes a key on this curve only through these fields
	legacy := &ecdsa.PublicKey{Curve: c.Elliptic(), X: x, Y: y}

	digest := sha256.Sum256([]byte(known.msg))
	sig := utils.HexToBytes(known.signature)

	f.Add(sig, digest[:])
	f.Add(sig[:len(sig)-1], digest[:])                       // truncated
	f.Add(append(bytes.Clone(sig), 0x00), digest[:])         // byte after the SEQUENCE
	f.Add(append([]byte{0x30, 0x81}, sig[1:]...), digest[:]) // long-form length
	f.Add(sig, digest[:20])                                  // hash as long as the group order
	f.Add(sig, []byte(nil))
	f.Add([]byte(nil), digest[:])
	f.Add([]byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01}, digest[:])

	f.Fuzz(func(t *testing.T, sig, hash []byte) {
		got := c.VerifyECDSAASN1(pub, hash, sig)
		if want := ecdsa.VerifyASN1(legacy, hash, sig); got != want {
			t.Fatalf("VerifyECDSAASN1(sig %x, hash %x) = %t, crypto/ecdsa says %t", sig, hash, got, want)
		}
	})
}
