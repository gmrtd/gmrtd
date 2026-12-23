package cryptoutils

import (
	"bytes"
	"testing"

	"github.com/gmrtd/gmrtd/utils"
)

// FuzzISO9797Method2Unpad fuzzes the padding-removal step applied to decrypted
// secure-messaging plaintext (iso7816.SecureMessaging.cryptoUnpad). Standalone
// []byte -> ([]byte, error), no session/receiver needed. Also checks that the block-aware
// ISO9797Method2UnpadBlock round-trips with ISO9797Method2Pad.
func FuzzISO9797Method2Unpad(f *testing.F) {
	f.Add([]byte(nil))
	f.Add([]byte{})
	f.Add(utils.HexToBytes("123456788080"))
	f.Add(utils.HexToBytes("12348000000000"))
	f.Add(utils.HexToBytes("800000"))
	f.Add([]byte{0x12, 0x34, 0x56, 0x78}) // not padded

	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ISO9797Method2Unpad(data)
		// The block-aware variant used for secure messaging must round-trip with Pad.
		for _, blockSize := range []int{8, 16} {
			if out, err := ISO9797Method2UnpadBlock(data, blockSize); err == nil && !bytes.Equal(ISO9797Method2Pad(out, blockSize), data) {
				t.Fatalf("UnpadBlock(%x, %d) = %x does not re-pad to the input", data, blockSize, out)
			}
		}
	})
}

// FuzzDecodeX962EcPoint fuzzes the X9.62 EC public-point decoder, called on
// chip-supplied bytes in several places (PACE/Chip Authentication dynamic auth
// data, evidence replay, and CMS certificate public keys) — see curve_test.go's
// TestCurveDecodePoint for the same error-shape cases used as seeds here.
func FuzzDecodeX962EcPoint(f *testing.F) {
	// constant-time curves of the two nistec backends, and the curves gmrtd implements itself
	curves := []*Curve{P256(), P521(), BrainpoolP256r1(), BrainpoolP320r1(), P192()}

	validP256Uncompressed, err := P256().EncodePoint(mustBasePoint(f, P256()))
	if err != nil {
		f.Fatal(err)
	}

	f.Add([]byte(nil))
	f.Add([]byte{})
	f.Add(validP256Uncompressed)
	f.Add(validP256Uncompressed[:len(validP256Uncompressed)-1]) // truncated
	f.Add([]byte{0x04, 0x01, 0x02, 0x03, 0x04})                 // random invalid bytes
	f.Add(append([]byte{0x05}, validP256Uncompressed[1:]...))   // wrong format prefix
	f.Add(append([]byte{0x03}, validP256Uncompressed[1:33]...)) // compressed
	for _, curve := range curves[1:] {
		encoded, err := curve.EncodePoint(mustBasePoint(f, curve))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(encoded)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		for _, curve := range curves {
			point, err := curve.DecodePoint(data)

			// the decoder this one replaced must accept the same encodings
			if _, oldErr := DecodeX962EcPoint(curve.Elliptic(), data); (err == nil) != (oldErr == nil) {
				t.Fatalf("%s: DecodePoint(%x) = %v, but DecodeX962EcPoint = %v", curve, data, err, oldErr)
			}
			if err != nil {
				continue
			}

			if encoded, err := curve.EncodePoint(point); err != nil || !bytes.Equal(encoded, data) {
				t.Fatalf("%s: decoded point (%x) encodes to %x (%v)", curve, data, encoded, err)
			}
			// no point of a curve of prime order has order 2, so doubling an accepted point
			// must give another point
			doubled, err := curve.ScalarMult(point, []byte{0x02})
			if err != nil {
				t.Fatalf("%s: 2*(%x): %s", curve, data, err)
			}
			if _, err := curve.EncodePoint(doubled); err != nil {
				t.Fatalf("%s: 2*(%x) is not on the curve: %s", curve, data, err)
			}
			if sum, err := curve.Add(point, point); err != nil || !sum.Equal(*doubled) {
				t.Fatalf("%s: (%x) added to itself is %v (%v), want %v", curve, data, sum, err, doubled)
			}
		}
	})
}
