package cryptoutils

import (
	"bytes"
	"crypto/elliptic"
	"testing"

	"github.com/gmrtd/gmrtd/internal/primecurve"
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
// data, evidence replay, and CMS certificate public keys) — see cryptoutils_test.go's
// TestDecodeX962EcPoint for the same curve/error-shape cases used as seeds here.
func FuzzDecodeX962EcPoint(f *testing.F) {
	p256 := elliptic.P256()
	validP256Uncompressed := elliptic.Marshal(p256, p256.Params().Gx, p256.Params().Gy)

	// the standard library's own curve, and the curves gmrtd implements itself
	curves := []elliptic.Curve{p256, primecurve.BrainpoolP256r1(), primecurve.BrainpoolP320r1(), EllipticP192()}

	f.Add([]byte(nil))
	f.Add([]byte{})
	f.Add(validP256Uncompressed)
	f.Add(validP256Uncompressed[:len(validP256Uncompressed)-1]) // truncated
	f.Add([]byte{0x04, 0x01, 0x02, 0x03, 0x04})                 // random invalid bytes
	f.Add(append([]byte{0x05}, validP256Uncompressed[1:]...))   // wrong format prefix
	for _, curve := range curves[1:] {
		f.Add(elliptic.Marshal(curve, curve.Params().Gx, curve.Params().Gy))
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		for _, curve := range curves {
			point, err := DecodeX962EcPoint(curve, data)
			if err != nil {
				continue
			}
			// callers multiply any point this accepts, which panics for one off the curve
			if !curve.IsOnCurve(point.X, point.Y) {
				t.Fatalf("decoded point (%x) is not on the curve", data)
			}
			if shared := DoEcDh([]byte{0x02}, point, curve); !curve.IsOnCurve(shared.X, shared.Y) {
				t.Fatalf("2*(%x) is not on the curve", data)
			}
		}
	})
}
