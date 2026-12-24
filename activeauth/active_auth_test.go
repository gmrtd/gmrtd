package activeauth

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"math/big"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/gmrtd/gmrtd/cms"
	"github.com/gmrtd/gmrtd/cryptoutils"
	"github.com/gmrtd/gmrtd/document"
	"github.com/gmrtd/gmrtd/iso7816"
	"github.com/gmrtd/gmrtd/oid"
	"github.com/gmrtd/gmrtd/tlv"
	"github.com/gmrtd/gmrtd/utils"
)

func TestDoActiveAuth(t *testing.T) {
	// "doActiveAuth","SM(pre)":"(alg:1, ksenc:b99d546108eaa251570876b6d3456dce, ksmac:e3857ca24946251c151c540e13f2cd51, ssc:00000000000000cc)"}
	//
	// DG15: 6F8201023081FF300D06092A864886F70D01010105000381ED003081E90281E100BB8F93F4DC95E205CDA17C6927AB1E365B13065D03CD12E0FCE95D96840529453202F56CC4C13F77CD062930C8BC89A2873B257045C286E601CF3C09323A53103314902804AA10A314628CE222206A8866946A36B442041BB54AC81E6855DD1D6E16101833D65A191C20AC8B33B8A1A32920F46043F8031CF2BC17417030865FC5BE5A39DEE423BCBA3CA8177168EB23CFE01BA43EC87711B1CFFF85DB46F300DD8AE317B50D543B573E119E23AF7070D0B2FED6A3B2313A5EC02A531AAED1741F4390D1013E2A0F081EAC5DC8B0A1B2C6BDB1206F08D30E3643E1E5BDF536110203010001
	// RND.IFD: 96302b0f3d7e7864
	//
	// cAPDU: 0c88000020871101ed7f8cb47a4eea086324a7f9dd7427809701008e0897f54bae49aa71f800
	// rAPDU: 8781e901d04ca80f527df94f4a430d3d6e6cb6c2af4c6756c068a93132d147fa27833125304132981b8bd8009448e89f259eec8552b54285cef9d8f1b7fb31b9f279221c7e925f4951811f3fe2e01d76e68dbc7cde9c873c5f61862f3c5469792a72f92c8943b890436f5e9feaead9f2a361fcd7a615493d1b3519865f32ee9a125886588eb21fee0e709353d0731139fdc958d6b2127fad6947b438998b526819803f70f78614cd42f4a6619c6af95dfd2ab09bedf71e707abc39a250aee68006d522ad37d159674984a07d11c001022c853aeb7acdb059ede5721a3b9f20441bda7e242ee8df1369d25316990290008e08fd2493147866f0ed9000
	//
	// AA enabled

	var err error

	var nfc *iso7816.NfcSession

	{
		var transceiver *iso7816.MockTransceiver = new(iso7816.MockTransceiver)

		// add in expected request/response tuples
		transceiver.AddReqRsp("0c88000020871101ed7f8cb47a4eea086324a7f9dd7427809701008e0897f54bae49aa71f800", "8781e901d04ca80f527df94f4a430d3d6e6cb6c2af4c6756c068a93132d147fa27833125304132981b8bd8009448e89f259eec8552b54285cef9d8f1b7fb31b9f279221c7e925f4951811f3fe2e01d76e68dbc7cde9c873c5f61862f3c5469792a72f92c8943b890436f5e9feaead9f2a361fcd7a615493d1b3519865f32ee9a125886588eb21fee0e709353d0731139fdc958d6b2127fad6947b438998b526819803f70f78614cd42f4a6619c6af95dfd2ab09bedf71e707abc39a250aee68006d522ad37d159674984a07d11c001022c853aeb7acdb059ede5721a3b9f20441bda7e242ee8df1369d25316990290008e08fd2493147866f0ed9000")

		nfc = iso7816.NewNfcSession(transceiver)
	}

	// setup SM
	{
		sm, err := iso7816.NewSecureMessaging(cryptoutils.TDES, utils.HexToBytes("b99d546108eaa251570876b6d3456dce"), utils.HexToBytes("e3857ca24946251c151c540e13f2cd51"))
		if err != nil {
			t.Errorf("Unexpected error: %s", err)
		}

		err = sm.SetSSC(utils.HexToBytes("00000000000000cc"))
		if err != nil {
			t.Fatalf("Unexpected error: %s", err)
		}

		nfc.SetSecureMessaging(sm)
	}

	// setup static randoms for test
	getTestRandomBytesFn := func() func(length int) []byte {
		var idx int

		return func(length int) []byte {
			var out []byte

			switch idx {
			case 0:
				out = utils.HexToBytes("96302b0f3d7e7864")
			default:
				t.Errorf("Invalid index (idx:%1d)", idx)
			}

			// sanity check that length matches requested amount
			if len(out) != length {
				t.Errorf("Test data length does NOT match amount requested (req:%d, act:%d)", length, len(out))
			}

			idx++

			return out
		}
	}

	var doc document.Document

	var dg15bytes []byte = utils.HexToBytes("6F8201023081FF300D06092A864886F70D01010105000381ED003081E90281E100BB8F93F4DC95E205CDA17C6927AB1E365B13065D03CD12E0FCE95D96840529453202F56CC4C13F77CD062930C8BC89A2873B257045C286E601CF3C09323A53103314902804AA10A314628CE222206A8866946A36B442041BB54AC81E6855DD1D6E16101833D65A191C20AC8B33B8A1A32920F46043F8031CF2BC17417030865FC5BE5A39DEE423BCBA3CA8177168EB23CFE01BA43EC87711B1CFFF85DB46F300DD8AE317B50D543B573E119E23AF7070D0B2FED6A3B2313A5EC02A531AAED1741F4390D1013E2A0F081EAC5DC8B0A1B2C6BDB1206F08D30E3643E1E5BDF536110203010001")

	err = doc.NewDG(15, dg15bytes)
	if err != nil {
		t.Errorf("Unexpected error: %s", err)
	}

	var activeAuth *ActiveAuth = NewActiveAuth(nfc, &doc)

	activeAuth.randomBytesFn = getTestRandomBytesFn()

	var result *document.ActiveAuthResult

	result, err = activeAuth.DoActiveAuth()
	if err != nil {
		t.Errorf("Unexpected error: %s", err)
	}

	// verify Result is as expected
	var expResult *document.ActiveAuthResult = &document.ActiveAuthResult{
		Success: true,
		Evidence: &document.ActiveAuthEvidence{
			Algorithm: oid.OidRsaEncryption,
			Nonce:     utils.HexToBytes("96302b0f3d7e7864"),
			Signature: utils.HexToBytes("474256306840c0ab1b63c10e1c26bdfef4a0dd843920283cc4e6e70a60f2bd25dc7725f9677bc1cde66379dc28b38e8490f33afb2d10f9980c44c0bfc175d2b6684218f535c92fdd3e18db770a9ccbf91db3c7f0138e6d9e94b9bc8371761e3abed5e5e9b260279cfb238b58ae0d6a01da51c74c2a3ecd62c448bd9f20127f7384587287fa971204234e55b1a856c3e5aaaa620bb799a68fbae08ee132bb61683eba9b0b40dc1e54641cad975b16991cab50af82e3f3985afd19e7427a125f5b4b9878b12a5d2e01c7eedca3bb41c6fc05dccd818bce379d04b1f2f5d43487d3"),
		},
	}
	if !reflect.DeepEqual(result, expResult) {
		t.Errorf("Result differs to expected [Act] %+v [Exp] %+v", result, expResult)
	}

	// verify that captured evidence can be independently verified
	{
		verifyResult, err := VerifyEvidence(&doc, result.Evidence)
		if err != nil {
			t.Errorf("VerifyEvidence failed: %s", err)
		}
		if verifyResult == nil || !verifyResult.Success {
			t.Errorf("Evidence verification failed: expected success")
		}
	}

	// verify Secure-Messaging post-state is correct
	// NB active-auth does NOT setup a new SM, do we just sanity check that it's still there with the correct SSC (ie +2)
	{
		smExp, err := iso7816.NewSecureMessaging(cryptoutils.TDES, utils.HexToBytes("b99d546108eaa251570876b6d3456dce"), utils.HexToBytes("e3857ca24946251c151c540e13f2cd51"))
		if err != nil {
			t.Errorf("Unexpected error: %s", err)
		}

		err = smExp.SetSSC(utils.HexToBytes("00000000000000ce"))
		if err != nil {
			t.Fatalf("Unexpected error: %s", err)
		}

		var smAct *iso7816.SecureMessaging = nfc.SM().(*iso7816.SecureMessaging)
		if !smExp.Equal(*smAct) {
			t.Errorf("SecureMessaging differs to expected")
		}
	}

}

func TestDoActiveAuthCapturesReplayableECDSAEvidence(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dg15, err := makeDG15FromECPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	var doc document.Document
	if err := doc.NewDG(15, dg15); err != nil {
		t.Fatal(err)
	}
	challenge := utils.HexToBytes("96302b0f3d7e7864")
	// Without a DG14 ActiveAuthenticationInfo the hash isn't signalled, so verification tries
	// each permitted hash for the curve, curve-matched first: SHA-256 for P-256. The response
	// uses the ICAO plain r||s encoding.
	r, s, err := ecdsa.Sign(rand.Reader, key, cryptoutils.CryptoHash(crypto.SHA256, challenge))
	if err != nil {
		t.Fatal(err)
	}
	signature := concatRSFixed(key.Curve, r, s)
	var chip iso7816.MockTransceiver
	chip.AddReqRsp("008800000896302b0f3d7e786400", utils.BytesToHex(signature)+"9000")
	aa, err := NewActiveAuth(iso7816.NewNfcSession(&chip), &doc).WithChallenge(challenge)
	if err != nil {
		t.Fatal(err)
	}
	result, err := aa.DoActiveAuth()
	if err != nil || result == nil || !result.Success || result.Evidence == nil {
		t.Fatalf("expected successful ECDSA capture, err=%v", err)
	}
	evidence := result.Evidence
	if !evidence.Algorithm.Equal(oid.OidEcPublicKey) || !bytes.Equal(evidence.Nonce, challenge) || !bytes.Equal(evidence.Signature, signature) {
		t.Fatal("captured evidence differs from the EC key, challenge or signature used in the exchange")
	}
	replayed, err := VerifyEvidence(&doc, evidence)
	if err != nil || replayed == nil || !replayed.Success {
		t.Fatalf("ECDSA replay failed: %v", err)
	}
	changed := *evidence
	changed.Nonce = bytes.Clone(challenge)
	changed.Nonce[0] ^= 1
	if got, err := VerifyEvidence(&doc, &changed); err == nil || (got != nil && got.Success) {
		t.Fatal("accepted the captured signature for a different nonce")
	}
}

func TestWithChallenge(t *testing.T) {
	// "doActiveAuth","SM(pre)":"(alg:1, ksenc:b99d546108eaa251570876b6d3456dce, ksmac:e3857ca24946251c151c540e13f2cd51, ssc:00000000000000cc)"}
	//
	// Same test vectors as TestDoActiveAuth but challenge is supplied by caller instead of generated randomly.

	var err error

	var nfc *iso7816.NfcSession

	{
		var transceiver *iso7816.MockTransceiver = new(iso7816.MockTransceiver)

		transceiver.AddReqRsp("0c88000020871101ed7f8cb47a4eea086324a7f9dd7427809701008e0897f54bae49aa71f800", "8781e901d04ca80f527df94f4a430d3d6e6cb6c2af4c6756c068a93132d147fa27833125304132981b8bd8009448e89f259eec8552b54285cef9d8f1b7fb31b9f279221c7e925f4951811f3fe2e01d76e68dbc7cde9c873c5f61862f3c5469792a72f92c8943b890436f5e9feaead9f2a361fcd7a615493d1b3519865f32ee9a125886588eb21fee0e709353d0731139fdc958d6b2127fad6947b438998b526819803f70f78614cd42f4a6619c6af95dfd2ab09bedf71e707abc39a250aee68006d522ad37d159674984a07d11c001022c853aeb7acdb059ede5721a3b9f20441bda7e242ee8df1369d25316990290008e08fd2493147866f0ed9000")

		nfc = iso7816.NewNfcSession(transceiver)
	}

	{
		sm, err := iso7816.NewSecureMessaging(cryptoutils.TDES, utils.HexToBytes("b99d546108eaa251570876b6d3456dce"), utils.HexToBytes("e3857ca24946251c151c540e13f2cd51"))
		if err != nil {
			t.Errorf("Unexpected error: %s", err)
		}

		err = sm.SetSSC(utils.HexToBytes("00000000000000cc"))
		if err != nil {
			t.Fatalf("Unexpected error: %s", err)
		}

		nfc.SetSecureMessaging(sm)
	}

	var doc document.Document

	var dg15bytes []byte = utils.HexToBytes("6F8201023081FF300D06092A864886F70D01010105000381ED003081E90281E100BB8F93F4DC95E205CDA17C6927AB1E365B13065D03CD12E0FCE95D96840529453202F56CC4C13F77CD062930C8BC89A2873B257045C286E601CF3C09323A53103314902804AA10A314628CE222206A8866946A36B442041BB54AC81E6855DD1D6E16101833D65A191C20AC8B33B8A1A32920F46043F8031CF2BC17417030865FC5BE5A39DEE423BCBA3CA8177168EB23CFE01BA43EC87711B1CFFF85DB46F300DD8AE317B50D543B573E119E23AF7070D0B2FED6A3B2313A5EC02A531AAED1741F4390D1013E2A0F081EAC5DC8B0A1B2C6BDB1206F08D30E3643E1E5BDF536110203010001")

	err = doc.NewDG(15, dg15bytes)
	if err != nil {
		t.Errorf("Unexpected error: %s", err)
	}

	callerChallenge := utils.HexToBytes("96302b0f3d7e7864")

	activeAuth, err := NewActiveAuth(nfc, &doc).WithChallenge(callerChallenge)
	if err != nil {
		t.Fatalf("WithChallenge unexpected error: %s", err)
	}

	result, err := activeAuth.DoActiveAuth()
	if err != nil {
		t.Errorf("Unexpected error: %s", err)
	}

	if result == nil || !result.Success {
		t.Fatalf("Expected successful result")
	}

	if !bytes.Equal(result.Evidence.Nonce, callerChallenge) {
		t.Errorf("Nonce differs from supplied challenge (exp:%x) (act:%x)", callerChallenge, result.Evidence.Nonce)
	}
}

func TestWithChallengeInvalidSize(t *testing.T) {
	testCases := []struct {
		name      string
		challenge []byte
	}{
		{"empty", []byte{}},
		{"7 bytes", make([]byte, 7)},
		{"9 bytes", make([]byte, 9)},
		{"16 bytes", make([]byte, 16)},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			nfc := iso7816.NewNfcSession(new(iso7816.MockTransceiver))
			var doc document.Document
			_, err := NewActiveAuth(nfc, &doc).WithChallenge(tc.challenge)
			if err == nil {
				t.Errorf("Expected error for challenge of length %d", len(tc.challenge))
			}
		})
	}
}

func TestDoActiveAuthMissingDg15(t *testing.T) {
	var doc document.Document

	var nfc *iso7816.NfcSession = iso7816.NewNfcSession(new(iso7816.MockTransceiver))

	var activeAuth *ActiveAuth = NewActiveAuth(nfc, &doc)

	result, err := activeAuth.DoActiveAuth()

	if err != nil {
		t.Errorf("Unexpected error: %s", err)
	}

	if result != nil {
		t.Errorf("Unexpected result")
	}
}

func TestDecodeF(t *testing.T) {
	testCases := []struct {
		rndIfd     []byte
		f          []byte
		expM1      []byte
		expD       []byte
		expHashAlg crypto.Hash
	}{
		{
			// SHA-1
			rndIfd:     utils.HexToBytes("0102030405060708"),
			f:          utils.HexToBytes("6A1234567890ABCDEF1234567890ABCDEF11223344e9b287952a913cc5b60ff74ecfc87e40e81563b1BC"),
			expM1:      utils.HexToBytes("1234567890ABCDEF1234567890ABCDEF11223344"),
			expD:       utils.HexToBytes("e9b287952a913cc5b60ff74ecfc87e40e81563b1"),
			expHashAlg: crypto.SHA1,
		},
		{
			// SHA-224
			rndIfd:     utils.HexToBytes("0102030405060708"),
			f:          utils.HexToBytes("6A1234567890ABCDEF1234567890ABCDEF11223344aefc05e88f48eb88d367ba3dacb7d6a8543ec02bd315e47ddbe2045d38CC"),
			expM1:      utils.HexToBytes("1234567890ABCDEF1234567890ABCDEF11223344"),
			expD:       utils.HexToBytes("aefc05e88f48eb88d367ba3dacb7d6a8543ec02bd315e47ddbe2045d"),
			expHashAlg: crypto.SHA224,
		},
		{
			// SHA-256
			rndIfd:     utils.HexToBytes("0102030405060708"),
			f:          utils.HexToBytes("6A1234567890ABCDEF1234567890ABCDEF11223344783980d44fd3a80f0e4210eb9c73ea399932062d465438f8e1ff13377de8308934CC"),
			expM1:      utils.HexToBytes("1234567890ABCDEF1234567890ABCDEF11223344"),
			expD:       utils.HexToBytes("783980d44fd3a80f0e4210eb9c73ea399932062d465438f8e1ff13377de83089"),
			expHashAlg: crypto.SHA256,
		},
		{
			// SHA-384
			rndIfd:     utils.HexToBytes("0102030405060708"),
			f:          utils.HexToBytes("6A1234567890ABCDEF1234567890ABCDEF112233448e0873b0baf595a777b497779981bd94dda3a81fd61cf2d526ab490f2d6cbcecc6eab5804df4e0a70169d4d0d6c07e7536CC"),
			expM1:      utils.HexToBytes("1234567890ABCDEF1234567890ABCDEF11223344"),
			expD:       utils.HexToBytes("8e0873b0baf595a777b497779981bd94dda3a81fd61cf2d526ab490f2d6cbcecc6eab5804df4e0a70169d4d0d6c07e75"),
			expHashAlg: crypto.SHA384,
		},
		{
			// SHA-512
			rndIfd:     utils.HexToBytes("0102030405060708"),
			f:          utils.HexToBytes("6A1234567890ABCDEF1234567890ABCDEF11223344968304e09f0c0ec86be4ade4b82d97d04283e3652b61193856c9ede1dac8962b3da9580fd77e9f9ef18a24c517d8d3b05f4eeb177e990ae1e80895c8bb28f51635CC"),
			expM1:      utils.HexToBytes("1234567890ABCDEF1234567890ABCDEF11223344"),
			expD:       utils.HexToBytes("968304e09f0c0ec86be4ade4b82d97d04283e3652b61193856c9ede1dac8962b3da9580fd77e9f9ef18a24c517d8d3b05f4eeb177e990ae1e80895c8bb28f516"),
			expHashAlg: crypto.SHA512,
		},
	}
	for _, tc := range testCases {
		m1, d, hashAlg, err := decodeF(tc.f)
		if err != nil {
			t.Errorf("Unexpected error: %s", err)
		}

		if !bytes.Equal(m1, tc.expM1) {
			t.Errorf("Incorrect m1 (Exp:%x) (Act:%x)", tc.expM1, m1)
		}

		if !bytes.Equal(d, tc.expD) {
			t.Errorf("Incorrect d (Exp:%x) (Act:%x)", tc.expD, d)
		}

		if hashAlg != tc.expHashAlg {
			t.Errorf("Incorrect hashAlg (Exp:%1d) (Act:%1d)", tc.expHashAlg, hashAlg)
		}

		// sanity check that hash works
		// NB this also verifies that the underlying hashAlg is linked
		{
			var m []byte = bytes.Clone(m1)
			m = append(m, tc.rndIfd...)

			calcD := cryptoutils.CryptoHash(hashAlg, m)

			if !bytes.Equal(calcD, d) {
				t.Errorf("Hash sanithy-check failed for constructed 'm' (Exp:%x) (Act:%x)", calcD, d)
			}
		}
	}
}

func TestDecodeFerrors(t *testing.T) {
	testCases := []struct {
		f []byte
	}{
		{
			// no-data
			f: nil,
		},
		{
			// bad header byte - not 0x6A
			f: utils.HexToBytes("6B000000"),
		},
		{
			// bad trailer byte (last byte)
			f: utils.HexToBytes("6A000000"),
		},
		{
			// bad trailer byte (2nd last byte)
			f: utils.HexToBytes("6A0000CC"),
		},
		{
			// sha-1, but too short to even extract the digest (d)
			f: utils.HexToBytes("6Ab287952a913cc5b60ff74ecfc87e40e81563b1BC"),
		},
	}
	for _, tc := range testCases {
		m1, d, hashAlg, err := decodeF(tc.f)

		if err == nil {
			t.Errorf("Error expected")
		}

		if len(m1) > 0 || len(d) > 0 || hashAlg != 0 {
			t.Errorf("Defaults expected for m1(%x),d(%x),hashAlg(%d)", m1, d, hashAlg)
		}
	}
}

// TestDecodeFWithLeadingZeros tests that decodeF correctly handles data with leading zeros
// This simulates the scenario where RsaDecryptWithPublicKey preserves leading zeros
// but those zeros are not part of the ISO/IEC 9796-2 format
func TestDecodeFWithLeadingZeros(t *testing.T) {
	// Create valid ISO/IEC 9796-2 formatted data (SHA-256)
	validData := utils.HexToBytes("6A1234567890ABCDEF1234567890ABCDEF11223344783980d44fd3a80f0e4210eb9c73ea399932062d465438f8e1ff13377de8308934CC")

	// Add leading zeros (simulating what RsaDecryptWithPublicKey might return after the fix)
	dataWithLeadingZeros := append([]byte{0x00, 0x00}, validData...)

	// The current implementation should fail without trimming
	_, _, _, err := decodeF(dataWithLeadingZeros)
	if err == nil {
		t.Error("Expected error when decodeF receives data with leading zeros")
	}

	// But after trimming, it should work
	trimmed := utils.TrimLeadingZeroBytes(dataWithLeadingZeros)
	m1, d, hashAlg, err := decodeF(trimmed)
	if err != nil {
		t.Errorf("Unexpected error after trimming: %s", err)
	}

	// Verify the decoded values
	expM1 := utils.HexToBytes("1234567890ABCDEF1234567890ABCDEF11223344")
	expD := utils.HexToBytes("783980d44fd3a80f0e4210eb9c73ea399932062d465438f8e1ff13377de83089")

	if !bytes.Equal(m1, expM1) {
		t.Errorf("Incorrect m1 (Exp:%x) (Act:%x)", expM1, m1)
	}

	if !bytes.Equal(d, expD) {
		t.Errorf("Incorrect d (Exp:%x) (Act:%x)", expD, d)
	}

	if hashAlg != crypto.SHA256 {
		t.Errorf("Incorrect hashAlg (Exp:%d) (Act:%d)", crypto.SHA256, hashAlg)
	}
}

// Build DG15 from an EC public key: DG15 = 0x6F || len || SPKI
func makeDG15FromECPublicKey(pub *ecdsa.PublicKey) ([]byte, error) {
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	node := tlv.NewTlvSimpleNode(0x6F, spki)
	return node.Encode(), nil
}

// Fixed-width concat r||s (each padded to curve size)
func concatRSFixed(curve elliptic.Curve, r, s *big.Int) []byte {
	nb := (curve.Params().BitSize + 7) / 8
	rb := leftPad(r.Bytes(), nb)
	sb := leftPad(s.Bytes(), nb)
	out := make([]byte, 0, nb*2)
	out = append(out, rb...)
	out = append(out, sb...)
	return out
}

func leftPad(b []byte, size int) []byte {
	if len(b) >= size {
		return b
	}
	out := make([]byte, size)
	copy(out[size-len(b):], b)
	return out
}

// DER/ASN.1 encoded signature (X9.62 format, used by some national ID cards)
func encodeDERSignature(r, s *big.Int) ([]byte, error) {
	return asn1.Marshal(struct {
		R, S *big.Int
	}{r, s})
}

func TestEcdsaValidateActiveAuthSignatureAllCurves(t *testing.T) {
	type testCase struct {
		name             string
		dg15bytes        []byte
		rndIfd           []byte
		signature        []byte
		expectErr        bool
		expResultSuccess bool
	}

	var cases []testCase

	// Programmatically generated DG15s for various curves
	curves := []struct {
		name string
		ec   elliptic.Curve
	}{
		{"P-256", elliptic.P256()},
		{"P-384", elliptic.P384()},
		{"P-521", elliptic.P521()},
	}

	for _, c := range curves {
		priv, err := ecdsa.GenerateKey(c.ec, rand.Reader)
		if err != nil {
			t.Fatalf("keygen %s: %v", c.name, err)
		}
		dg15, err := makeDG15FromECPublicKey(&priv.PublicKey)
		if err != nil {
			t.Fatalf("DG15 build %s: %v", c.name, err)
		}

		rndIfd := cryptoutils.RandomBytes(8)
		hashAlg := cryptoutils.CryptoHashFromEcPubKey(&priv.PublicKey) // your util: should map P-256->SHA-256, P-384->SHA-384, P-521->SHA-512 (commonly)
		hash := cryptoutils.CryptoHash(hashAlg, rndIfd)

		r, s, err := ecdsa.Sign(rand.Reader, priv, hash)
		if err != nil {
			t.Fatalf("sign %s: %v", c.name, err)
		}
		sig := concatRSFixed(c.ec, r, s)

		// Positive
		cases = append(cases, testCase{
			name:             c.name + " valid",
			dg15bytes:        dg15,
			rndIfd:           rndIfd,
			signature:        sig,
			expectErr:        false,
			expResultSuccess: true,
		})

		// Negative: wrong nonce (re-hash different rnd)
		wrongRnd := cryptoutils.RandomBytes(8)
		cases = append(cases, testCase{
			name:             c.name + " wrong nonce",
			dg15bytes:        dg15,
			rndIfd:           wrongRnd,
			signature:        sig,
			expectErr:        true,
			expResultSuccess: false,
		})

		// Negative: bit-flip signature (still correct length)
		bad := make([]byte, len(sig))
		copy(bad, sig)
		bad[0] ^= 0xFF
		cases = append(cases, testCase{
			name:             c.name + " invalid signature",
			dg15bytes:        dg15,
			rndIfd:           rndIfd,
			signature:        bad,
			expectErr:        true,
			expResultSuccess: false,
		})
	}

	for _, tc := range cases {
		var err error
		var dg15 *document.DG15

		dg15, err = document.NewDG15(tc.dg15bytes)
		if err != nil {
			t.Errorf("%s: NewDG(15, ...) error: %v", tc.name, err)
			continue
		}

		var aaResult *document.ActiveAuthResult

		aaResult, err = ValidateActiveAuthSignature(dg15, tc.signature, tc.rndIfd)
		if tc.expectErr && err == nil {
			t.Errorf("%s: expected error, got nil", tc.name)
		}
		if !tc.expectErr && err != nil {
			t.Errorf("%s: unexpected error: %v", tc.name, err)
		}
		// check result 'success'
		if aaResult.Success != tc.expResultSuccess {
			t.Errorf("Result 'success' differs to expected [act] %t [exp] %t", aaResult.Success, tc.expResultSuccess)

		}

		// For valid signatures, also verify via VerifyEvidence to test document-integrated verification
		if !tc.expectErr && aaResult.Success {
			doc := &document.Document{}
			if err := doc.NewDG(15, tc.dg15bytes); err != nil {
				t.Errorf("%s: Failed to create document for VerifyEvidence: %v", tc.name, err)
				continue
			}

			evidence := &document.ActiveAuthEvidence{
				Algorithm: aaResult.Evidence.Algorithm,
				Nonce:     tc.rndIfd,
				Signature: tc.signature,
			}

			verifyResult, err := VerifyEvidence(doc, evidence)
			if err != nil {
				t.Errorf("%s: VerifyEvidence failed: %v", tc.name, err)
			}
			if verifyResult == nil || !verifyResult.Success {
				t.Errorf("%s: VerifyEvidence returned unsuccessful result", tc.name)
			}
		}
	}
}

// TestEcdsaValidateActiveAuthSignatureDERFormat tests that DER-encoded ECDSA signatures
// are correctly validated. This format is used by some national ID cards (e.g., Portuguese
// Cartão de Cidadão) instead of the plain r||s format specified in ICAO 9303.
func TestEcdsaValidateActiveAuthSignatureDERFormat(t *testing.T) {
	type testCase struct {
		name             string
		dg15bytes        []byte
		rndIfd           []byte
		signature        []byte
		expectErr        bool
		expResultSuccess bool
	}

	var cases []testCase

	// Test DER-encoded signatures for various curves
	curves := []struct {
		name string
		ec   elliptic.Curve
	}{
		{"P-256", elliptic.P256()},
		{"P-384", elliptic.P384()},
		{"P-521", elliptic.P521()},
	}

	for _, c := range curves {
		priv, err := ecdsa.GenerateKey(c.ec, rand.Reader)
		if err != nil {
			t.Fatalf("keygen %s: %v", c.name, err)
		}
		dg15, err := makeDG15FromECPublicKey(&priv.PublicKey)
		if err != nil {
			t.Fatalf("DG15 build %s: %v", c.name, err)
		}

		rndIfd := cryptoutils.RandomBytes(8)
		hashAlg := cryptoutils.CryptoHashFromEcPubKey(&priv.PublicKey)
		hash := cryptoutils.CryptoHash(hashAlg, rndIfd)

		r, s, err := ecdsa.Sign(rand.Reader, priv, hash)
		if err != nil {
			t.Fatalf("sign %s: %v", c.name, err)
		}

		// Create DER-encoded signature
		derSig, err := encodeDERSignature(r, s)
		if err != nil {
			t.Fatalf("DER encode %s: %v", c.name, err)
		}

		// Positive: valid DER-encoded signature
		cases = append(cases, testCase{
			name:             c.name + " DER valid",
			dg15bytes:        dg15,
			rndIfd:           rndIfd,
			signature:        derSig,
			expectErr:        false,
			expResultSuccess: true,
		})

		// Negative: DER-encoded signature with wrong nonce
		wrongRnd := cryptoutils.RandomBytes(8)
		cases = append(cases, testCase{
			name:             c.name + " DER wrong nonce",
			dg15bytes:        dg15,
			rndIfd:           wrongRnd,
			signature:        derSig,
			expectErr:        true,
			expResultSuccess: false,
		})

		// Negative: corrupted DER signature
		badDer := make([]byte, len(derSig))
		copy(badDer, derSig)
		// Corrupt the r value (skip the header bytes)
		if len(badDer) > 10 {
			badDer[8] ^= 0xFF
		}
		cases = append(cases, testCase{
			name:             c.name + " DER corrupted",
			dg15bytes:        dg15,
			rndIfd:           rndIfd,
			signature:        badDer,
			expectErr:        true,
			expResultSuccess: false,
		})
	}

	for _, tc := range cases {
		var err error
		var dg15 *document.DG15

		dg15, err = document.NewDG15(tc.dg15bytes)
		if err != nil {
			t.Errorf("%s: NewDG15 error: %v", tc.name, err)
			continue
		}

		var aaResult *document.ActiveAuthResult

		aaResult, err = ValidateActiveAuthSignature(dg15, tc.signature, tc.rndIfd)
		if tc.expectErr && err == nil {
			t.Errorf("%s: expected error, got nil", tc.name)
		}
		if !tc.expectErr && err != nil {
			t.Errorf("%s: unexpected error: %v", tc.name, err)
		}
		if aaResult.Success != tc.expResultSuccess {
			t.Errorf("%s: Result 'success' differs to expected [act] %t [exp] %t", tc.name, aaResult.Success, tc.expResultSuccess)
		}

		// For valid signatures, also verify via VerifyEvidence to test document-integrated verification
		if !tc.expectErr && aaResult.Success {
			doc := &document.Document{}
			if err := doc.NewDG(15, tc.dg15bytes); err != nil {
				t.Errorf("%s: Failed to create document for VerifyEvidence: %v", tc.name, err)
				continue
			}

			evidence := &document.ActiveAuthEvidence{
				Algorithm: aaResult.Evidence.Algorithm,
				Nonce:     tc.rndIfd,
				Signature: tc.signature,
			}

			verifyResult, err := VerifyEvidence(doc, evidence)
			if err != nil {
				t.Errorf("%s: VerifyEvidence failed: %v", tc.name, err)
			}
			if verifyResult == nil || !verifyResult.Success {
				t.Errorf("%s: VerifyEvidence returned unsuccessful result", tc.name)
			}
		}
	}
}

// TestEcdsaValidateActiveAuthSignatureShorterHash verifies that AA succeeds when
// the chip signs the nonce with a hash that is *shorter* than the curve-matched
// default. ICAO 9303 (6.1.2.3) permits any hash whose output length is <= the key
// length, and the exact hash is only signalled via DG14.ActiveAuthenticationInfo.
// Cards that omit DG14 (e.g. the Portuguese Cartão de Cidadão: a P-384 AA key
// signed with SHA-256) previously failed because only the curve-matched hash
// (SHA-384) was tried. See privacybydesign/gmrtd (Portugal ID card AA regression).
func TestEcdsaValidateActiveAuthSignatureShorterHash(t *testing.T) {
	// P-384 key, but signed with SHA-256 (shorter than the curve-matched SHA-384)
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}

	dg15bytes, err := makeDG15FromECPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("DG15 build: %v", err)
	}

	rndIfd := cryptoutils.RandomBytes(8)
	hash := cryptoutils.CryptoHash(crypto.SHA256, rndIfd) // deliberately NOT the curve-matched SHA-384

	r, s, err := ecdsa.Sign(rand.Reader, priv, hash)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}

	plainSig := concatRSFixed(elliptic.P384(), r, s)
	derSig, err := encodeDERSignature(r, s)
	if err != nil {
		t.Fatalf("DER encode: %v", err)
	}

	cases := []struct {
		name string
		sig  []byte
	}{
		{"plain r||s", plainSig},
		{"DER", derSig},
	}

	for _, tc := range cases {
		dg15, err := document.NewDG15(dg15bytes)
		if err != nil {
			t.Fatalf("%s: NewDG15 error: %v", tc.name, err)
		}

		aaResult, err := ValidateActiveAuthSignature(dg15, tc.sig, rndIfd)
		if err != nil {
			t.Errorf("%s: unexpected error: %v", tc.name, err)
		}
		if aaResult == nil || !aaResult.Success {
			t.Errorf("%s: expected AA success with shorter hash (SHA-256 on P-384 key)", tc.name)
		}
	}
}

// A DG14 holding the ActiveAuthenticationInfo sample from the document package's tests,
// which names ecdsa-plain-SHA512.
const dg14AaSha512Hex = "6E1B311930170606678108010105020101060A04007F00070101040105"

// Build DG14 with one ActiveAuthenticationInfo per algorithm:
// DG14 = 0x6E || len || SET OF SecurityInfo
func makeDG14WithAaSignatureAlgorithms(t *testing.T, sigAlgs ...asn1.ObjectIdentifier) []byte {
	t.Helper()

	var infos []byte
	for _, sigAlg := range sigAlgs {
		info, err := asn1.Marshal(struct {
			Protocol           asn1.ObjectIdentifier
			Version            int
			SignatureAlgorithm asn1.ObjectIdentifier
		}{oid.OidIcaoMrtdSecurityAaProtocolObject, 1, sigAlg})
		if err != nil {
			t.Fatalf("ActiveAuthenticationInfo: %v", err)
		}
		infos = append(infos, info...)
	}

	return tlv.NewTlvSimpleNode(0x6E, tlv.NewTlvSimpleNode(0x31, infos).Encode()).Encode()
}

func TestDeclaredAaHashes(t *testing.T) {
	sample, err := document.NewDG14(utils.HexToBytes(dg14AaSha512Hex))
	if err != nil {
		t.Fatalf("NewDG14: %v", err)
	}

	withAlgs := func(sigAlgs ...asn1.ObjectIdentifier) *document.DG14 {
		infos := make([]document.ActiveAuthenticationInfo, 0, len(sigAlgs))
		for _, sigAlg := range sigAlgs {
			infos = append(infos, document.ActiveAuthenticationInfo{
				Protocol:           oid.OidIcaoMrtdSecurityAaProtocolObject,
				Version:            1,
				SignatureAlgorithm: sigAlg,
			})
		}
		return &document.DG14{SecInfos: &document.SecurityInfos{ActiveAuthInfos: infos}}
	}

	var repeated []asn1.ObjectIdentifier
	for range 500 {
		repeated = append(repeated, oid.OidEcdsaPlainSHA256, oid.OidEcdsaPlainSHA384)
	}

	testCases := []struct {
		name string
		dg14 *document.DG14
		want []crypto.Hash
	}{
		{"no DG14", nil, nil},
		{"DG14 without SecurityInfos", &document.DG14{}, nil},
		{"no ActiveAuthenticationInfo", withAlgs(), nil},
		{"SHA-224", withAlgs(oid.OidEcdsaPlainSHA224), []crypto.Hash{crypto.SHA224}},
		{"SHA-256", withAlgs(oid.OidEcdsaPlainSHA256), []crypto.Hash{crypto.SHA256}},
		{"SHA-384", withAlgs(oid.OidEcdsaPlainSHA384), []crypto.Hash{crypto.SHA384}},
		{"SHA-512", withAlgs(oid.OidEcdsaPlainSHA512), []crypto.Hash{crypto.SHA512}},
		{"sample record", sample, []crypto.Hash{crypto.SHA512}},
		{"SHA-1 is not permitted", withAlgs(oid.OidEcdsaPlainSHA1), nil},
		{"RIPEMD-160 is not permitted", withAlgs(oid.OidEcdsaPlainRIPEMD160), nil},
		{"DER-format ECDSA identifier", withAlgs(oid.OidEcdsaWithSHA256), nil},
		{"unknown identifier", withAlgs(asn1.ObjectIdentifier{1, 2, 3}), nil},
		{"empty identifier", withAlgs(nil), nil},
		{"file order, skipping what is not permitted", withAlgs(oid.OidEcdsaPlainSHA512, oid.OidEcdsaPlainSHA1, oid.OidEcdsaPlainSHA256), []crypto.Hash{crypto.SHA512, crypto.SHA256}},
		{"repeated records", withAlgs(repeated...), []crypto.Hash{crypto.SHA256, crypto.SHA384}},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if got := declaredAaHashes(tc.dg14); !slices.Equal(got, tc.want) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestHashesToTry(t *testing.T) {
	testCases := []struct {
		name     string
		declared []crypto.Hash
		curve    *cryptoutils.Curve
		want     []crypto.Hash
	}{
		{"nothing declared", nil, cryptoutils.P256(), []crypto.Hash{crypto.SHA256, crypto.SHA224}},
		{"declared is the curve default", []crypto.Hash{crypto.SHA384}, cryptoutils.P384(), []crypto.Hash{crypto.SHA384, crypto.SHA256, crypto.SHA224}},
		{"declared is shorter than the default", []crypto.Hash{crypto.SHA256}, cryptoutils.P384(), []crypto.Hash{crypto.SHA256, crypto.SHA384, crypto.SHA224}},
		{"declared is longer than the key", []crypto.Hash{crypto.SHA512}, cryptoutils.BrainpoolP256r1(), []crypto.Hash{crypto.SHA512, crypto.SHA256, crypto.SHA224}},
		{"two declared", []crypto.Hash{crypto.SHA512, crypto.SHA224}, cryptoutils.P256(), []crypto.Hash{crypto.SHA512, crypto.SHA224, crypto.SHA256}},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if got := hashesToTry(tc.declared, tc.curve); !slices.Equal(got, tc.want) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}

	t.Run("leaves the declared list alone", func(t *testing.T) {
		declared := append(make([]crypto.Hash, 0, 8), crypto.SHA512)
		hashesToTry(declared, cryptoutils.P256())
		if spare := declared[:2][1]; spare != 0 {
			t.Errorf("wrote %v into the caller's slice", spare)
		}
	})
}

// TestEcdsaActiveAuthUsesDeclaredHash checks that the hash DG14 declares is used during the
// exchange with the chip and again when the captured evidence is verified, and that a
// signature made with a hash longer than the key verifies only because of the declaration.
func TestEcdsaActiveAuthUsesDeclaredHash(t *testing.T) {
	// The builder reproduces the sample record, so the cases below run on the encoding a
	// chip sent.
	if got := makeDG14WithAaSignatureAlgorithms(t, oid.OidEcdsaPlainSHA512); !bytes.Equal(got, utils.HexToBytes(dg14AaSha512Hex)) {
		t.Fatalf("built DG14 %x differs from the sample", got)
	}

	testCases := []struct {
		name     string
		curve    elliptic.Curve
		signed   crypto.Hash           // the hash the chip signs with
		declared asn1.ObjectIdentifier // the algorithm DG14 names
		der      bool
		want     bool // with the document's DG14
		wantDG15 bool // with DG15 alone
	}{
		{"declared and signed with the curve default", elliptic.P256(), crypto.SHA256, oid.OidEcdsaPlainSHA256, false, true, true},
		{"declared hash is shorter than the default", elliptic.P384(), crypto.SHA256, oid.OidEcdsaPlainSHA256, false, true, true},
		{"declared hash is longer than a 256-bit key", elliptic.P256(), crypto.SHA512, oid.OidEcdsaPlainSHA512, false, true, false},
		{"declared hash is longer than a 384-bit key", elliptic.P384(), crypto.SHA512, oid.OidEcdsaPlainSHA512, false, true, false},
		{"longer hash with a DER signature", elliptic.P256(), crypto.SHA512, oid.OidEcdsaPlainSHA512, true, true, false},
		{"signed with a permitted hash other than the declared one", elliptic.P384(), crypto.SHA384, oid.OidEcdsaPlainSHA256, false, true, true},
		{"signed with a longer hash that is not declared", elliptic.P256(), crypto.SHA512, oid.OidEcdsaPlainSHA256, false, false, false},
		{"SHA-1 declared and used", elliptic.P256(), crypto.SHA1, oid.OidEcdsaPlainSHA1, false, false, false},
	}
	verified := func(result *document.ActiveAuthResult, err error) bool {
		return err == nil && result != nil && result.Success
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			key, err := ecdsa.GenerateKey(tc.curve, rand.Reader)
			if err != nil {
				t.Fatalf("keygen: %v", err)
			}
			dg15, err := makeDG15FromECPublicKey(&key.PublicKey)
			if err != nil {
				t.Fatalf("DG15 build: %v", err)
			}
			var doc document.Document
			if err := doc.NewDG(15, dg15); err != nil {
				t.Fatalf("NewDG(15): %v", err)
			}
			if err := doc.NewDG(14, makeDG14WithAaSignatureAlgorithms(t, tc.declared)); err != nil {
				t.Fatalf("NewDG(14): %v", err)
			}

			nonce := cryptoutils.RandomBytes(8)
			r, s, err := ecdsa.Sign(rand.Reader, key, cryptoutils.CryptoHash(tc.signed, nonce))
			if err != nil {
				t.Fatalf("sign: %v", err)
			}
			signature := concatRSFixed(tc.curve, r, s)
			if tc.der {
				if signature, err = encodeDERSignature(r, s); err != nil {
					t.Fatalf("DER encode: %v", err)
				}
			}

			var chip iso7816.MockTransceiver
			chip.AddReqRsp("0088000008"+utils.BytesToHex(nonce)+"00", utils.BytesToHex(signature)+"9000")
			aa, err := NewActiveAuth(iso7816.NewNfcSession(&chip), &doc).WithChallenge(nonce)
			if err != nil {
				t.Fatalf("WithChallenge: %v", err)
			}
			result, err := aa.DoActiveAuth()
			if got := verified(result, err); got != tc.want {
				t.Errorf("DoActiveAuth: verified=%t, want %t (err: %v)", got, tc.want, err)
			}

			evidence := &document.ActiveAuthEvidence{Algorithm: oid.OidEcPublicKey, Nonce: nonce, Signature: signature}
			result, err = VerifyEvidence(&doc, evidence)
			if got := verified(result, err); got != tc.want {
				t.Errorf("VerifyEvidence: verified=%t, want %t (err: %v)", got, tc.want, err)
			}

			result, err = ValidateActiveAuthSignature(doc.Mf.Lds1.Dg15, signature, nonce)
			if got := verified(result, err); got != tc.wantDG15 {
				t.Errorf("ValidateActiveAuthSignature with DG15 alone: verified=%t, want %t (err: %v)", got, tc.wantDG15, err)
			}
		})
	}
}

// TestParseEcdsaSignaturePlain tests the parseEcdsaSignaturePlain function
func TestParseEcdsaSignaturePlain(t *testing.T) {
	curve := elliptic.P256()
	curveByteLen := (curve.Params().BitSize + 7) / 8

	// Generate a valid signature
	priv, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}

	hash := cryptoutils.CryptoHash(crypto.SHA256, []byte("test data"))
	r, s, err := ecdsa.Sign(rand.Reader, priv, hash)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}

	t.Run("valid plain format", func(t *testing.T) {
		plainSig := concatRSFixed(curve, r, s)
		sig, err := parseEcdsaSignaturePlain(plainSig)
		if err != nil {
			t.Errorf("unexpected error: %v", err)
		}
		if sig.R.Cmp(r) != 0 {
			t.Errorf("R mismatch: got %v, want %v", sig.R, r)
		}
		if sig.S.Cmp(s) != 0 {
			t.Errorf("S mismatch: got %v, want %v", sig.S, s)
		}
	})

	t.Run("empty signature", func(t *testing.T) {
		_, err := parseEcdsaSignaturePlain([]byte{})
		if err == nil {
			t.Error("expected error for empty signature")
		}
	})

	t.Run("odd length rejected", func(t *testing.T) {
		oddSig := make([]byte, curveByteLen*2+1)
		_, err := parseEcdsaSignaturePlain(oddSig)
		if err == nil {
			t.Error("expected error for odd-length signature")
		}
	})

	t.Run("invalid 0 values", func(t *testing.T) {
		zeroSig := []byte{0, 0}
		_, err := parseEcdsaSignaturePlain(zeroSig)
		if err == nil {
			t.Errorf("expected error for 0 values")
		}
	})

}

// TestParseEcdsaSignatureDER tests the parseEcdsaSignatureDER function
func TestParseEcdsaSignatureDER(t *testing.T) {
	curve := elliptic.P256()

	// Generate a valid signature
	priv, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}

	hash := cryptoutils.CryptoHash(crypto.SHA256, []byte("test data"))
	r, s, err := ecdsa.Sign(rand.Reader, priv, hash)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}

	t.Run("valid DER format", func(t *testing.T) {
		derSig, err := encodeDERSignature(r, s)
		if err != nil {
			t.Fatalf("DER encode: %v", err)
		}
		sig, err := parseEcdsaSignatureDER(derSig)
		if err != nil {
			t.Errorf("unexpected error: %v", err)
		}
		if sig.R.Cmp(r) != 0 {
			t.Errorf("R mismatch: got %v, want %v", sig.R, r)
		}
		if sig.S.Cmp(s) != 0 {
			t.Errorf("S mismatch: got %v, want %v", sig.S, s)
		}
	})

	t.Run("empty signature", func(t *testing.T) {
		_, err := parseEcdsaSignatureDER([]byte{})
		if err == nil {
			t.Error("expected error for empty signature")
		}
	})

	t.Run("invalid DER", func(t *testing.T) {
		invalidDer := []byte{0x30, 0x05, 0x01, 0x02, 0x03}
		_, err := parseEcdsaSignatureDER(invalidDer)
		if err == nil {
			t.Error("expected error for invalid DER")
		}
	})

	t.Run("DER with remaining data - no error expected", func(t *testing.T) {
		invalidDer := []byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x03, 0x03, 0x02, 0x01, 0x01}
		_, err := parseEcdsaSignatureDER(invalidDer)
		if err != nil {
			t.Errorf("expected error for invalid DER: %s", err)
		}
	})

	t.Run("invalid 0 values", func(t *testing.T) {
		invalidDer := []byte{0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00}
		_, err := parseEcdsaSignatureDER(invalidDer)
		if err == nil {
			t.Errorf("expected error for 0 values")
		}
	})
}

func TestActiveAuthRejectsUnusableDG15Key(t *testing.T) {
	curve, err := asn1.Marshal(oid.OidPrime256v1)
	if err != nil {
		t.Fatal(err)
	}
	spki := func(algorithm asn1.ObjectIdentifier, parameters []byte) []byte {
		t.Helper()
		key, err := asn1.Marshal(cms.SubjectPublicKeyInfo{
			Algorithm:        cms.AlgorithmIdentifier{Algorithm: algorithm, Parameters: asn1.RawValue{FullBytes: parameters}},
			SubjectPublicKey: asn1.BitString{Bytes: []byte{0x04}, BitLength: 8},
		})
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	for _, tc := range []struct {
		name string
		key  []byte
		want string
	}{
		{"malformed SPKI", []byte{0x30}, "Asn1decodeSubjectPublicKeyInfo"},
		{"unsupported Ed25519 algorithm", spki(asn1.ObjectIdentifier{1, 3, 101, 112}, nil), "unsupported SubjectPublicKeyInfo"},
		{"invalid RSA key", spki(oid.OidRsaEncryption, asn1.NullBytes), "RsaPubKey error"},
		{"invalid EC point", spki(oid.OidEcPublicKey, curve), "EcCurveAndPubKey error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var doc document.Document
			if err := doc.NewDG(15, tlv.NewTlvSimpleNode(0x6F, tc.key).Encode()); err != nil {
				t.Fatal(err)
			}
			nfc := iso7816.NewNfcSession(&iso7816.StaticTransceiver{RApdu: utils.HexToBytes("019000")})
			result, err := NewActiveAuth(nfc, &doc).DoActiveAuth()
			if err == nil || !strings.Contains(err.Error(), tc.want) || (result != nil && result.Success) {
				t.Fatalf("expected unsuccessful AA with %q, got result %v, error %v", tc.want, result, err)
			}
		})
	}
}

func TestActiveAuthRejectsUndersizedRSAKey(t *testing.T) {
	modulus := new(big.Int).Lsh(big.NewInt(1), 1022)
	modulus.SetBit(modulus, 0, 1)
	spki, err := x509.MarshalPKIXPublicKey(&rsa.PublicKey{N: modulus, E: 65537})
	if err != nil {
		t.Fatal(err)
	}
	var doc document.Document
	if err := doc.NewDG(15, tlv.NewTlvSimpleNode(0x6F, spki).Encode()); err != nil {
		t.Fatal(err)
	}
	nfc := iso7816.NewNfcSession(&iso7816.StaticTransceiver{RApdu: utils.HexToBytes("019000")})
	result, err := NewActiveAuth(nfc, &doc).DoActiveAuth()
	if err == nil || !strings.Contains(err.Error(), "RSA modulus too small (1023 bits") || result == nil || result.Success {
		t.Fatalf("expected AA to reject a 1023-bit modulus, got result %v, error %v", result, err)
	}
}

func TestVerifyEvidenceRejectsOversizedRSAKey(t *testing.T) {
	modulus := new(big.Int).Lsh(big.NewInt(1), 16384)
	modulus.SetBit(modulus, 0, 1)
	spki, err := x509.MarshalPKIXPublicKey(&rsa.PublicKey{N: modulus, E: 65537})
	if err != nil {
		t.Fatal(err)
	}
	var doc document.Document
	if err := doc.NewDG(15, tlv.NewTlvSimpleNode(0x6F, spki).Encode()); err != nil {
		t.Fatal(err)
	}
	evidence := &document.ActiveAuthEvidence{
		Algorithm: oid.OidRsaEncryption,
		Nonce:     make([]byte, 8),
		Signature: bytes.Repeat([]byte{0x01}, 2049),
	}
	result, err := VerifyEvidence(&doc, evidence)
	if err == nil || !strings.Contains(err.Error(), "modulus too large (16385 bits") || result == nil || result.Success {
		t.Fatalf("expected AA to reject a 16385-bit modulus, got result %v, error %v", result, err)
	}
}

func TestValidateActiveAuthSignatureRsaEmptyAuthRspBytes(t *testing.T) {
	var dg15bytes []byte = utils.HexToBytes("6f8201023081ff300d06092a864886f70d01010105000381ed003081e90281e100bb8f93f4dc95e205cda17c6927ab1e365b13065d03cd12e0fce95d96840529453202f56cc4c13f77cd062930c8bc89a2873b257045c286e601cf3c09323a53103314902804aa10a314628ce222206a8866946a36b442041bb54ac81e6855dd1d6e16101833d65a191c20ac8b33b8a1a32920f46043f8031cf2bc17417030865fc5be5a39dee423bcba3ca8177168eb23cfe01ba43ec87711b1cfff85db46f300dd8ae317b50d543b573e119e23af7070d0b2fed6a3b2313a5ec02a531aaed1741f4390d1013e2a0f081eac5dc8b0a1b2c6bdb1206f08d30e3643e1e5bdf536110203010001")
	// NB empty authRspBytes to trigger RSA decrypt error
	var authRspBytes []byte
	var rndIfd []byte = utils.HexToBytes("96302b0f3d7e7864")

	dg15, err := document.NewDG15(dg15bytes)
	if err != nil {
		t.Fatalf("Unexpected error: %s", err)
	}

	_, err = ValidateActiveAuthSignature(dg15, authRspBytes, rndIfd)
	if err == nil {
		t.Fatalf("Expected error")
	}
}

func TestVerifyEvidence(t *testing.T) {
	var dg15bytes []byte = utils.HexToBytes("6F8201023081FF300D06092A864886F70D01010105000381ED003081E90281E100BB8F93F4DC95E205CDA17C6927AB1E365B13065D03CD12E0FCE95D96840529453202F56CC4C13F77CD062930C8BC89A2873B257045C286E601CF3C09323A53103314902804AA10A314628CE222206A8866946A36B442041BB54AC81E6855DD1D6E16101833D65A191C20AC8B33B8A1A32920F46043F8031CF2BC17417030865FC5BE5A39DEE423BCBA3CA8177168EB23CFE01BA43EC87711B1CFFF85DB46F300DD8AE317B50D543B573E119E23AF7070D0B2FED6A3B2313A5EC02A531AAED1741F4390D1013E2A0F081EAC5DC8B0A1B2C6BDB1206F08D30E3643E1E5BDF536110203010001")

	doc := &document.Document{}
	if err := doc.NewDG(15, dg15bytes); err != nil {
		t.Fatalf("Unexpected error: %s", err)
	}

	validEvidence := &document.ActiveAuthEvidence{
		Algorithm: oid.OidRsaEncryption,
		Nonce:     utils.HexToBytes("96302b0f3d7e7864"),
		Signature: utils.HexToBytes("474256306840c0ab1b63c10e1c26bdfef4a0dd843920283cc4e6e70a60f2bd25dc7725f9677bc1cde66379dc28b38e8490f33afb2d10f9980c44c0bfc175d2b6684218f535c92fdd3e18db770a9ccbf91db3c7f0138e6d9e94b9bc8371761e3abed5e5e9b260279cfb238b58ae0d6a01da51c74c2a3ecd62c448bd9f20127f7384587287fa971204234e55b1a856c3e5aaaa620bb799a68fbae08ee132bb61683eba9b0b40dc1e54641cad975b16991cab50af82e3f3985afd19e7427a125f5b4b9878b12a5d2e01c7eedca3bb41c6fc05dccd818bce379d04b1f2f5d43487d3"),
	}

	t.Run("nil evidence", func(t *testing.T) {
		_, err := VerifyEvidence(doc, nil)
		if err == nil {
			t.Error("expected error for nil evidence")
		}
	})

	t.Run("empty Algorithm", func(t *testing.T) {
		e := &document.ActiveAuthEvidence{
			Algorithm: nil,
			Nonce:     validEvidence.Nonce,
			Signature: validEvidence.Signature,
		}
		_, err := VerifyEvidence(doc, e)
		if err == nil {
			t.Error("expected error for empty Algorithm")
		}
	})

	t.Run("empty Nonce", func(t *testing.T) {
		e := &document.ActiveAuthEvidence{
			Algorithm: validEvidence.Algorithm,
			Nonce:     nil,
			Signature: validEvidence.Signature,
		}
		_, err := VerifyEvidence(doc, e)
		if err == nil {
			t.Error("expected error for empty Nonce")
		}
	})

	t.Run("empty Signature", func(t *testing.T) {
		e := &document.ActiveAuthEvidence{
			Algorithm: validEvidence.Algorithm,
			Nonce:     validEvidence.Nonce,
			Signature: nil,
		}
		_, err := VerifyEvidence(doc, e)
		if err == nil {
			t.Error("expected error for empty Signature")
		}
	})

	oversized := make([]byte, maxEvidenceFieldLen+1)
	for _, tc := range []struct {
		name         string
		setOversized func(*document.ActiveAuthEvidence)
	}{
		{"Nonce", func(e *document.ActiveAuthEvidence) { e.Nonce = oversized }},
		{"Signature", func(e *document.ActiveAuthEvidence) { e.Signature = oversized }},
	} {
		t.Run("oversized "+tc.name, func(t *testing.T) {
			input := *validEvidence
			tc.setOversized(&input)
			result, err := VerifyEvidence(doc, &input)
			if result != nil || err == nil || !strings.Contains(err.Error(), "evidence field exceeds maximum length") {
				t.Fatalf("expected field size error and nil result, got result %v, err %v", result, err)
			}
		})
	}

	t.Run("nil DG15", func(t *testing.T) {
		emptyDoc := &document.Document{}
		_, err := VerifyEvidence(emptyDoc, validEvidence)
		if err == nil {
			t.Error("expected error for nil DG15")
		}
	})

	t.Run("wrong signature", func(t *testing.T) {
		corrupted := make([]byte, len(validEvidence.Signature))
		copy(corrupted, validEvidence.Signature)
		corrupted[0] ^= 0xFF
		e := &document.ActiveAuthEvidence{
			Algorithm: validEvidence.Algorithm,
			Nonce:     validEvidence.Nonce,
			Signature: corrupted,
		}
		_, err := VerifyEvidence(doc, e)
		if err == nil {
			t.Error("expected error for wrong signature")
		}
	})

	t.Run("valid evidence", func(t *testing.T) {
		result, err := VerifyEvidence(doc, validEvidence)
		if err != nil {
			t.Errorf("unexpected error: %s", err)
		}
		if result == nil || !result.Success {
			t.Error("expected success")
		}
		if result.Evidence == nil {
			t.Error("expected evidence in result")
		}
	})
}

func TestEcdsaSignatureIsWellFormed(t *testing.T) {
	tests := []struct {
		name string
		sig  EcdsaSignature
		want bool
	}{
		{
			name: "valid signature",
			sig: EcdsaSignature{
				R: big.NewInt(1),
				S: big.NewInt(1),
			},
			want: true,
		},
		{
			name: "nil R",
			sig: EcdsaSignature{
				R: nil,
				S: big.NewInt(1),
			},
			want: false,
		},
		{
			name: "nil S",
			sig: EcdsaSignature{
				R: big.NewInt(1),
				S: nil,
			},
			want: false,
		},
		{
			name: "R is zero",
			sig: EcdsaSignature{
				R: big.NewInt(0),
				S: big.NewInt(1),
			},
			want: false,
		},
		{
			name: "S is zero",
			sig: EcdsaSignature{
				R: big.NewInt(1),
				S: big.NewInt(0),
			},
			want: false,
		},
		{
			name: "R is negative",
			sig: EcdsaSignature{
				R: big.NewInt(-1),
				S: big.NewInt(1),
			},
			want: false,
		},
		{
			name: "S is negative",
			sig: EcdsaSignature{
				R: big.NewInt(1),
				S: big.NewInt(-1),
			},
			want: false,
		},
		{
			name: "both nil",
			sig: EcdsaSignature{
				R: nil,
				S: nil,
			},
			want: false,
		},
		{
			name: "both zero",
			sig: EcdsaSignature{
				R: big.NewInt(0),
				S: big.NewInt(0),
			},
			want: false,
		},
		{
			name: "large valid values",
			sig: EcdsaSignature{
				R: new(big.Int).SetBytes(make([]byte, 32)),
				S: big.NewInt(123456789),
			},
			want: false, // R == 0 because bytes are all zero
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.sig.isWellFormed()
			if got != tt.want {
				t.Errorf("validate() = %v, want %v", got, tt.want)
			}
		})
	}
}
