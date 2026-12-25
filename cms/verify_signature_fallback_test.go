package cms

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"math/big"
	"testing"

	"github.com/gmrtd/gmrtd/cryptoutils"
	"github.com/gmrtd/gmrtd/oid"
	"github.com/gmrtd/gmrtd/utils"
)

// An LTU passport (#130, #220) has signature values that exceed the order of its declared
// curve but are valid for another curve of the same size. This uses that passport's R and S
// against an unrelated P-224 key: a signature the key did not make must be rejected.
func TestVerifySignatureCurveMismatchFallback(t *testing.T) {
	// Generate a P-224 key pair
	privateKey, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate P-224 key: %v", err)
	}

	// Test data to sign
	data := []byte("test data for curve fallback")
	hash := sha256.Sum256(data)

	// Create a signature with R that exceeds BrainpoolP224r1 order
	// We'll use the actual R value from the LTU passport for this test
	rBig := new(big.Int)
	rBig.SetString("f455246ca17c5e781747863ebcc3de01f9f309de065675b53f13859e", 16)
	sBig := new(big.Int)
	sBig.SetString("8e1538e9a81410afa667ce45c5807ab26f78914117a6d421872e311d", 16)

	// Encode signature as ASN.1
	type ecdsaSignature struct {
		R, S *big.Int
	}
	sigASN1, err := asn1.Marshal(ecdsaSignature{R: rBig, S: sBig})
	if err != nil {
		t.Fatalf("Failed to marshal signature: %v", err)
	}

	// Encode the P-224 public key normally (with correct curve OID)
	keyDerCorrect := encodePublicKey(t, &privateKey.PublicKey, oid.OidSecp224r1)

	// This will fail because the signature doesn't match, but it should try P-224 directly
	err = VerifySignature(keyDerCorrect, oid.OidHashAlgorithmSHA256, hash[:], oid.OidEcdsaWithSHA256, sigASN1)
	if err == nil {
		t.Fatal("accepted a signature made with a different key")
	}
}

// encodePublicKey encodes a public key with specified curve OID
func encodePublicKey(t *testing.T, pub *ecdsa.PublicKey, curveOID asn1.ObjectIdentifier) []byte {
	type algorithmIdentifier struct {
		Algorithm  asn1.ObjectIdentifier
		Parameters asn1.ObjectIdentifier
	}

	algID := algorithmIdentifier{
		Algorithm:  oid.OidEcPublicKey,
		Parameters: curveOID,
	}

	algIDBytes, err := asn1.Marshal(algID)
	if err != nil {
		t.Fatalf("Failed to marshal algorithm identifier: %v", err)
	}

	// Encode public key point (uncompressed format: 0x04 || X || Y)
	pubKeyBytes, err := pub.Bytes()
	if err != nil {
		t.Fatalf("Failed to encode public key point: %v", err)
	}

	type subjectPublicKeyInfo struct {
		Algorithm asn1.RawValue
		PublicKey asn1.BitString
	}

	spki := subjectPublicKeyInfo{
		Algorithm: asn1.RawValue{FullBytes: algIDBytes},
		PublicKey: asn1.BitString{Bytes: pubKeyBytes, BitLength: len(pubKeyBytes) * 8},
	}

	keyDer, err := asn1.Marshal(spki)
	if err != nil {
		t.Fatalf("Failed to marshal SubjectPublicKeyInfo: %v", err)
	}

	return keyDer
}

// TestLTUPassportRealValues verifies the mathematical properties of the actual LTU passport data
func TestLTUPassportRealValues(t *testing.T) {
	// These are the actual values from the LTU passport bug report
	rHex := "f455246ca17c5e781747863ebcc3de01f9f309de065675b53f13859e"
	sHex := "8e1538e9a81410afa667ce45c5807ab26f78914117a6d421872e311d"

	r := new(big.Int)
	r.SetString(rHex, 16)

	s := new(big.Int)
	s.SetString(sHex, 16)

	brainpoolOrder := new(big.Int)
	brainpoolOrder.SetString("d7c134aa264366862a18302575d0fb98d116bc4b6ddebca3a5a7939f", 16)

	p224Order := elliptic.P224().Params().N

	// Verify R exceeds BrainpoolP224r1 order
	if r.Cmp(brainpoolOrder) < 0 {
		t.Errorf("Expected R to exceed BrainpoolP224r1 order, but R < order")
	}

	// Verify R is valid for P-224
	if r.Cmp(p224Order) >= 0 {
		t.Errorf("Expected R to be within P-224 order, but R >= order")
	}

	// Verify S is valid for both curves
	if s.Cmp(brainpoolOrder) >= 0 {
		t.Errorf("S exceeds BrainpoolP224r1 order")
	}
	if s.Cmp(p224Order) >= 0 {
		t.Errorf("S exceeds P-224 order")
	}

	t.Logf("LTU passport signature values validated:")
	t.Logf("R value: %s", rHex)
	t.Logf("R > BrainpoolP224r1 order: %v", r.Cmp(brainpoolOrder) >= 0)
	t.Logf("R < P-224 order: %v", r.Cmp(p224Order) < 0)
	t.Logf("S valid for both curves: %v", s.Cmp(brainpoolOrder) < 0 && s.Cmp(p224Order) < 0)
}

// TestSignatureOutOfRange verifies the detection of out-of-range signature values
func TestSignatureOutOfRange(t *testing.T) {
	// Create a mock public key with BrainpoolP224r1
	pubX := utils.HexToBytes("572eab7376d052dfc40923db25342ea9cbfce4b8581e104a4c8f37c9")
	pubY := utils.HexToBytes("4a700ec5dc05a481b2b695320c6f1ad2dd8628633cdb75a91245c265")

	// Create signature with R that exceeds BrainpoolP224r1 order
	rHex := "f455246ca17c5e781747863ebcc3de01f9f309de065675b53f13859e" // From LTU passport
	sHex := "8e1538e9a81410afa667ce45c5807ab26f78914117a6d421872e311d"

	r := new(big.Int)
	r.SetString(rHex, 16)
	s := new(big.Int)
	s.SetString(sHex, 16)

	type ecdsaSignature struct {
		R, S *big.Int
	}
	sigASN1, err := asn1.Marshal(ecdsaSignature{R: r, S: s})
	if err != nil {
		t.Fatalf("Failed to marshal signature: %v", err)
	}

	// Build public key DER with BrainpoolP224r1
	keyDer := buildPublicKeyDER(t, oid.OidBrainpoolP224r1, pubX, pubY)

	// Test data
	data := utils.HexToBytes("313233343030")
	hash := sha256.Sum256(data)

	if err := VerifySignature(keyDer, oid.OidHashAlgorithmSHA256, hash[:], oid.OidEcdsaWithSHA256, sigASN1); err == nil {
		t.Fatal("accepted a signature over a different digest")
	}
}

// buildPublicKeyDER builds a DER-encoded public key with specified curve OID
func buildPublicKeyDER(t *testing.T, curveOID asn1.ObjectIdentifier, x, y []byte) []byte {
	type algorithmIdentifier struct {
		Algorithm  asn1.ObjectIdentifier
		Parameters asn1.ObjectIdentifier
	}

	algID := algorithmIdentifier{
		Algorithm:  oid.OidEcPublicKey,
		Parameters: curveOID,
	}

	algIDBytes, err := asn1.Marshal(algID)
	if err != nil {
		t.Fatalf("Failed to marshal algorithm identifier: %v", err)
	}

	// Encode public key point (uncompressed format: 0x04 || X || Y)
	pubKeyBytes := append([]byte{0x04}, x...)
	pubKeyBytes = append(pubKeyBytes, y...)

	type subjectPublicKeyInfo struct {
		Algorithm asn1.RawValue
		PublicKey asn1.BitString
	}

	spki := subjectPublicKeyInfo{
		Algorithm: asn1.RawValue{FullBytes: algIDBytes},
		PublicKey: asn1.BitString{Bytes: pubKeyBytes, BitLength: len(pubKeyBytes) * 8},
	}

	keyDer, err := asn1.Marshal(spki)
	if err != nil {
		t.Fatalf("Failed to marshal SubjectPublicKeyInfo: %v", err)
	}

	return keyDer
}

// A signature whose values are out of range for the key's curve is rejected, and only the
// key's own curve is tried. Retrying on another curve of the same size used the key's point,
// which is not on that curve: for brainpoolP192r1 the retry used the generic P-192 code,
// which panics on such a point.
func TestVerifySignatureOutOfRangeTriesOnlyKeyCurve(t *testing.T) {
	testCases := []struct {
		name     string
		curve    *cryptoutils.Curve
		curveOid asn1.ObjectIdentifier
	}{
		{name: "P-224", curve: cryptoutils.P224(), curveOid: oid.OidSecp224r1},
		{name: "brainpoolP192r1", curve: cryptoutils.BrainpoolP192r1(), curveOid: oid.OidBrainpoolP192r1},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			base, err := tc.curve.ScalarBaseMult([]byte{1})
			if err != nil {
				t.Fatal(err)
			}
			byteLen := (tc.curve.Prime().BitLen() + 7) / 8
			key := buildPublicKeyDER(t, tc.curveOid, base.X.FillBytes(make([]byte, byteLen)), base.Y.FillBytes(make([]byte, byteLen)))
			// R at the order is out of range for the key's curve, but in range for the larger
			// order of the other curve of the same size.
			sig, err := asn1.Marshal(struct{ R, S *big.Int }{tc.curve.Order(), big.NewInt(1)})
			if err != nil {
				t.Fatal(err)
			}

			verify := ecdsaVerifyASN1Fn
			t.Cleanup(func() { ecdsaVerifyASN1Fn = verify })
			var attempts int
			ecdsaVerifyASN1Fn = func(pub *ecPublicKey, digest, sig []byte) bool {
				attempts++
				if pub.curve != tc.curve {
					t.Fatalf("attempted verification on another curve (%s)", pub.curve)
				}
				return verify(pub, digest, sig)
			}

			digest := sha256.Sum256([]byte("curve range check"))
			if err := VerifySignature(key, oid.OidHashAlgorithmSHA256, digest[:], oid.OidEcdsaWithSHA256, sig); err == nil || attempts != 1 {
				t.Fatalf("expected rejection after one attempt on the key's curve, got attempts=%d, err=%v", attempts, err)
			}
		})
	}
}
