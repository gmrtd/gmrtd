package cms

import (
	"encoding/asn1"
	"strings"
	"testing"

	"github.com/gmrtd/gmrtd/oid"
	"github.com/gmrtd/gmrtd/utils"
)

func TestParsePSSParameters(t *testing.T) {
	const mgf1 = "06092a864886f70d010108"
	hash := apDer(0xa0, apDigestSha256Null)
	mgf := apDer(0xa1, apDer(0x30, mgf1, apDigestSha256))
	for _, tc := range []struct {
		name     string
		der      string
		wantHash asn1.ObjectIdentifier
		wantSalt int
	}{
		{"defaults", "3000", oid.OidHashAlgorithmSHA1, 20},
		{"explicit default trailer", "3005a303020101", oid.OidHashAlgorithmSHA1, 20},
		{"default salt with SHA256", apDer(0x30, hash, mgf), oid.OidHashAlgorithmSHA256, 20},
		{"document parameters", apRsaPssParams, oid.OidHashAlgorithmSHA256, 32},
		{"positive salt longer than digest", apRsaPssParams64, oid.OidHashAlgorithmSHA256, 64},
		{"missing parameters", "", nil, 0},
		{"NULL parameters", "0500", nil, 0},
		{"unknown hash", apDer(0x30, apDer(0xa0, apDer(0x30, mgf1))), nil, 0},
		{"default MGF hash differs", apDer(0x30, hash), nil, 0},
		{"different MGF hash", apDer(0x30, hash, apDer(0xa1, apDer(0x30, mgf1, apDigestSha384Null))), nil, 0},
		{"unknown MGF", apDer(0x30, hash, apDer(0xa1, apDigestSha256Null)), nil, 0},
		{"missing MGF1 parameters", apDer(0x30, hash, apDer(0xa1, apDer(0x30, mgf1))), nil, 0},
		{"unsupported trailer", "3005a303020102", nil, 0},
		{"negative salt", "3005a2030201ff", nil, 0},
		{"zero salt", "3005a203020100", nil, 0},
		{"unrepresentable salt", "300da20b0209010000000000000000", nil, 0},
		{"unexpected sequence field", "30020500", nil, 0},
		{"duplicate salt length", "300aa203020114a203020114", nil, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hash, opts, err := parsePSSParameters(DefaultAsn1Parser{}, utils.HexToBytes(tc.der))
			if tc.wantHash == nil {
				if err == nil {
					t.Fatalf("accepted unsupported parameters: hash %s, options %v", hash, opts)
				}
				return
			}
			if err != nil || !hash.Equal(tc.wantHash) || opts == nil || opts.SaltLength != tc.wantSalt {
				t.Fatalf("got hash %s, options %v, err %v", hash, opts, err)
			}
		})
	}
}

func TestSignedDataPSSParameters(t *testing.T) {
	pool, err := DefaultMasterList()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name      string
		params    string
		wantError string
	}{
		{"matching salt", apRsaPssParams, ""},
		{"different salt", apRsaPssParams64, "rsaVerifyPSS error"},
		{"different digest", "3000", "differs from CMS digest"},
		{"salt exceeds key capacity", "3035a00f300d06096086480165030402010500a11c301a06092a864886f70d010108300d06096086480165030402010500a20402027fff", "salt length exceeds"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sd, err := ParseSignedData(fuzzSignedDataRsaPssBytes)
			if err != nil {
				t.Fatal(err)
			}
			if err := utils.ParseAsn1(utils.HexToBytes(tc.params), false, &sd.SignerInfos[0].DigestEncryptionAlgorithm.Parameters); err != nil {
				t.Fatal(err)
			}
			chain, err := sd.Verify(pool)
			if tc.wantError == "" {
				if err != nil || len(chain) != 2 {
					t.Fatalf("expected signer and issuer, got %d certificates and error %v", len(chain), err)
				}
			} else if chain != nil || err == nil || !strings.Contains(err.Error(), tc.wantError) {
				t.Fatalf("expected rejection for %q, got %v", tc.wantError, err)
			}
		})
	}
}

func TestPSSCertificateChecksBothSignatureIdentifiers(t *testing.T) {
	cert := parseSingleCert(t, fuzzCertBytes)
	cert.SignatureAlgorithm.Parameters.FullBytes = utils.HexToBytes(apRsaPssParams64)
	if chain, err := cert.Verify(&GenericCertPool{}); chain != nil || err == nil || !strings.Contains(err.Error(), "differs from TBSCertificate") {
		t.Fatalf("expected inconsistent certificate signature identifiers to be rejected, got %v", err)
	}
}
