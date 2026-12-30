package compromisedkeys_test

import (
	"bufio"
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"math/big"
	"os"
	"strings"
	"testing"

	"github.com/gmrtd/gmrtd/cms"
	"github.com/gmrtd/gmrtd/compromisedkeys"
	"github.com/gmrtd/gmrtd/internal/testsigner"
)

// A listed certificate, whose key shares a prime factor with another one, so that only the
// list identifies it.
const listedSerial = "3CFE2E49F8C53766"

func serialNumber(t testing.TB, serial string) *big.Int {
	t.Helper()
	n, ok := new(big.Int).SetString(serial, 16)
	if !ok {
		t.Fatalf("invalid serial number %q", serial)
	}
	return n
}

func listedKey(t testing.TB) *rsa.PublicKey {
	t.Helper()
	f, err := os.Open("testdata/public_keys.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		encoded, ok := strings.CutPrefix(scanner.Text(), listedSerial+" ")
		if !ok {
			continue
		}
		der, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			t.Fatal(err)
		}
		key, err := x509.ParsePKIXPublicKey(der)
		if err != nil {
			t.Fatal(err)
		}
		return key.(*rsa.PublicKey)
	}
	t.Fatalf("no public key for %s", listedSerial)
	return nil
}

func defaultList(t testing.TB) *compromisedkeys.List {
	t.Helper()
	list, err := compromisedkeys.Default()
	if err != nil {
		t.Fatal(err)
	}
	return list
}

func TestCheck(t *testing.T) {
	strong, closePrimes := &testsigner.StrongKey(t).PublicKey, &testsigner.ClosePrimesKey(t).PublicKey
	otherIssuer := testsigner.Name(t, "CN", "Another Country Signing CA")
	list := defaultList(t)

	// The issuer name exactly as listed, found through a match on the key.
	probe := testsigner.Issue(t, testsigner.Options{Issuer: otherIssuer, Serial: big.NewInt(7), PublicKey: listedKey(t)})
	found, err := list.Check([][]byte{probe.Cert})
	if err != nil || len(found.Matches) != 1 {
		t.Fatalf("listed key not found: %+v, %v", found, err)
	}
	listedIssuer := found.Matches[0].Entry.IssuerDer

	testCases := []struct {
		name       string
		opts       testsigner.Options
		wantStatus compromisedkeys.Status
		wantBy     compromisedkeys.MatchedBy
		wantEntry  bool
	}{
		{"listed key in another certificate", testsigner.Options{Issuer: otherIssuer, Serial: big.NewInt(7), PublicKey: listedKey(t)},
			compromisedkeys.STATUS_COMPROMISED, compromisedkeys.MATCHED_BY_PUBLIC_KEY, true},
		{"listed issuer and serial number", testsigner.Options{Issuer: listedIssuer, Serial: serialNumber(t, listedSerial), PublicKey: strong},
			compromisedkeys.STATUS_COMPROMISED, compromisedkeys.MATCHED_BY_ISSUER_AND_SERIAL, true},
		{"listed issuer name in another encoding", testsigner.Options{Issuer: asUTF8(t, listedIssuer), Serial: serialNumber(t, listedSerial), PublicKey: strong},
			compromisedkeys.STATUS_COMPROMISED, compromisedkeys.MATCHED_BY_ISSUER_AND_SERIAL, true},
		{"close primes", testsigner.Options{Issuer: otherIssuer, Serial: big.NewInt(7), PublicKey: closePrimes},
			compromisedkeys.STATUS_COMPROMISED, compromisedkeys.MATCHED_BY_CLOSE_PRIMES, false},
		{"close primes and a possible match", testsigner.Options{Issuer: otherIssuer, Serial: serialNumber(t, listedSerial), PublicKey: closePrimes},
			compromisedkeys.STATUS_COMPROMISED, compromisedkeys.MATCHED_BY_CLOSE_PRIMES, false},
		{"listed country and serial number only", testsigner.Options{Issuer: otherIssuer, Serial: serialNumber(t, listedSerial), PublicKey: strong},
			compromisedkeys.STATUS_POSSIBLE_MATCH, compromisedkeys.MATCHED_BY_COUNTRY_AND_SERIAL, true},
		{"listed serial number in another country", testsigner.Options{Issuer: testsigner.Name(t, "UT", "CSCA"), Serial: serialNumber(t, listedSerial), PublicKey: strong},
			compromisedkeys.STATUS_NOT_LISTED, "", false},
		{"unreadable issuer name", testsigner.Options{Issuer: []byte{0x30, 0x03, 0x02, 0x01, 0x01}, Serial: serialNumber(t, listedSerial), PublicKey: strong},
			compromisedkeys.STATUS_NOT_LISTED, "", false},
		{"listed issuer, another serial number", testsigner.Options{Issuer: listedIssuer, Serial: big.NewInt(7), PublicKey: strong},
			compromisedkeys.STATUS_NOT_LISTED, "", false},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			signer := testsigner.Issue(t, tc.opts)
			result, err := list.Check([][]byte{signer.Cert, signer.CSCA, signer.Cert})
			if err != nil {
				t.Fatal(err)
			}
			if result.Status != tc.wantStatus || result.ListUpdated == "" {
				t.Fatalf("got %+v, want status %s", result, tc.wantStatus)
			}
			if tc.wantStatus == compromisedkeys.STATUS_NOT_LISTED {
				if len(result.Matches) != 0 {
					t.Fatalf("unexpected matches: %+v", result.Matches)
				}
				return
			}
			if len(result.Matches) != 1 {
				t.Fatalf("expected one match for a repeated certificate, got %d", len(result.Matches))
			}
			match := result.Matches[0]
			if match.Status != tc.wantStatus || match.MatchedBy != tc.wantBy || (match.Entry != nil) != tc.wantEntry {
				t.Errorf("unexpected match: %+v", match)
			}
			if match.Entry != nil && match.Entry.SerialNumber != listedSerial {
				t.Errorf("matched entry %s", match.Entry.SerialNumber)
			}
		})
	}
}

// asUTF8 changes the string types of a name, as some of the issuer's certificates do.
func asUTF8(t *testing.T, name []byte) []byte {
	t.Helper()
	out := bytes.ReplaceAll(name, []byte{0x13, 0x2A}, []byte{0x0C, 0x2A})
	if bytes.Equal(out, name) {
		t.Fatal("no PrintableString common name to change")
	}
	return out
}

// TestCheckReencodedCertificate changes the parts of a certificate that are not signed, which
// anyone can do without invalidating it.
func TestCheckReencodedCertificate(t *testing.T) {
	signer := testsigner.Issue(t, testsigner.Options{Issuer: testsigner.Name(t, "CN", "CSCA"), Serial: big.NewInt(7), PublicKey: listedKey(t)})
	var cert struct {
		TBS       asn1.RawValue
		Algorithm struct {
			OID        asn1.ObjectIdentifier
			Parameters asn1.RawValue `asn1:"optional"`
		}
		Signature asn1.BitString
	}
	if _, err := asn1.Unmarshal(signer.Cert, &cert); err != nil {
		t.Fatal(err)
	}
	cert.Algorithm.Parameters = asn1.NullRawValue
	reencoded, err := asn1.Marshal(cert)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(reencoded, signer.Cert) {
		t.Fatal("the certificate did not change")
	}

	parsed, err := cms.ParseCertificates(reencoded)
	if err != nil {
		t.Fatal(err)
	}
	var pool cms.GenericCertPool
	if err := pool.Add(signer.CSCA); err != nil {
		t.Fatal(err)
	}
	if _, err := parsed[0].Verify(&pool); err != nil {
		t.Fatalf("the changed certificate should still verify: %v", err)
	}
	result, err := defaultList(t).Check([][]byte{reencoded})
	if err != nil || result.Status != compromisedkeys.STATUS_COMPROMISED {
		t.Errorf("got %+v, %v", result, err)
	}
}

// TestCheckTrustStore checks that no CSCA in the default trust store is affected.
func TestCheckTrustStore(t *testing.T) {
	pool, err := cms.DefaultMasterList()
	if err != nil {
		t.Fatal(err)
	}
	var certs [][]byte
	for _, cert := range pool.All() {
		certs = append(certs, cert.Raw)
	}
	result, err := defaultList(t).Check(certs)
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != compromisedkeys.STATUS_NOT_LISTED {
		t.Errorf("unexpected matches: %+v", result.Matches)
	}
}

func TestCheckErrors(t *testing.T) {
	cert := testsigner.Issue(t, testsigner.Options{Issuer: testsigner.Name(t, "UT", "CSCA"), Serial: big.NewInt(7), PublicKey: &testsigner.StrongKey(t).PublicKey}).Cert
	for name, der := range map[string][]byte{
		"empty":            {},
		"not DER":          {0x30, 0x84, 0xFF, 0xFF, 0xFF, 0xFF},
		"two certificates": append(bytes.Clone(cert), cert...),
	} {
		t.Run(name, func(t *testing.T) {
			if result, err := defaultList(t).Check([][]byte{der}); err == nil {
				t.Errorf("expected an error, got %+v", result)
			}
		})
	}
}
