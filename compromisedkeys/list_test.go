package compromisedkeys

import (
	"bufio"
	"crypto/sha256"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gmrtd/gmrtd/cms"
)

func defaultEntries(t *testing.T) *listFile {
	t.Helper()
	file, err := parseListFile(defaultListJSON)
	if err != nil {
		t.Fatal(err)
	}
	if len(file.Entries) == 0 {
		t.Fatal("the built-in list is empty")
	}
	return file
}

func checkDate(t *testing.T, name, value string) {
	t.Helper()
	if _, err := time.Parse(time.DateOnly, value); err != nil {
		t.Errorf("%s: %v", name, err)
	}
}

// TestDefaultListEntries checks that every entry says where the claim came from, and that both
// the issuer and the stated weakness were confirmed.
func TestDefaultListEntries(t *testing.T) {
	file := defaultEntries(t)
	checkDate(t, "updated", file.Updated)
	publicKeys, certificates := map[string]bool{}, map[string]bool{}

	for _, entry := range file.Entries {
		t.Run(entry.SerialNumber, func(t *testing.T) {
			if publicKeys[entry.PublicKeySha256] || certificates[entry.CertificateSha256] {
				t.Error("listed more than once")
			}
			publicKeys[entry.PublicKeySha256], certificates[entry.CertificateSha256] = true, true

			issuer, err := cms.ParseRDNSequence(entry.IssuerDer)
			if err != nil {
				t.Fatal(err)
			}
			if issuer.String() != entry.Issuer {
				t.Errorf("issuer %q does not match issuerDer %q", entry.Issuer, issuer)
			}
			if entry.Country == "" || entry.Summary == "" || entry.Reason != "keyCompromise" {
				t.Errorf("incomplete entry: %+v", entry)
			}
			checkDate(t, "notBefore", entry.NotBefore)
			checkDate(t, "notAfter", entry.NotAfter)
			checkDate(t, "added", entry.Added)
			if entry.Added > file.Updated {
				t.Errorf("added %s, after the list was updated (%s)", entry.Added, file.Updated)
			}
			checkSources(t, entry.Sources)
			checkVerification(t, entry.Verification)
		})
	}
}

func checkSources(t *testing.T, sources []Source) {
	t.Helper()
	if len(sources) == 0 {
		t.Error("no source")
	}
	for _, source := range sources {
		if source.Type == "" || source.Name == "" || !strings.HasPrefix(source.URL, "https://") {
			t.Errorf("incomplete source: %+v", source)
		}
		checkDate(t, "published", source.Published)
		checkDate(t, "retrieved", source.Retrieved)
	}
}

func checkVerification(t *testing.T, verification []Verification) {
	t.Helper()
	confirmed := map[string]bool{}
	for _, v := range verification {
		checkDate(t, v.Check, v.Date)
		if v.Detail == "" {
			t.Errorf("%s: no detail", v.Check)
		}
		confirmed[v.Check] = v.Result == "confirmed"
	}
	if !confirmed["issuerSignature"] {
		t.Error("issuer signature not confirmed")
	}
	if !confirmed["closePrimes"] && !confirmed["sharedPrimeFactor"] {
		t.Error("weakness not confirmed")
	}
}

// readPublicKeys returns the listed public keys, by serial number.
func readPublicKeys(t *testing.T) map[string][]byte {
	t.Helper()
	f, err := os.Open("testdata/public_keys.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	keys := map[string][]byte{}
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		if strings.HasPrefix(scanner.Text(), "#") {
			continue
		}
		serial, encoded, _ := strings.Cut(scanner.Text(), " ")
		if keys[serial], err = base64.StdEncoding.DecodeString(encoded); err != nil {
			t.Fatalf("%s: %v", serial, err)
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	return keys
}

// TestDefaultListWeaknesses recomputes the public key hash and the weakness of every entry.
func TestDefaultListWeaknesses(t *testing.T) {
	entries, keys := defaultEntries(t).Entries, readPublicKeys(t)
	if len(keys) != len(entries) {
		t.Errorf("%d public keys for %d entries", len(keys), len(entries))
	}

	moduli := map[string]*big.Int{}
	for serial, der := range keys {
		spki, err := cms.Asn1decodeSubjectPublicKeyInfo(der)
		if err != nil {
			t.Fatal(err)
		}
		key, err := spki.RsaPubKey()
		if err != nil {
			t.Fatal(err)
		}
		moduli[serial] = key.N
	}

	for _, entry := range entries {
		t.Run(entry.SerialNumber, func(t *testing.T) {
			der, ok := keys[entry.SerialNumber]
			if !ok {
				t.Fatal("no public key in the test data")
			}
			if hash := fmt.Sprintf("%X", sha256.Sum256(der)); hash != entry.PublicKeySha256 {
				t.Errorf("public key hash is %s, listed as %s", hash, entry.PublicKeySha256)
			}
			for _, v := range entry.Verification {
				if v.Check == "closePrimes" && !isProductOfClosePrimes(moduli[entry.SerialNumber]) {
					t.Error("the primes are not close")
				}
				if v.Check == "sharedPrimeFactor" && !sharesFactor(entry.SerialNumber, moduli) {
					t.Error("no prime factor shared with another listed key")
				}
			}
		})
	}
}

func sharesFactor(serial string, moduli map[string]*big.Int) bool {
	n := moduli[serial]
	for other, m := range moduli {
		if other != serial && n.Cmp(m) != 0 && new(big.Int).GCD(nil, nil, n, m).Cmp(big.NewInt(1)) > 0 {
			return true
		}
	}
	return false
}

// TestDefaultListSourceCertificates repeats the checks that need the certificates themselves,
// which are not in this repository. Put them in a directory, as .crt files in PEM or DER form,
// and set GMRTD_COMPROMISED_CERTS_DIR to it. A certificate that is not listed is reported with
// the values its entry needs.
func TestDefaultListSourceCertificates(t *testing.T) {
	dir := os.Getenv("GMRTD_COMPROMISED_CERTS_DIR")
	if dir == "" {
		t.Skip("GMRTD_COMPROMISED_CERTS_DIR is not set")
	}
	pool, err := cms.DefaultMasterList()
	if err != nil {
		t.Fatal(err)
	}
	paths, err := filepath.Glob(filepath.Join(dir, "*.crt"))
	if err != nil {
		t.Fatal(err)
	}
	unchecked := map[string]Entry{}
	for _, entry := range defaultEntries(t).Entries {
		unchecked[entry.CertificateSha256] = entry
	}

	for _, path := range paths {
		t.Run(filepath.Base(path), func(t *testing.T) {
			cert := readCertificate(t, path)
			chain, err := cert.Verify(pool)
			if err != nil {
				t.Fatalf("not issued by a CSCA in the trust store: %v", err)
			}
			csca, err := cms.ParseCertificates(chain[0])
			if err != nil {
				t.Fatal(err)
			}

			info, tbs := cert.Info(), &cert.TbsCertificate
			publicKey := fmt.Sprintf("%X", sha256.Sum256(tbs.SubjectPublicKeyInfo.FullBytes))
			entry, ok := unchecked[info.FingerprintSHA256]
			if !ok {
				t.Fatalf("not listed: issuer %q, issuerDer %s, serial number %s, public key %s, certificate %s", info.Issuer,
					base64.StdEncoding.EncodeToString(tbs.Issuer.FullBytes), info.SerialNumber, publicKey, info.FingerprintSHA256)
			}
			delete(unchecked, info.FingerprintSHA256)

			got := Entry{Issuer: info.Issuer, IssuerDer: tbs.Issuer.FullBytes, SerialNumber: info.SerialNumber, PublicKeySha256: publicKey,
				NotBefore: info.NotBefore.Format(time.DateOnly), NotAfter: info.NotAfter.Format(time.DateOnly)}
			want := Entry{Issuer: entry.Issuer, IssuerDer: entry.IssuerDer, SerialNumber: entry.SerialNumber, PublicKeySha256: entry.PublicKeySha256,
				NotBefore: entry.NotBefore, NotAfter: entry.NotAfter}
			if fmt.Sprint(got) != fmt.Sprint(want) {
				t.Errorf("certificate has %+v, listed as %+v", got, want)
			}
			if detail := entry.Verification[0].Detail; !strings.Contains(detail, csca[0].Info().SubjectKeyId) {
				t.Errorf("issued by CSCA %s, listed as %q", csca[0].Info().SubjectKeyId, detail)
			}
		})
	}
	for _, entry := range unchecked {
		t.Errorf("no certificate for entry %s", entry.SerialNumber)
	}
}

func readCertificate(t *testing.T, path string) *cms.Certificate {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if block, _ := pem.Decode(data); block != nil {
		data = block.Bytes
	}
	certs, err := cms.ParseCertificates(data)
	if err != nil || len(certs) != 1 {
		t.Fatalf("expected one certificate, got %d: %v", len(certs), err)
	}
	return &certs[0]
}

func TestParseListErrors(t *testing.T) {
	for name, data := range map[string]string{
		"not JSON":       `{`,
		"unknown field":  `{"updated": "2026-12-30", "extra": 1}`,
		"invalid serial": `{"entries": [{"serialNumber": "XYZ"}]}`,
		"no issuer":      `{"entries": [{"serialNumber": "01"}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := parseList([]byte(data)); err == nil {
				t.Error("expected an error")
			}
		})
	}
}
