package cms

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/gmrtd/gmrtd/oid"
)

// testdata/document-signers holds real Document Signer certificates taken from passports
// (DE, FR, NZ, SG, US). They carry only issuing-authority details (states publish them via the
// ICAO PKD), and no holder data. Each must chain to its CSCA in the default master list and
// satisfy the Document Signer profile that Passive Authentication enforces (ICAO Doc 9303
// Part 12): digitalSignature key usage, no extended key usage, not a CA.
func TestRealDocumentSignerProfiles(t *testing.T) {
	files, err := filepath.Glob("testdata/document-signers/*.cer")
	if err != nil || len(files) == 0 {
		t.Fatalf("no Document Signer fixtures found: %v", err)
	}
	pool, err := DefaultMasterList()
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		t.Run(filepath.Base(file), func(t *testing.T) {
			raw, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			cert := parseSingleCert(t, raw)

			// The chain holds the issuers only: here, the CSCA.
			chain, err := cert.Verify(pool)
			if err != nil || len(chain) != 1 {
				t.Fatalf("expected the issuing CSCA from the default master list, got %d certificates, err %v", len(chain), err)
			}
			csca := parseSingleCert(t, chain[0])
			if bc, err := csca.TbsCertificate.Extensions.BasicConstraints(); err != nil || bc == nil || !bc.IsCA {
				t.Fatalf("issuer is not a CA (basicConstraints %+v, err %v)", bc, err)
			}
			if !bytes.Equal(csca.TbsCertificate.Subject.FullBytes, cert.TbsCertificate.Issuer.FullBytes) {
				t.Fatal("issuing CSCA's subject does not match the Document Signer's issuer")
			}
			if err := validateSignerCertExtensions(cert, oid.OidLdsSecurityObject, true); err != nil {
				t.Fatalf("Document Signer profile: %v", err)
			}
			if bc, err := cert.TbsCertificate.Extensions.BasicConstraints(); err != nil || (bc != nil && bc.IsCA) {
				t.Fatalf("Document Signer must not be a CA (basicConstraints %+v, err %v)", bc, err)
			}
		})
	}
}
