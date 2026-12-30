// Package passiveauth implements Passive Authentication (ICAO Doc 9303 Part 11): verifying
// the signature and certificate chain of EF.SOD, and of EF.CardSecurity when present,
// against a CSCA certificate pool, and checking the data groups against their hashes.
package passiveauth

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/gmrtd/gmrtd/cms"
	"github.com/gmrtd/gmrtd/compromisedkeys"
	"github.com/gmrtd/gmrtd/document"
)

// ErrCertificateCompromised is returned (wrapped) when the signatures verify, but a
// certificate in the chain has a key that is known to be compromised (see package
// compromisedkeys). The document is not necessarily forged: its holder may have a genuine one,
// but the chip can no longer show that, so it needs to be checked in another way.
var ErrCertificateCompromised = errors.New("signing certificate has a compromised key")

// Config holds the options of PassiveAuthWithConfig. The zero value is the default.
type Config struct {
	// AllowCompromisedKeys accepts documents signed with a key known to be compromised, which
	// anyone may have forged. The match is still reported, in
	// document.PassiveAuthResult.CompromisedKeyCheck.
	AllowCompromisedKeys bool
}

// PassiveAuth is PassiveAuthWithConfig with the default Config.
func PassiveAuth(doc *document.Document, trustedCerts cms.CertPool) (result *document.PassiveAuthResult, err error) {
	return PassiveAuthWithConfig(doc, trustedCerts, Config{})
}

// PassiveAuthWithConfig performs passive-authentication
// SoD is mandatory, CardSecurity is optional
// country will be determined from SoD (certificate) and DG1 will be verified (if present)
// DG hashes will be computed and must match SoD hashes
// certificates with a compromised key are rejected (ErrCertificateCompromised), unless config allows them
// returns: passive auth (cert chains) on success for SOD and CardSecurity (where applicable)
func PassiveAuthWithConfig(doc *document.Document, trustedCerts cms.CertPool, config Config) (result *document.PassiveAuthResult, err error) {
	// setup the result (but mark as !success)
	result = &document.PassiveAuthResult{Success: false}

	countryCscaCertPool, err := countryCscaCerts(doc, trustedCerts)
	if err != nil {
		return result, fmt.Errorf("[PassiveAuth] error getting country CSCA certs: %w", err)
	}
	if countryCscaCertPool.Count() < 1 {
		return result, fmt.Errorf("[PassiveAuth] Cannot perform Passive-Auth as unable to locate any CSCA Certificates for the MRZ Country")
	}

	// checked even if EF.CardSecurity does not verify, so that a match for EF.SOD is reported
	verifyErr := verifySignedObjects(doc, countryCscaCertPool, result)
	compromisedErr := checkCompromisedKeys(result, config)
	if verifyErr != nil {
		return result, fmt.Errorf("[PassiveAuth] %w", verifyErr)
	}
	if compromisedErr != nil {
		return result, fmt.Errorf("[PassiveAuth] %w", compromisedErr)
	}

	// update result to indicate success
	result.Success = true

	return result, nil
}

// verifySignedObjects verifies EF.SOD and the data groups it covers, then EF.CardSecurity,
// and records their certificate chains in result.
func verifySignedObjects(doc *document.Document, countryCscaCertPool cms.CertPool, result *document.PassiveAuthResult) (err error) {
	cmsConfig := cms.NewDefaultCMSConfig()
	cmsConfig.RequireDocumentSigner = true

	/*
	* verify EF.SOD (mandatory)
	 */
	if doc.Mf.Lds1.Sod == nil {
		return fmt.Errorf("mandatory file EF.SOD is missing")
	}

	// validate that any data-groups that are covered by SoD proection have valid hashes
	if err = validateDgHashes(*doc); err != nil {
		return fmt.Errorf("validateDgHashes error: %w", err)
	}

	result.Sod = &document.PassiveAuth{}
	result.Sod.CertChain, err = doc.Mf.Lds1.Sod.SD.VerifyWithConfig(cmsConfig, countryCscaCertPool)
	if err != nil {
		return fmt.Errorf("unable to verify SignedData (SOD): %w", err)
	}

	slog.Debug("PassiveAuth", "certChain(SOD)-cnt", len(result.Sod.CertChain))

	/*
	* verify CardSecurity (if present)
	 */
	if doc.Mf.CardSecurity == nil {
		return nil
	}

	result.CardSec = &document.PassiveAuth{}
	result.CardSec.CertChain, err = doc.Mf.CardSecurity.SD.VerifyWithConfig(cmsConfig, countryCscaCertPool)
	if err != nil {
		return fmt.Errorf("unable to verify SignedData (CardSecurity): %w", err)
	}

	slog.Debug("PassiveAuth", "certChain(CardSecurity)-cnt", len(result.CardSec.CertChain))

	return nil
}

// checkCompromisedKeys checks every certificate in the chains that verified, and records the
// outcome in result. A compromised key is an error unless config allows it.
func checkCompromisedKeys(result *document.PassiveAuthResult, config Config) error {
	var certs [][]byte
	for _, verified := range []*document.PassiveAuth{result.Sod, result.CardSec} {
		if verified != nil {
			certs = append(certs, verified.CertChain...)
		}
	}
	if len(certs) == 0 {
		return nil
	}

	list, err := compromisedkeys.Default()
	if err != nil {
		return fmt.Errorf("[checkCompromisedKeys] %w", err)
	}
	result.CompromisedKeyCheck, err = list.Check(certs)
	if err != nil {
		return fmt.Errorf("[checkCompromisedKeys] %w", err)
	}

	if result.CompromisedKeyCheck.Status != compromisedkeys.STATUS_COMPROMISED {
		return nil
	}
	slog.Warn("PassiveAuth: signing certificate has a compromised key", "allowed", config.AllowCompromisedKeys)
	if config.AllowCompromisedKeys {
		return nil
	}
	return ErrCertificateCompromised
}

// validates the DG hashes against the hashes in SoD
// will throw error if the document contains a DG that isn't referenced in SoD (e.g. DG injection)
func validateDgHashes(doc document.Document) error {
	// pre-compute the hashes of any applicable DGs in the document
	dgHashes, err := doc.DgHashes()
	if err != nil {
		return fmt.Errorf("[validateDgHashes] DgHashes error : %w", err)
	}

	// for each DG hash from the document, check it matches SoD
	for dgId, dgHash := range dgHashes {
		sodHash := doc.Mf.Lds1.Sod.DgHash(dgId)

		if len(sodHash) <= 0 {
			return fmt.Errorf("[validateDgHashes] DG hash is not present in SoD (dg:%1d) - Data injection", dgId)
		}

		if !bytes.Equal(dgHash, sodHash) {
			return fmt.Errorf("[validateDgHashes] DG hash mismatch (dg:%1d) (act:%x, exp:%x) - Data tampering", dgId, dgHash, sodHash)
		}
	}

	return nil
}

// determines the country-code for the document (alpha2)
// primarily uses SoD (Certificate country), but also verifies DG1(MRZ) if DG1 is present
func alpha2CountryCode(doc *document.Document) (alpha2 string, err error) {
	if doc.Mf.Lds1.Sod == nil {
		return "", fmt.Errorf("[Alpha2CountryCode] cannot infer country without SoD")
	}

	sodCountryAlpha2, err := doc.Mf.Lds1.Sod.CertCountryAlpha2()
	if err != nil {
		return "", fmt.Errorf("[Alpha2CountryCode] unable to determine country from SoD: %w", err)
	}

	// verify the DG1 has the same country (if present)
	if doc.Mf.Lds1.Dg1 != nil {
		dg1CountryAlpha2, err := doc.Mf.Lds1.Dg1.IssuingCountryAlpha2()
		if err != nil {
			return "", fmt.Errorf("[Alpha2CountryCode] dg1.GetIssuingCountryAlpha2 error: %w", err)
		}

		if !strings.EqualFold(sodCountryAlpha2, dg1CountryAlpha2) {
			return "", fmt.Errorf("[Alpha2CountryCode] country mismatch between SoD and DG1 (sod:%q, dg1:%q)", sodCountryAlpha2, dg1CountryAlpha2)
		}
	}

	return sodCountryAlpha2, nil
}

// gets the country CSCA certificates based on the document (SOD/DG1)
// NB may return 0 certificates
func countryCscaCerts(doc *document.Document, trustedCerts cms.CertPool) (countryCerts *cms.GenericCertPool, err error) {
	countryCode, err := alpha2CountryCode(doc)
	if err != nil {
		return nil, fmt.Errorf("(countryCscaCerts) unable to get Country-Code from Document: %w", err)
	}

	countryCerts = &cms.GenericCertPool{}
	countryCerts.AddCerts(trustedCerts.ByIssuerCountry(countryCode))

	slog.Debug("countryCscaCerts", "country", countryCode, "cert-cnt", countryCerts.Count())

	return countryCerts, nil
}
