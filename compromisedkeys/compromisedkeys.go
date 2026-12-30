// Package compromisedkeys identifies certificates whose private keys are known to be
// compromised. Anyone can sign with such a key, so its signature cannot show that a document
// is genuine, even though it verifies.
//
// The built-in list holds only keys whose compromise gmrtd has confirmed itself, whichever
// country issued them; it is not a certificate revocation list. A certificate that is not
// listed may still be compromised or revoked.
package compromisedkeys

import (
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"

	"github.com/gmrtd/gmrtd/cms"
	"github.com/gmrtd/gmrtd/oid"
)

// Status is the outcome of checking certificates for compromised keys.
type Status string

const (
	// STATUS_NOT_LISTED means that nothing matched. It does not mean that the certificates
	// are not compromised or not revoked.
	STATUS_NOT_LISTED Status = "NOT_LISTED"
	// STATUS_POSSIBLE_MATCH means that only the country and serial number matched an entry.
	// Different issuers in one country can use the same serial number, so this alone is no
	// reason to reject a document.
	STATUS_POSSIBLE_MATCH Status = "POSSIBLE_MATCH"
	// STATUS_COMPROMISED means that a certificate's key is known to be compromised.
	STATUS_COMPROMISED Status = "COMPROMISED"
)

// MatchedBy says what identified a certificate in a Match.
type MatchedBy string

const (
	// MATCHED_BY_PUBLIC_KEY is a match on the SHA-256 hash of the subject public key.
	MATCHED_BY_PUBLIC_KEY MatchedBy = "publicKey"
	// MATCHED_BY_ISSUER_AND_SERIAL is a match on the issuer name and serial number.
	MATCHED_BY_ISSUER_AND_SERIAL MatchedBy = "issuerAndSerial"
	// MATCHED_BY_COUNTRY_AND_SERIAL is a match on the issuing country and serial number only.
	MATCHED_BY_COUNTRY_AND_SERIAL MatchedBy = "countryAndSerial"
	// MATCHED_BY_CLOSE_PRIMES means that the certificate is not listed, but its RSA key is
	// the product of two close primes, so anyone can calculate its private key.
	MATCHED_BY_CLOSE_PRIMES MatchedBy = "closePrimes"
)

// Source is where the claim that a key is compromised came from.
type Source struct {
	Type      string `json:"type"`
	Name      string `json:"name"`
	URL       string `json:"url"`
	Published string `json:"published"`
	Retrieved string `json:"retrieved"`
}

// Verification is a check that was made of an entry before it was listed.
type Verification struct {
	Check  string `json:"check"`
	Result string `json:"result"`
	Detail string `json:"detail"`
	Date   string `json:"date"`
}

// Entry is a listed certificate, with the source of the claim and how it was verified.
// Dates are in YYYY-MM-DD form and hashes and serial numbers in upper-case hex.
type Entry struct {
	Country         string `json:"country"` // alpha-2
	Issuer          string `json:"issuer"`
	IssuerDer       []byte `json:"issuerDer"`
	SerialNumber    string `json:"serialNumber"`
	PublicKeySha256 string `json:"publicKeySha256"` // of the DER SubjectPublicKeyInfo
	// CertificateSha256 identifies the exact file that was verified. It is not used for
	// matching: parts of a certificate are not signed, so a forger can change its hash.
	CertificateSha256 string         `json:"certificateSha256"`
	NotBefore         string         `json:"notBefore"`
	NotAfter          string         `json:"notAfter"`
	Reason            string         `json:"reason"`
	Summary           string         `json:"summary"`
	Sources           []Source       `json:"sources"`
	Verification      []Verification `json:"verification"`
	Added             string         `json:"added"`
}

// Match is a certificate that matched.
type Match struct {
	Status    Status    `json:"status"`
	MatchedBy MatchedBy `json:"matchedBy"`
	// FingerprintSHA256 identifies the certificate that was checked, as in cms.CertificateInfo.
	FingerprintSHA256 string `json:"fingerprintSha256"`
	// Entry is nil for MATCHED_BY_CLOSE_PRIMES.
	Entry *Entry `json:"entry,omitempty"`
}

// Result is the outcome of List.Check.
type Result struct {
	// Status is the most serious status in Matches, or STATUS_NOT_LISTED if there are none.
	Status Status `json:"status"`
	// ListUpdated is the date of the list used: later compromises are not in it.
	ListUpdated string  `json:"listUpdated"`
	Matches     []Match `json:"matches,omitempty"`
}

// Check checks certificates that have already been verified, such as the chain that
// cms.SignedData.Verify returns, each a DER-encoded certificate. Before verification a
// certificate is just what the chip supplied, and a match would mean nothing.
func (list *List) Check(certs [][]byte) (*Result, error) {
	result := &Result{Status: STATUS_NOT_LISTED, ListUpdated: list.updated}
	seen := map[string]bool{}

	for i, der := range certs {
		parsed, err := cms.ParseCertificates(der)
		if err != nil {
			return nil, fmt.Errorf("[Check] certificate %d: %w", i, err)
		}
		if len(parsed) != 1 {
			return nil, fmt.Errorf("[Check] certificate %d: expected one certificate, got %d", i, len(parsed))
		}

		match := list.match(&parsed[0])
		if match == nil || seen[match.FingerprintSHA256] {
			continue
		}
		seen[match.FingerprintSHA256] = true
		result.Matches = append(result.Matches, *match)
		if result.Status != STATUS_COMPROMISED {
			result.Status = match.Status
		}
	}

	return result, nil
}

func (list *List) match(cert *cms.Certificate) *Match {
	fingerprint := fmt.Sprintf("%X", sha256.Sum256(cert.Raw))
	publicKey := fmt.Sprintf("%X", sha256.Sum256(cert.TbsCertificate.SubjectPublicKeyInfo.FullBytes))

	if entry := list.byPublicKey[publicKey]; entry != nil {
		return &Match{STATUS_COMPROMISED, MATCHED_BY_PUBLIC_KEY, fingerprint, entry}
	}

	entry, matchedBy := list.matchSerial(cert)
	if matchedBy == MATCHED_BY_ISSUER_AND_SERIAL {
		return &Match{STATUS_COMPROMISED, matchedBy, fingerprint, entry}
	}
	if hasClosePrimes(cert) {
		return &Match{STATUS_COMPROMISED, MATCHED_BY_CLOSE_PRIMES, fingerprint, nil}
	}
	if entry != nil {
		return &Match{STATUS_POSSIBLE_MATCH, matchedBy, fingerprint, entry}
	}
	return nil
}

func (list *List) matchSerial(cert *cms.Certificate) (*Entry, MatchedBy) {
	if cert.TbsCertificate.SerialNumber == nil {
		return nil, ""
	}
	candidates := list.bySerial[cert.TbsCertificate.SerialNumber.String()]
	if len(candidates) == 0 {
		return nil, ""
	}
	// The issuer name is signed, so a forger cannot make it unreadable to avoid a match.
	issuer, err := cert.TbsCertificate.IssuerRDN()
	if err != nil {
		return nil, ""
	}

	if i := slices.IndexFunc(candidates, func(c indexedEntry) bool { return c.issuer.Equal(*issuer) }); i >= 0 {
		return candidates[i].entry, MATCHED_BY_ISSUER_AND_SERIAL
	}
	country := string(issuer.ByOID(oid.OidCountryName))
	if i := slices.IndexFunc(candidates, func(c indexedEntry) bool { return strings.EqualFold(c.entry.Country, country) }); i >= 0 {
		return candidates[i].entry, MATCHED_BY_COUNTRY_AND_SERIAL
	}
	return nil, ""
}
