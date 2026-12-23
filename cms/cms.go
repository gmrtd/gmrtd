// Package cms implements the 'Cryptographic Message Syntax' (CMS) as described in RFC-5652.
//
// Support is also provided for X509 (RFC-5652)
//
// This package provides basic support for CMS/X509 to support MRTD use-cases.
//
// Notes:
// - Revocation checks not supported
package cms

/*
* references:
*
* NIST example for ECDSA:
* https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/P521_SHA512.pdf
*
* test vectors:
* https://github.com/C2SP/wycheproof/blob/master/testvectors/ecdsa_brainpoolP256r1_sha256_test.json
 */

import (
	"bytes"
	"context"
	"crypto/elliptic"
	"encoding/asn1"
	"encoding/json"
	"fmt"
	"log/slog"
	"math/big"
	"slices"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/gmrtd/gmrtd/cryptoutils"
	"github.com/gmrtd/gmrtd/oid"
	"github.com/gmrtd/gmrtd/tlv"
	"github.com/gmrtd/gmrtd/utils"
)

// Interfaces for testability
type CryptoHasher interface {
	CryptoHashByOid(oid asn1.ObjectIdentifier, data []byte) ([]byte, error)
}

// Asn1Parser decodes DER data into v. If allowExtraData is false, trailing bytes after the
// first ASN.1 value are an error. It exists so tests can substitute a parser via CMSConfig.
type Asn1Parser interface {
	ParseAsn1(data []byte, allowExtraData bool, v interface{}) error
}

// CurveLookup supplies the elliptic curves recognised when resolving EC public keys:
// GetNamedCurves maps curve OIDs to curves, and GetLookupCurves lists the curves matched
// against explicitly specified domain parameters. A curve from GetLookupCurves that is not
// one of cryptoutils.Curves is ignored.
type CurveLookup interface {
	GetNamedCurves() []EcNamedCurve
	GetLookupCurves() []elliptic.Curve
}

// Default implementations
type DefaultCryptoHasher struct{}

var _ CryptoHasher = DefaultCryptoHasher{}

// CryptoHashByOid hashes data with the digest algorithm identified by oid, using
// cryptoutils.CryptoHashByOid.
func (d DefaultCryptoHasher) CryptoHashByOid(oid asn1.ObjectIdentifier, data []byte) ([]byte, error) {
	return cryptoutils.CryptoHashByOid(oid, data)
}

// DefaultAsn1Parser is the Asn1Parser used by NewDefaultCMSConfig, based on encoding/asn1.
type DefaultAsn1Parser struct{}

var _ Asn1Parser = DefaultAsn1Parser{}

// ParseAsn1 unmarshals data into v with asn1.Unmarshal, returning an error if decoding fails
// or if allowExtraData is false and bytes remain after the first value.
func (d DefaultAsn1Parser) ParseAsn1(data []byte, allowExtraData bool, v interface{}) error {
	rest, err := asn1.Unmarshal(data, v)
	if err != nil {
		return fmt.Errorf("(ParseAsn1) %w", err)
	}

	if !allowExtraData && len(rest) > 0 {
		return fmt.Errorf("unexpected data remaining after ASN1 parsing (Data:%x) (Remaining:%x)", data, rest)
	}

	return nil
}

// DefaultCurveLookup is the CurveLookup used by NewDefaultCMSConfig, covering the NIST
// P-192 to P-521 and Brainpool r1 curves.
type DefaultCurveLookup struct{}

var _ CurveLookup = DefaultCurveLookup{}

// GetNamedCurves returns the supported named curves: NIST P-192, P-224, P-256, P-384 and
// P-521, and Brainpool P192r1 to P512r1.
func (d DefaultCurveLookup) GetNamedCurves() []EcNamedCurve {
	return []EcNamedCurve{
		{oid: oid.OidPrime192v1, curve: cryptoutils.P192()},
		{oid: oid.OidSecp224r1, curve: cryptoutils.P224()},
		{oid: oid.OidPrime256v1, curve: cryptoutils.P256()},
		{oid: oid.OidSecp384r1, curve: cryptoutils.P384()},
		{oid: oid.OidSecp521r1, curve: cryptoutils.P521()},
		{oid: oid.OidBrainpoolP192r1, curve: cryptoutils.BrainpoolP192r1()},
		{oid: oid.OidBrainpoolP224r1, curve: cryptoutils.BrainpoolP224r1()},
		{oid: oid.OidBrainpoolP256r1, curve: cryptoutils.BrainpoolP256r1()},
		{oid: oid.OidBrainpoolP320r1, curve: cryptoutils.BrainpoolP320r1()},
		{oid: oid.OidBrainpoolP384r1, curve: cryptoutils.BrainpoolP384r1()},
		{oid: oid.OidBrainpoolP512r1, curve: cryptoutils.BrainpoolP512r1()},
	}
}

// GetLookupCurves returns the curves matched against explicitly specified EC domain
// parameters: the named curves plus Brainpool P160r1.
func (d DefaultCurveLookup) GetLookupCurves() []elliptic.Curve {
	curves := cryptoutils.Curves()
	out := make([]elliptic.Curve, len(curves))
	for i, curve := range curves {
		out[i] = curve.Elliptic()
	}
	return out
}

// CMSConfig holds configurable dependencies for CMS operations
type CMSConfig struct {
	Hasher        CryptoHasher
	Parser        Asn1Parser
	CurveLookup   CurveLookup
	SigAlgMap     map[string]asn1.ObjectIdentifier
	ReferenceTime *time.Time
	// RequireDocumentSigner applies the Document Signer EKU restriction (no extended key
	// usage) whatever the content type, including generic CMS id-data as some EF.SOD files
	// use. Without it the restriction applies only to the LDS Security Object and
	// CardSecurity content types. PassiveAuth always sets it.
	RequireDocumentSigner bool
}

// NewDefaultCMSConfig creates a config with default implementations
func NewDefaultCMSConfig() *CMSConfig {
	return &CMSConfig{
		Hasher:      DefaultCryptoHasher{},
		Parser:      DefaultAsn1Parser{},
		CurveLookup: DefaultCurveLookup{},
		SigAlgMap: map[string]asn1.ObjectIdentifier{
			oid.OidEcdsaWithSHA1.String():           oid.OidHashAlgorithmSHA1,
			oid.OidEcdsaWithSHA224.String():         oid.OidHashAlgorithmSHA224,
			oid.OidEcdsaWithSHA256.String():         oid.OidHashAlgorithmSHA256,
			oid.OidEcdsaWithSHA384.String():         oid.OidHashAlgorithmSHA384,
			oid.OidEcdsaWithSHA512.String():         oid.OidHashAlgorithmSHA512,
			oid.OidSha1WithRsaEncryption.String():   oid.OidHashAlgorithmSHA1,
			oid.OidSha224WithRSAEncryption.String(): oid.OidHashAlgorithmSHA224,
			oid.OidSha256WithRSAEncryption.String(): oid.OidHashAlgorithmSHA256,
			oid.OidSha384WithRSAEncryption.String(): oid.OidHashAlgorithmSHA384,
			oid.OidSha512WithRSAEncryption.String(): oid.OidHashAlgorithmSHA512,
		},
	}
}

// TODO - review and ensure that instances of asn1.ObjectIdentifier have MarshalJSON to string notation

// SubjectPublicKeyInfo is the X.509 SubjectPublicKeyInfo structure (RFC 5280 §4.1): the
// public key algorithm and the encoded public key.
type SubjectPublicKeyInfo struct {
	Algorithm        AlgorithmIdentifier
	SubjectPublicKey asn1.BitString
}

// MarshalJSON encodes the algorithm and the raw public key bytes.
func (spk SubjectPublicKeyInfo) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Algorithm        AlgorithmIdentifier `json:"algorithm,omitempty"`
		SubjectPublicKey []byte              `json:"subjectPublicKey,omitempty"`
	}{
		Algorithm:        spk.Algorithm,
		SubjectPublicKey: spk.SubjectPublicKey.Bytes,
	})
}

// AlgorithmIdentifier is the ASN.1 AlgorithmIdentifier structure (RFC 5280 §4.1.1.2): an
// algorithm OID and its optional, still-encoded parameters.
type AlgorithmIdentifier struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

// MarshalJSON encodes the algorithm OID in dotted notation and the raw DER parameters.
func (ai AlgorithmIdentifier) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Algorithm  string `json:"algorithm,omitempty"`
		Parameters []byte `json:"parameters,omitempty"`
	}{
		Algorithm:  ai.Algorithm.String(),
		Parameters: ai.Parameters.FullBytes,
	})
}

// ContentInfo is the outer CMS ContentInfo structure (RFC 5652 §3): a content type OID and
// the still-encoded content.
type ContentInfo struct {
	Type    asn1.ObjectIdentifier
	Content asn1.RawValue `asn1:"explicit,tag:0"`
}

// MarshalJSON encodes the content type OID in dotted notation and the raw DER content.
func (ci ContentInfo) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Type    string `json:"type,omitempty"`
		Content []byte `json:"content,omitempty"`
	}{
		Type:    ci.Type.String(),
		Content: ci.Content.FullBytes,
	})
}

// SignedData is the CMS SignedData structure (RFC 5652 §5.1), as used by EF.SOD,
// EF.CardSecurity and CSCA master lists. Certificates holds the embedded certificates
// still DER-encoded; CRLs are parsed but not used.
type SignedData struct {
	Raw              asn1.RawContent       `json:"raw"`
	Version          int                   `json:"version"`
	DigestAlgorithms []AlgorithmIdentifier `asn1:"set" json:"digestAlgorithms"`
	Content          EncapContentInfo      `json:"content"`
	Certificates     asn1.RawValue         `asn1:"optional,tag:0" json:"certificates"`
	CRLs             []asn1.RawValue       `asn1:"optional,set,tag:1" json:"crls"`
	SignerInfos      []SignerInfo          `asn1:"set" json:"signerInfos"`
}

// TODO - MarshalJSON

// SignerInfo is the CMS SignerInfo structure (RFC 5652 §5.3). Sid is kept encoded and may be
// either an issuerAndSerialNumber or a [0] subjectKeyIdentifier. The field names follow the
// older PKCS #7 terms (AuthenticatedAttributes for signedAttrs, EncryptedDigest for signature).
type SignerInfo struct {
	Raw                       asn1.RawContent     `json:"raw"`
	Version                   int                 `asn1:"default:1" json:"version"`
	Sid                       asn1.RawValue       `json:"sid"`
	DigestAlgorithm           AlgorithmIdentifier `json:"digestAlgorithm"`
	AuthenticatedAttributes   AttributeList       `asn1:"optional,tag:0" json:"authenticatedAttributes,omitempty"`
	DigestEncryptionAlgorithm AlgorithmIdentifier `json:"digestEncryptionAlgorithm"`
	EncryptedDigest           []byte              `json:"encryptedDigest"`
	UnauthenticatedAttributes AttributeList       `asn1:"optional,tag:1" json:"unauthenticatedAttributes,omitempty"`
}

// TODO - MarshalJSON

// SignerIdentifier ::= CHOICE {
// issuerAndSerialNumber IssuerAndSerialNumber,
// subjectKeyIdentifier [0] SubjectKeyIdentifier }
/*
type IssuerAndSerial struct {
	IssuerName   asn1.RawValue
	SerialNumber *big.Int
}
*/

// Attribute is a CMS Attribute (RFC 5652 §5.3), also used for the attribute type and value
// pairs in an X.509 Name. Values is kept encoded and Raw is the full DER encoding.
type Attribute struct {
	Raw    asn1.RawContent
	Type   asn1.ObjectIdentifier
	Values asn1.RawValue
}

// MarshalJSON encodes the attribute type OID in dotted notation and the raw DER values.
func (a Attribute) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Type   string `json:"type,omitempty"`
		Values []byte `json:"values,omitempty"`
	}{
		Type:   a.Type.String(),
		Values: a.Values.FullBytes,
	})
}

// AttributeList is a list of attributes, such as the signed or unsigned attributes of a
// SignerInfo.
type AttributeList []Attribute

// returns: nil if no matching attribute found
func (attributes AttributeList) ByOID(oid asn1.ObjectIdentifier) *Attribute {
	for i := 0; i < len(attributes); i++ {
		if oid.Equal(attributes[i].Type) {
			return &(attributes[i])
		}
	}

	return nil
}

// gets the ASN1 encoded attribute data wrapped in a parent 'SET OF' (0x31) tag
// NB builds using the 'Raw' field, so any changes to the low-level fields will not be reflected
func (attributes AttributeList) SetOfAsnBytes() []byte {
	// A separate encoding
	// of the signedAttrs field is performed for message digest calculation.
	// The IMPLICIT [0] tag in the signedAttrs is not used for the DER
	// encoding, rather an EXPLICIT SET OF tag is used.  That is, the DER
	// encoding of the EXPLICIT SET OF tag, rather than of the IMPLICIT [0]
	// tag, MUST be included in the message digest calculation along with
	// the length and content octets of the SignedAttributes value.
	//
	// https://datatracker.ietf.org/doc/html/rfc5652#section-5.4

	var attributeBytes []byte

	for i := range attributes {
		attributeBytes = append(attributeBytes, attributes[i].Raw...)
	}

	return tlv.NewTlvSimpleNode(0x31, attributeBytes).Encode()
}

// EncapContentInfo is the CMS EncapsulatedContentInfo structure (RFC 5652 §5.2): the
// content type OID and the signed content (e.g. an LDSSecurityObject or SecurityInfos).
type EncapContentInfo struct {
	Raw          asn1.RawContent
	EContentType asn1.ObjectIdentifier
	EContent     []byte `asn1:"explicit,tag:0"` // e.g. LDSSecurityObject / SecurityInfos
}

// MarshalJSON encodes the content type OID in dotted notation and the content bytes.
func (eci EncapContentInfo) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		EContentType string `json:"eContentType,omitempty"`
		EContent     []byte `json:"eContent,omitempty"`
	}{
		EContentType: eci.EContentType.String(),
		EContent:     eci.EContent,
	})
}

// ParseSignedData parses data, which is untrusted, as a DER ContentInfo containing CMS
// SignedData. It returns an error if the content type is not id-signedData or if any bytes
// follow the structure. It only parses; use SignedData.Verify to check signatures.
func ParseSignedData(data []byte) (*SignedData, error) {
	var err error
	var contentInfo ContentInfo

	err = utils.ParseAsn1(data, false, &contentInfo)
	if err != nil {
		return nil, fmt.Errorf("[ParseSignedData] asn1 parsing error (contentInfo): %w", err)
	}

	// verify we got the expected OID
	if !contentInfo.Type.Equal(oid.OidSignedData) {
		return nil, fmt.Errorf("[ParseSignedData] invalid OID (exp:%s, act:%s)", oid.OidSignedData.String(), contentInfo.Type.String())
	}

	var signedData SignedData

	err = utils.ParseAsn1(contentInfo.Content.Bytes, false, &signedData)
	if err != nil {
		return nil, fmt.Errorf("[ParseSignedData] asn1 parsing error (signedData): %w", err)
	}

	return &signedData, nil
}

// ParseCertificates parses data as zero or more concatenated DER X.509 certificates. Empty
// input gives an empty slice, and any parse error fails the whole call. Certificates are
// only parsed, not verified.
func ParseCertificates(data []byte) (certs []Certificate, err error) {
	certs = []Certificate{}

	var remainingData []byte = data

	for len(remainingData) > 0 {
		var tmpCert Certificate

		tmpData, err := utils.ParseAsn1Ex(remainingData, &tmpCert)
		if err != nil {
			return nil, fmt.Errorf("[ParseCertificates] asn1 parsing error: %w", err)
		}

		certs = append(certs, tmpCert)

		remainingData = tmpData
	}

	return certs, nil
}

// Certificate is a parsed X.509 certificate (RFC 5280 §4.1). Raw is the full DER encoding.
type Certificate struct {
	Raw                asn1.RawContent     `json:"raw"`
	TbsCertificate     TBSCertificate      `json:"tbsCertificate"`
	SignatureAlgorithm AlgorithmIdentifier `json:"signatureAlgorithm"`
	SignatureValue     asn1.BitString      `json:"signatureValue"`
}

// Extensions is the list of extensions in a TBSCertificate.
type Extensions []Extension

// AuthorityKeyIdentifier is the X.509 authorityKeyIdentifier extension (RFC 5280 §4.2.1.1).
// Only KeyIdentifier is used when looking up a certificate's issuer.
type AuthorityKeyIdentifier struct {
	KeyIdentifier             []byte          `asn1:"optional,implicit,tag:0" json:"keyIdentifier"`
	AuthorityCertIssuer       asn1.RawContent `asn1:"optional,implicit,tag:1" json:"authorityCertIssuer"`
	AuthorityCertSerialNumber asn1.RawContent `asn1:"optional,implicit,tag:2" json:"authorityCertSerialNumber"`
}

// MarshalJSON encodes the key identifier and the raw issuer and serial number fields,
// omitting any that are empty.
func (aki AuthorityKeyIdentifier) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		KeyIdentifier             []byte `json:"keyIdentifier,omitempty"`
		AuthorityCertIssuer       []byte `json:"authorityCertIssuer,omitempty"`
		AuthorityCertSerialNumber []byte `json:"authorityCertSerialNumber,omitempty"`
	}{
		KeyIdentifier:             aki.KeyIdentifier,
		AuthorityCertIssuer:       []byte(aki.AuthorityCertIssuer),
		AuthorityCertSerialNumber: []byte(aki.AuthorityCertSerialNumber),
	})
}

// SubjectKeyIdentifier is the value of the X.509 subjectKeyIdentifier extension
// (RFC 5280 §4.2.1.2).
type SubjectKeyIdentifier []byte

// AuthorityKeyIdentifier locates and parses the Authority Key Identifier (AKI)
// extension from the Extensions collection.
//
// It iterates through the extensions and returns the first extension whose
// ObjectId matches the Authority Key Identifier OID (oid.OidAuthorityKeyIdentifier).
// The extension value is decoded from ASN.1 into an AuthorityKeyIdentifier struct.
//
// Returns:
//   - *AuthorityKeyIdentifier: the parsed AKI structure if present
//   - error: if ASN.1 decoding fails
//
// If no Authority Key Identifier extension is found, the function returns (nil, nil).
//
// Notes:
//   - The function assumes at most one AKI extension is relevant and returns
//     the first match.
//   - The ExtnValue is expected to be a valid ASN.1-encoded AKI structure.
//   - A nil result with no error indicates absence of the extension, not failure.
func (extensions Extensions) AuthorityKeyIdentifier() (*AuthorityKeyIdentifier, error) {
	for i := range extensions {
		if extensions[i].ObjectId.Equal(oid.OidAuthorityKeyIdentifier) {
			var out AuthorityKeyIdentifier

			err := utils.ParseAsn1(extensions[i].ExtnValue.Bytes, false, &out)
			if err != nil {
				return nil, fmt.Errorf("[AuthorityKeyIdentifier] ParseAsn1 error: %w", err)
			}

			return &out, nil
		}
	}

	return nil, nil
}

// SubjectKeyIdentifier locates and parses the Subject Key Identifier (SKI)
// extension from the Extensions collection.
//
// It iterates through the extensions and returns the first extension whose
// ObjectId matches the Subject Key Identifier OID (oid.OidSubjectKeyIdentifier).
// The extension value is decoded from ASN.1 into a SubjectKeyIdentifier struct.
//
// Returns:
//   - *SubjectKeyIdentifier: the parsed SKI structure if present
//   - error: if ASN.1 decoding fails
//
// If no Subject Key Identifier extension is found, the function returns (nil, nil).
//
// Notes:
//   - The function assumes at most one SKI extension is relevant and returns
//     the first match.
//   - The ExtnValue is expected to be a valid ASN.1-encoded SKI structure.
//   - A nil result with no error indicates absence of the extension, not failure.
func (extensions Extensions) SubjectKeyIdentifier() (*SubjectKeyIdentifier, error) {
	for i := range extensions {
		if extensions[i].ObjectId.Equal(oid.OidSubjectKeyIdentifier) {
			var out SubjectKeyIdentifier

			err := utils.ParseAsn1(extensions[i].ExtnValue.Bytes, false, &out)
			if err != nil {
				return nil, fmt.Errorf("[SubjectKeyIdentifier] ParseAsn1 error: %w", err)
			}

			return &out, nil
		}
	}

	return nil, nil
}

// BasicConstraints represents the X.509 basicConstraints extension (RFC 5280 4.2.1.9)
type BasicConstraints struct {
	IsCA       bool `asn1:"optional"`
	MaxPathLen int  `asn1:"optional,default:-1"`
}

// KeyUsage bit positions (RFC 5280 4.2.1.3)
const (
	KeyUsageDigitalSignature = 0
	KeyUsageKeyCertSign      = 5
	KeyUsageCRLSign          = 6
)

// KeyUsage represents the X.509 keyUsage extension as a bit string
type KeyUsage asn1.BitString

// HasBit returns true if the specified key usage bit is set
func (ku KeyUsage) HasBit(bit int) bool {
	return asn1.BitString(ku).At(bit) == 1
}

// BasicConstraints locates and parses the basicConstraints extension.
// Returns (nil, nil) if the extension is not present.
func (extensions Extensions) BasicConstraints() (*BasicConstraints, error) {
	for i := range extensions {
		if extensions[i].ObjectId.Equal(oid.OidCeBasicConstraints) {
			var out BasicConstraints

			err := utils.ParseAsn1(extensions[i].ExtnValue.Bytes, false, &out)
			if err != nil {
				return nil, fmt.Errorf("[BasicConstraints] ParseAsn1 error: %w", err)
			}

			return &out, nil
		}
	}

	return nil, nil
}

// KeyUsage locates and parses the keyUsage extension.
// Returns (nil, nil) if the extension is not present.
func (extensions Extensions) KeyUsage() (*KeyUsage, error) {
	for i := range extensions {
		if extensions[i].ObjectId.Equal(oid.OidCeKeyUsage) {
			var bs asn1.BitString

			err := utils.ParseAsn1(extensions[i].ExtnValue.Bytes, false, &bs)
			if err != nil {
				return nil, fmt.Errorf("[KeyUsage] ParseAsn1 error: %w", err)
			}

			ku := KeyUsage(bs)
			return &ku, nil
		}
	}

	return nil, nil
}

// ExtKeyUsage represents the X.509 extendedKeyUsage extension as a list of OIDs
type ExtKeyUsage []asn1.ObjectIdentifier

// HasOID returns true if the EKU list contains the specified OID
func (eku ExtKeyUsage) HasOID(target asn1.ObjectIdentifier) bool {
	for _, o := range eku {
		if o.Equal(target) {
			return true
		}
	}
	return false
}

// ExtKeyUsage locates and parses the extendedKeyUsage extension.
// Returns (nil, nil) if the extension is not present.
func (extensions Extensions) ExtKeyUsage() (ExtKeyUsage, error) {
	for i := range extensions {
		if extensions[i].ObjectId.Equal(oid.OidCeExtKeyUsage) {
			var oids []asn1.ObjectIdentifier

			err := utils.ParseAsn1(extensions[i].ExtnValue.Bytes, false, &oids)
			if err != nil {
				return nil, fmt.Errorf("[ExtKeyUsage] ParseAsn1 error: %w", err)
			}

			return ExtKeyUsage(oids), nil
		}
	}

	return nil, nil
}

// ExtKeyUsageIsCritical returns true if the EKU extension is marked critical.
func (extensions Extensions) ExtKeyUsageIsCritical() bool {
	for i := range extensions {
		if extensions[i].ObjectId.Equal(oid.OidCeExtKeyUsage) {
			return bool(extensions[i].Critical)
		}
	}
	return false
}

// recognizedExtensionOIDs lists the extension OIDs that this implementation handles.
// Per RFC 5280, certificates with unrecognized critical extensions MUST be rejected.
var recognizedExtensionOIDs = []asn1.ObjectIdentifier{
	oid.OidAuthorityKeyIdentifier,
	oid.OidSubjectKeyIdentifier,
	oid.OidCeKeyUsage,
	oid.OidCeBasicConstraints,
	oid.OidCeExtKeyUsage,
	oid.OidPrivateKeyUsagePeriod,
	oid.OidSubjectAltName,
	oid.OidCeIssuerAltName,
	oid.OidCeCRLDistributionPoints,
	oid.OidCertificatePolicies,
}

// UnrecognizedCriticalExtensions returns any critical extensions whose OIDs
// are not in the set recognized by this implementation.
func (extensions Extensions) UnrecognizedCriticalExtensions() []Extension {
	var unrecognized []Extension
	for i := range extensions {
		if !bool(extensions[i].Critical) {
			continue
		}
		recognized := false
		for _, recOid := range recognizedExtensionOIDs {
			if extensions[i].ObjectId.Equal(recOid) {
				recognized = true
				break
			}
		}
		if !recognized {
			unrecognized = append(unrecognized, extensions[i])
		}
	}
	return unrecognized
}

// RDNSequence is an X.509 Name (RFC 5280 §4.1.2.4): a sequence of relative distinguished
// names, each a set of attribute type and value pairs.
type RDNSequence []RelativeDistinguishedNameSET

// RelativeDistinguishedNameSET is one relative distinguished name within an RDNSequence.
type RelativeDistinguishedNameSET AttributeList

// ParseRDNSequence parses rdnSeq as a DER-encoded X.509 Name, returning an error if
// decoding fails or bytes remain after it.
func ParseRDNSequence(rdnSeq []byte) (*RDNSequence, error) {
	var out RDNSequence

	err := utils.ParseAsn1(rdnSeq, false, &out)
	if err != nil {
		return nil, fmt.Errorf("[ParseRDNSequence] ParseAsn1 error: %w", err)
	}

	return &out, nil
}

// ByOID returns a copy of the content bytes of the first attribute value of type oid, or an
// empty (non-nil) slice if there is none. The value's string type is not checked.
func (rdnSet RDNSequence) ByOID(oid asn1.ObjectIdentifier) []byte {
	for _, set := range rdnSet {
		for _, atv := range set {
			if atv.Type.Equal(oid) {
				return bytes.Clone(atv.Values.Bytes)
			}
		}
	}

	return []byte{}
}

// Equal compares two RDNSequences as unordered sets of (OID, Value) pairs,
// handling the real-world case where issuers encode RDN attributes in different orderings.
// Each attribute is normalised once and counted in a map, so names with many attributes
// cost linear rather than quadratic time.
func (rdnSeq RDNSequence) Equal(other RDNSequence) bool {
	aAttrs := rdnSeq.Flatten()
	bAttrs := other.Flatten()

	if len(aAttrs) != len(bAttrs) {
		return false
	}

	unmatched := make(map[string]int, len(aAttrs))
	for _, aa := range aAttrs {
		unmatched[attributeMatchKey(aa)]++
	}
	for _, ba := range bAttrs {
		key := attributeMatchKey(ba)
		if unmatched[key] == 0 {
			return false
		}
		unmatched[key]--
	}
	return true
}

// attributeMatchKey returns a key that two RDN attributes share when they have the same
// type and the same value. String values are compared by their normalized text, so the
// same Distinguished Name still matches when the SignerInfo issuer and the embedded
// certificate issuer encode a value with a different DER string type (e.g.
// PrintableString vs UTF8String), letter case, or insignificant whitespace. Other values
// are compared by their encoding.
func attributeMatchKey(attr Attribute) string {
	if normalized, ok := normalizedDirectoryString(attr.Values); ok {
		return attr.Type.String() + "\x00s" + normalized
	}
	return attr.Type.String() + "\x00r" + string(attr.Values.FullBytes)
}

// normalizedDirectoryString decodes a DirectoryString-style AttributeValue and
// applies the RFC 5280 §7.1 / RFC 4518 comparison rules used for Name matching:
// case-fold, and treat leading, trailing and repeated inner whitespace as
// insignificant. The bool is false when the value is not a recognized string
// type, in which case the caller falls back to a raw byte comparison.
func normalizedDirectoryString(v asn1.RawValue) (string, bool) {
	if v.Class != asn1.ClassUniversal {
		return "", false
	}

	var s string
	switch v.Tag {
	case asn1.TagUTF8String, asn1.TagPrintableString, asn1.TagIA5String, asn1.TagT61String, asn1.TagGeneralString:
		// 8-bit string types: the content octets are the (ASCII/UTF-8/Latin-1) text.
		s = string(v.Bytes)
	case asn1.TagBMPString:
		s = decodeBMPString(v.Bytes)
	default:
		return "", false
	}

	// caseIgnoreMatch + insignificant whitespace: strings.Fields trims and
	// collapses any run of whitespace, then we case-fold the result.
	return strings.ToLower(strings.Join(strings.Fields(s), " ")), true
}

// decodeBMPString decodes a BMPString (UTF-16BE) into a Go string.
func decodeBMPString(b []byte) string {
	if len(b)%2 != 0 {
		return string(b)
	}
	u16 := make([]uint16, len(b)/2)
	for i := range u16 {
		u16[i] = uint16(b[2*i])<<8 | uint16(b[2*i+1])
	}
	return string(utf16.Decode(u16))
}

// Flatten returns all attributes across all RDN SETs as a single slice.
func (rdnSeq RDNSequence) Flatten() []Attribute {
	var out []Attribute
	for _, set := range rdnSeq {
		out = append(out, set...)
	}
	return out
}

var rdnShortNames = map[string]string{
	oid.OidCountryName.String():            "C",
	oid.OidStateOrProvinceName.String():    "ST",
	oid.OidLocalityName.String():           "L",
	oid.OidOrganizationName.String():       "O",
	oid.OidOrganizationalUnitName.String(): "OU",
	oid.OidCommonName.String():             "CN",
	oid.OidSerialNumber.String():           "SERIALNUMBER",
}

// String returns the RDN sequence formatted as a comma-separated RFC 4514 string
// in reverse order (most-specific first), e.g. "CN=Example, O=Example Corp, C=US".
func (rdnSeq RDNSequence) String() string {
	attrs := rdnSeq.Flatten()
	if len(attrs) == 0 {
		return ""
	}

	parts := make([]string, 0, len(attrs))
	for i := len(attrs) - 1; i >= 0; i-- {
		atv := attrs[i]
		name, ok := rdnShortNames[atv.Type.String()]
		if !ok {
			name = atv.Type.String()
		}
		parts = append(parts, name+"="+rdnEscapeValue(string(atv.Values.Bytes)))
	}
	return strings.Join(parts, ", ")
}

func rdnEscapeValue(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i, r := range s {
		switch {
		case r == ',' || r == '+' || r == '"' || r == '\\' || r == '<' || r == '>' || r == ';' ||
			(r == '#' && i == 0) ||
			(r == ' ' && (i == 0 || i == len(s)-1)):
			b.WriteByte('\\')
			b.WriteRune(r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// IssuerRDN parses the certificate's issuer Name.
func (cert TBSCertificate) IssuerRDN() (*RDNSequence, error) {
	return ParseRDNSequence(cert.Issuer.FullBytes)
}

// SubjectRDN parses the certificate's subject Name.
func (cert TBSCertificate) SubjectRDN() (*RDNSequence, error) {
	return ParseRDNSequence(cert.Subject.FullBytes)
}

// TBSCertificate is the signed portion of an X.509 certificate (RFC 5280 §4.1). Raw is the
// DER encoding the issuer's signature covers; Issuer, Subject and SubjectPublicKeyInfo
// are kept encoded.
type TBSCertificate struct {
	Raw                  asn1.RawContent     `json:"raw"`
	Version              int                 `asn1:"explicit,default:1,tag:0" json:"version"`
	SerialNumber         *big.Int            `json:"serialNumber"`
	Signature            AlgorithmIdentifier `json:"signature"`
	Issuer               asn1.RawValue       `json:"issuer"`
	Validity             Validity            `json:"validity"`
	Subject              asn1.RawValue       `json:"subject"`
	SubjectPublicKeyInfo asn1.RawValue       `json:"subjectPublicKeyInfo"`
	IssuerUniqueId       asn1.BitString      `asn1:"implicit,optional,tag:1" json:"issuerUniqueId"`
	SubjectUniqueId      asn1.BitString      `asn1:"implicit,optional,tag:2" json:"subjectUniqueId"`
	Extensions           Extensions          `asn1:"explicit,optional,tag:3" json:"extensions"`
}

// Validity is the X.509 validity period (RFC 5280 §4.1.2.5), with each time kept encoded
// as a UTCTime or GeneralizedTime.
type Validity struct {
	NotBefore asn1.RawValue `json:"notBefore"`
	NotAfter  asn1.RawValue `json:"notAfter"`
}

// MarshalJSON encodes notBefore and notAfter as their raw time strings, without parsing them.
func (v Validity) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		NotBefore string `json:"notBefore,omitempty"`
		NotAfter  string `json:"notAfter,omitempty"`
	}{
		NotBefore: string(v.NotBefore.Bytes),
		NotAfter:  string(v.NotAfter.Bytes),
	})
}

// Parse decodes the notBefore and notAfter times, returning an error if either is malformed.
func (v Validity) Parse() (notBefore time.Time, notAfter time.Time, err error) {
	_, err = asn1.Unmarshal(v.NotBefore.FullBytes, &notBefore)
	if err != nil {
		return time.Time{}, time.Time{}, fmt.Errorf("NotBefore: %w", err)
	}
	_, err = asn1.Unmarshal(v.NotAfter.FullBytes, &notAfter)
	if err != nil {
		return time.Time{}, time.Time{}, fmt.Errorf("NotAfter: %w", err)
	}
	return notBefore, notAfter, nil
}

// checkValidityPeriod verifies that refTime falls within validity's notBefore/notAfter
// window. A nil refTime (reference time not established) skips the check.
func checkValidityPeriod(validity Validity, refTime *time.Time) error {
	if refTime == nil {
		return nil
	}

	notBefore, notAfter, err := validity.Parse()
	if err != nil {
		return fmt.Errorf("validity parse error: %w", err)
	}
	if refTime.Before(notBefore) {
		return fmt.Errorf("not yet valid (notBefore: %s, refTime: %s)", notBefore.UTC(), refTime.UTC())
	}
	if refTime.After(notAfter) {
		return fmt.Errorf("expired (notAfter: %s, refTime: %s)", notAfter.UTC(), refTime.UTC())
	}

	return nil
}

// Extension is a single X.509 certificate extension (RFC 5280 §4.1). ExtnValue holds the
// OCTET STRING whose content is the DER-encoded extension value.
type Extension struct {
	Raw       asn1.RawContent       `json:"raw"`
	ObjectId  asn1.ObjectIdentifier `json:"objectId"`
	Critical  asn1.Flag             `asn1:"optional,default:false" json:"critical"`
	ExtnValue asn1.RawValue         `json:"extnValue"`
}

// MarshalJSON encodes the extension OID in dotted notation, the critical flag and the raw
// DER extension value.
func (e Extension) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		ObjectId  string `json:"objectId,omitempty"`
		Critical  bool   `json:"critical,omitempty"`
		ExtnValue []byte `json:"extnValue,omitempty"`
	}{
		ObjectId:  e.ObjectId.String(),
		Critical:  bool(e.Critical),
		ExtnValue: e.ExtnValue.FullBytes,
	})
}

/*

Certificate  ::=  SEQUENCE  {
	tbsCertificate       TBSCertificate,
	signatureAlgorithm   AlgorithmIdentifier,
	signatureValue       BIT STRING  }

	TBSCertificate  ::=  SEQUENCE  {
        version         [0]  EXPLICIT Version DEFAULT v1,
        serialNumber         CertificateSerialNumber,
        signature            AlgorithmIdentifier,
        issuer               Name,
        validity             Validity,
        subject              Name,
        subjectPublicKeyInfo SubjectPublicKeyInfo,
        issuerUniqueID  [1]  IMPLICIT UniqueIdentifier OPTIONAL,
                             -- If present, version MUST be v2 or v3




Cooper, et al.              Standards Track                    [Page 16]

RFC 5280            PKIX Certificate and CRL Profile            May 2008


        subjectUniqueID [2]  IMPLICIT UniqueIdentifier OPTIONAL,
                             -- If present, version MUST be v2 or v3
        extensions      [3]  EXPLICIT Extensions OPTIONAL
                             -- If present, version MUST be v3
        }

		CertificateSerialNumber  ::=  INTEGER

		Validity ::= SEQUENCE {
			notBefore      Time,
			notAfter       Time }

	   Time ::= CHOICE {
			utcTime        UTCTime,
			generalTime    GeneralizedTime }

	   UniqueIdentifier  ::=  BIT STRING

	   SubjectPublicKeyInfo  ::=  SEQUENCE  {
			algorithm            AlgorithmIdentifier,
			subjectPublicKey     BIT STRING  }

	   Extensions  ::=  SEQUENCE SIZE (1..MAX) OF Extension

	   Extension  ::=  SEQUENCE  {
			extnID      OBJECT IDENTIFIER,
			critical    BOOLEAN DEFAULT FALSE,
			extnValue   OCTET STRING
						-- contains the DER encoding of an ASN.1 value
						-- corresponding to the extension type identified
						-- by extnID
			}
*/

// VerifyWithConfig verifies si against sd. It requires signed attributes, checks the
// content-type attribute and that the message digest matches sd's content, selects the
// signer's certificate from those embedded in sd, checks its extensions and validity
// period, verifies the signature with its public key, and then verifies that certificate
// against trustedCerts with Certificate.VerifyWithConfig. It returns the DER encodings of
// the signer certificate followed by its trusted issuer.
//
// An explicit ReferenceTime applies to the signer's certificate chain. Otherwise the
// signer's signing-time attribute supplies the reference time for this call. Validity
// checks are skipped if neither supplies a time.
func (si *SignerInfo) VerifyWithConfig(config *CMSConfig, sd *SignedData, trustedCerts CertPool) (certChain [][]byte, err error) {
	sdCerts, err := sd.embeddedCertificates()
	if err != nil {
		return nil, fmt.Errorf("[Verify] %w", err)
	}
	return si.verifyWithCertificates(config, sd, sdCerts, trustedCerts)
}

// verifyWithCertificates is VerifyWithConfig with sd's embedded certificates already parsed.
func (si *SignerInfo) verifyWithCertificates(config *CMSConfig, sd *SignedData, sdCerts *GenericCertPool, trustedCerts CertPool) (certChain [][]byte, err error) {
	var dataToHash []byte
	var digestAlg *AlgorithmIdentifier
	var signatureAlg *AlgorithmIdentifier
	var signature []byte

	/*
		- for each signer-info
			- determine the hash alg (siHashAlg)
			- determine the context type that is hashed (e.g. ldsSecurityObject for SOD)
			- get the data that is hashed
			- verify siHash matches the original data (content)
			- extract signing-time for cert validity checks
			- verify cert validity (NotBefore/NotAfter) against signing-time
			- cert(chain) validation of the signer-info signature
	*/

	dataToHash, digestAlg, signatureAlg, signature, err = si.prepareVerificationData(config, sd)
	if err != nil {
		return nil, fmt.Errorf("[Verify] prepareVerificationData error: %w", err)
	}

	signerConfig := *config
	if signerConfig.ReferenceTime == nil {
		signerConfig.ReferenceTime = si.resolveSigningTime()
	}

	var digest []byte
	digest, err = signerConfig.Hasher.CryptoHashByOid(digestAlg.Algorithm, dataToHash)
	if err != nil {
		return nil, fmt.Errorf("[Verify] CryptoHashByOid error: %w", err)
	}

	slog.Debug("Verify", "digestAlg", digestAlg.Algorithm.String(), "digest", utils.BytesToHex(digest))

	cert, err := si.selectCertificate(sdCerts)
	if err != nil {
		return nil, fmt.Errorf("[Verify] selectCertificate error: %w", err)
	}

	// The signer is a Document Signer for an EF.SOD or EF.CardSecurity, or a Master List
	// Signer for a CSCA master list, so errors name the signer cert rather than assume a DS.
	if err := validateSignerCertExtensions(cert, sd.Content.EContentType, signerConfig.RequireDocumentSigner); err != nil {
		return nil, fmt.Errorf("[Verify] signer cert %w", err)
	}

	// enforce signer cert validity period against reference time (ICAO 9303 Part 11 §5.1)
	if err := checkValidityPeriod(cert.TbsCertificate.Validity, signerConfig.ReferenceTime); err != nil {
		return nil, fmt.Errorf("[Verify] signer cert %w", err)
	}

	/*
	* Verify the SignedInfo signature (against the PublicKey in the Certificate)
	 */
	verifier, err := signatureAlg.signatureVerifier(config, digestAlg)
	if err != nil {
		return nil, fmt.Errorf("[Verify] signature algorithm: %w", err)
	}
	err = verifier.verify(cert.TbsCertificate.SubjectPublicKeyInfo.FullBytes, digest, signature)
	if err != nil {
		return nil, fmt.Errorf("[Verify] VerifySignature error: %w", err)
	}

	// record the 'initial' certificate
	certChain = append(certChain, bytes.Clone(cert.Raw))

	/*
	* verify the cert/chain
	* so far we've just verified the signedData and enveloped-data we haven't actually verified that the certificate is signed by someone we trust
	 */
	{
		tmpCertChain, err := cert.VerifyWithConfig(&signerConfig, trustedCerts)
		if err != nil {
			return nil, fmt.Errorf("[Verify] cert.Verify error: %w", err)
		}

		// record the certificate(s) used during verification
		certChain = append(certChain, tmpCertChain...)
	}

	return certChain, nil
}

// resolveSigningTime extracts and parses the signingTime authenticated attribute, for use
// as the reference time in certificate validity checks. Returns nil if the attribute
// is absent (debug logged) or malformed (warning logged).
func (si *SignerInfo) resolveSigningTime() *time.Time {
	aaSigningTime := si.AuthenticatedAttributes.ByOID(oid.OidSigningTime)
	if aaSigningTime == nil {
		slog.Debug("Verify - signingTime attribute absent, skipping validity check")
		return nil
	}

	var st time.Time
	if _, err := asn1.Unmarshal(aaSigningTime.Values.Bytes, &st); err != nil {
		slog.Warn("Verify - unable to parse signingTime, skipping validity check", "err", err)
		return nil
	}

	return &st
}

// validateSignerCertExtensions enforces the RFC 5280 and ICAO Doc 9303 Part 12 extension
// requirements on the certificate that signed a SignedData: no unrecognised critical
// extensions, keyUsage present with digitalSignature, and a well-formed extended key usage
// if present. Document Signer certificates must omit EKU. CSCA master-list signers
// must explicitly include the master-list signing purpose.
func validateSignerCertExtensions(cert *Certificate, contentType asn1.ObjectIdentifier, requireDocumentSigner bool) error {
	// reject a signer cert with unrecognized critical extensions (RFC 5280 4.2)
	if unrecognized := cert.TbsCertificate.Extensions.UnrecognizedCriticalExtensions(); len(unrecognized) > 0 {
		return fmt.Errorf("has unrecognized critical extension: %v", unrecognized[0].ObjectId)
	}

	// the signer cert must have keyUsage with digitalSignature (ICAO 9303 Part 12)
	ku, kuErr := cert.TbsCertificate.Extensions.KeyUsage()
	if kuErr != nil {
		return fmt.Errorf("KeyUsage parse error: %w", kuErr)
	}
	if ku == nil {
		return fmt.Errorf("missing keyUsage extension")
	}
	if !ku.HasBit(KeyUsageDigitalSignature) {
		return fmt.Errorf("missing digitalSignature keyUsage")
	}

	eku, ekuErr := cert.TbsCertificate.Extensions.ExtKeyUsage()
	if ekuErr != nil {
		return fmt.Errorf("ExtKeyUsage parse error: %w", ekuErr)
	}
	// ICAO Doc 9303 Part 12, Table 6 prohibits EKU on Document Signer certificates.
	if eku != nil && (requireDocumentSigner || oid.IsLdsSecurityObject(contentType) || contentType.Equal(oid.OidSecurityObject)) {
		return fmt.Errorf("extended key usage is prohibited for a Document Signer")
	}
	// ICAO Doc 9303 Part 12 §7.1.1.3 requires an explicit master-list signing purpose.
	if contentType.Equal(oid.OidCscaMasterList) && !eku.HasOID(oid.OidCscaMasterListSigningKey) {
		return fmt.Errorf("missing master-list signing extended key usage (%s)", oid.OidCscaMasterListSigningKey)
	}

	return nil
}

// Verify is VerifyWithConfig with NewDefaultCMSConfig.
func (si *SignerInfo) Verify(sd *SignedData, trustedCerts CertPool) (certChain [][]byte, err error) {
	return si.VerifyWithConfig(NewDefaultCMSConfig(), sd, trustedCerts)
}

// prepareVerificationData extracts and validates authenticated attributes
func (si *SignerInfo) prepareVerificationData(config *CMSConfig, sd *SignedData) (dataToHash []byte, digestAlg, signatureAlg *AlgorithmIdentifier, signature []byte, err error) {
	if len(si.AuthenticatedAttributes) < 1 {
		return nil, nil, nil, nil, fmt.Errorf("[prepareVerificationData] SignedInfo without AuthenticatedAttributes is NOT supported")
	}

	aaContentType := si.AuthenticatedAttributes.ByOID(oid.OidContentType)
	aaMessageDigest := si.AuthenticatedAttributes.ByOID(oid.OidMessageDigest)
	if aaContentType == nil || aaMessageDigest == nil {
		return nil, nil, nil, nil, fmt.Errorf("[prepareVerificationData] Expected Authenticated-Attribute(s) missing (Content-Type, Message-Digest)")
	}

	var aaContentTypeOID asn1.ObjectIdentifier
	aaContentTypeOID, err = asn1decodeOid(config, aaContentType.Values.Bytes)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("[prepareVerificationData] asn1decodeOid error: %w", err)
	}

	var aaMessageDigestHash []byte
	aaMessageDigestHash, err = asn1decodeBytes(config, aaMessageDigest.Values.Bytes)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("[prepareVerificationData] asn1decodeBytes error: %w", err)
	}

	slog.Debug("prepareVerificationData", "AA Content-Type", aaContentTypeOID.String())
	slog.Debug("prepareVerificationData", "AA Message-Digest", utils.BytesToHex(aaMessageDigestHash))

	// verify Content OID matches Authenticated-Attribute (Content Type)
	if !aaContentTypeOID.Equal(sd.Content.EContentType) {
		return nil, nil, nil, nil, fmt.Errorf("[prepareVerificationData] Content-Type-OID (%s) differs to Authenticated-Attribute (%s)", sd.Content.EContentType.String(), aaContentTypeOID.String())
	}

	var contentHash []byte
	contentHash, err = config.Hasher.CryptoHashByOid(si.DigestAlgorithm.Algorithm, sd.Content.EContent)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("[prepareVerificationData] CryptoHashByOid error: %w", err)
	}

	slog.Debug("prepareVerificationData", "ContentHash", utils.BytesToHex(contentHash))

	//	5.4.  Message Digest Calculation Process (RFC5652)
	if !bytes.Equal(contentHash, aaMessageDigestHash) {
		// invalid content hash
		slog.Debug("prepareVerificationData - invalid content hash", "contentHash", utils.BytesToHex(contentHash), "aaMessageDigestHash", utils.BytesToHex(aaMessageDigestHash))
		return nil, nil, nil, nil, fmt.Errorf("[prepareVerificationData] Invalid content hash (contentHash:%x, aaMessageDigestHash:%x)", contentHash, aaMessageDigestHash)
	}

	if err = si.verifyAlgorithmProtection(config); err != nil {
		return nil, nil, nil, nil, fmt.Errorf("[prepareVerificationData] %w", err)
	}

	dataToHash = si.AuthenticatedAttributes.SetOfAsnBytes()
	digestAlg = &si.DigestAlgorithm
	signatureAlg = &si.DigestEncryptionAlgorithm
	signature = si.EncryptedDigest

	return dataToHash, digestAlg, signatureAlg, signature, nil
}

// SignerCertificates returns the embedded certificate selected by each SignerInfo, in
// SignerInfo order, without verifying it. It lets callers show who claims to have signed the
// data even when verification fails, so the result must be treated as unverified.
func (sd *SignedData) SignerCertificates() ([]Certificate, error) {
	sdCerts, err := sd.embeddedCertificates()
	if err != nil {
		return nil, fmt.Errorf("[SignerCertificates] %w", err)
	}

	certs := make([]Certificate, 0, len(sd.SignerInfos))
	for i := range sd.SignerInfos {
		cert, err := sd.SignerInfos[i].selectCertificate(sdCerts)
		if err != nil {
			return nil, fmt.Errorf("[SignerCertificates] SignerInfo(idx:%d): %w", i, err)
		}
		certs = append(certs, *cert)
	}
	return certs, nil
}

// embeddedCertificates parses the certificates embedded in sd. Callers that go through
// several SignerInfos parse them once and share the pool, since parsing them for each
// SignerInfo makes a file with many SignerInfos and certificates cost time quadratic in
// its size.
func (sd *SignedData) embeddedCertificates() (*GenericCertPool, error) {
	sdCerts := &GenericCertPool{}
	if err := sdCerts.Add(sd.Certificates.Bytes); err != nil {
		return nil, fmt.Errorf("[embeddedCertificates] CertPool.Add error: %w", err)
	}
	return sdCerts, nil
}

// logEmbeddedCertificates lists the embedded certificates when no certificate matches a
// SignerIdentifier: it is the only way to tell from logs alone whether the signer's
// certificate is absent or present with a different issuer or serial number. Building each
// issuer name is costly, so it does nothing unless debug logging is enabled.
func logEmbeddedCertificates(sdCerts *GenericCertPool) {
	if !slog.Default().Enabled(context.Background(), slog.LevelDebug) {
		return
	}
	slog.Debug("selectCertificate - embedded certificates in SignedData", "cnt", sdCerts.Count())
	for i := range sdCerts.certificates {
		c := &sdCerts.certificates[i]
		issuer := "<unparsable>"
		if rdn, e := c.TbsCertificate.IssuerRDN(); e == nil {
			issuer = rdn.String()
		}
		slog.Debug("selectCertificate - embedded cert", "idx", i, "serial", c.TbsCertificate.SerialNumber, "issuer", issuer)
	}
}

// selectCertificate finds the signer's certificate among those embedded in the signed data
// by matching the SignerIdentifier (SID).
func (si *SignerInfo) selectCertificate(sdCerts *GenericCertPool) (*Certificate, error) {
	var tmpCerts []Certificate
	var err error

	switch {
	case si.Sid.Tag == 0 && si.Sid.Class == asn1.ClassContextSpecific:
		// SignerIdentifier: subjectKeyIdentifier [0] IMPLICIT
		tmpCerts = sdCerts.BySKI(si.Sid.Bytes)
	case si.Sid.Tag == asn1.TagSequence && si.Sid.Class == asn1.ClassUniversal:
		// SignerIdentifier: issuerAndSerialNumber SEQUENCE
		tmpCerts, err = sdCerts.ByIssuerAndSerial(si.Sid.FullBytes)
		if err != nil {
			return nil, fmt.Errorf("[selectCertificate] ByIssuerAndSerial error: %w", err)
		}
	default:
		return nil, fmt.Errorf("[selectCertificate] unsupported SignerIdentifier (tag:%d, class:%d)", si.Sid.Tag, si.Sid.Class)
	}

	if len(tmpCerts) != 1 {
		// Fallback: the SignerIdentifier did not select exactly one embedded
		// certificate. When the SOD embeds exactly one certificate we use it
		// regardless of the SID, matching the reference implementation (JMRTD,
		// which never selects by SID) and gmrtd's own pre-#353 behaviour. This
		// is safe: the DS-cert's public key must still verify the SignedData
		// signature, and the DS-cert must still chain to a trusted CSCA - both
		// enforced downstream in SignerInfo.VerifyWithConfig - so a wrong cert
		// cannot pass. It rescues passports (e.g. Ukraine) whose SID issuer is
		// encoded differently from the embedded DS-cert issuer.
		if sdCerts.Count() == 1 {
			slog.Warn("[selectCertificate] SignerIdentifier did not match; using the sole embedded certificate (JMRTD-style fallback)",
				"sid", utils.BytesToHex(si.Sid.FullBytes))
			return &sdCerts.certificates[0], nil
		}
		logEmbeddedCertificates(sdCerts)
		return nil, fmt.Errorf("[selectCertificate] Expected a single matching Cert from within the SignedData (got:%d) (sid:%x)", len(tmpCerts), si.Sid.FullBytes)
	}

	return &tmpCerts[0], nil
}

// VerifyWithConfig verifies every SignerInfo in sd with SignerInfo.VerifyWithConfig and
// returns their certificate chains concatenated. It fails if there are no SignerInfos or if
// any one fails to verify. Each signer uses its own signing time unless the caller
// supplies a ReferenceTime for all signers.
func (sd *SignedData) VerifyWithConfig(config *CMSConfig, trustedCerts CertPool) (certChain [][]byte, err error) {
	slog.Debug("SignedData.Verify")

	slog.Debug("Verify", "SignerInfo(cnt)", len(sd.SignerInfos))

	// check that we have some SignedInfos
	if len(sd.SignerInfos) < 1 {
		return nil, fmt.Errorf("[Verify] NO SignerInfos present")
	}

	sdCerts, err := sd.embeddedCertificates()
	if err != nil {
		return nil, fmt.Errorf("[Verify] %w", err)
	}

	// for-each signer-info
	for siIdx := range sd.SignerInfos {
		var tmpCertChain [][]byte

		tmpCertChain, err = sd.SignerInfos[siIdx].verifyWithCertificates(config, sd, sdCerts, trustedCerts)
		if err != nil {
			return nil, fmt.Errorf("[Verify] si.Verify(idx:%d) error: %w", siIdx, err)
		}

		certChain = append(certChain, tmpCertChain...)
	}

	return certChain, nil
}

// Verify is VerifyWithConfig with NewDefaultCMSConfig.
func (sd *SignedData) Verify(trustedCerts CertPool) (certChain [][]byte, err error) {
	return sd.VerifyWithConfig(NewDefaultCMSConfig(), trustedCerts)
}

// VerifyWithConfig verifies that the certificate was signed by a valid CA in 'trustedCerts'.
// Enforces basicConstraints, keyUsage, pathLen, and unrecognized critical extension checks per RFC 5280.
func (cert *Certificate) VerifyWithConfig(config *CMSConfig, trustedCerts CertPool) (certChain [][]byte, err error) {
	slog.Debug("CERT.Verify", "Cert(hex)", utils.BytesToHex(cert.Raw))

	// reject cert with unrecognized critical extensions (RFC 5280 4.2)
	if unrecognized := cert.TbsCertificate.Extensions.UnrecognizedCriticalExtensions(); len(unrecognized) > 0 {
		return certChain, fmt.Errorf("[Certificate.Verify] cert has unrecognized critical extension: %v", unrecognized[0].ObjectId)
	}

	// enforce cert validity period (ICAO 9303 Part 11 §5.1)
	if err := checkValidityPeriod(cert.TbsCertificate.Validity, config.ReferenceTime); err != nil {
		return certChain, fmt.Errorf("[Certificate.Verify] cert %w", err)
	}

	// get the parent certificate (authority) key identifier
	var aki *AuthorityKeyIdentifier
	aki, err = cert.TbsCertificate.Extensions.AuthorityKeyIdentifier()
	if err != nil {
		return certChain, fmt.Errorf("[Certificate.Verify] AuthorityKeyIdentifier error: %w", err)
	}
	if aki == nil {
		return certChain, fmt.Errorf("[Certificate.Verify] AKI missing from cert (%x)", cert.Raw)
	}

	// determine the digest-alg for the cert
	if cert.SignatureAlgorithm.Algorithm.Equal(oid.OidRsaSsaPss) || cert.TbsCertificate.Signature.Algorithm.Equal(oid.OidRsaSsaPss) {
		if !algorithmIdentifiersEqual(cert.SignatureAlgorithm, cert.TbsCertificate.Signature) {
			return nil, fmt.Errorf("[Certificate.Verify] RSA-PSS signature algorithm differs from TBSCertificate")
		}
	}
	verifier, err := cert.SignatureAlgorithm.signatureVerifier(config, nil)
	if err != nil {
		return certChain, fmt.Errorf("[Certificate.Verify] unable to determine digest-alg from signature-alg: %w", err)
	}

	// calculate the cert digest
	var certDigest []byte
	certDigest, err = config.Hasher.CryptoHashByOid(verifier.digestAlg, cert.TbsCertificate.Raw)
	if err != nil {
		return nil, fmt.Errorf("[Certificate.Verify] CryptoHashByOid error: %w", err)
	}

	// get any matching parent certificates
	// NB often >1 due to cross-signing in master-list
	parentCerts := trustedCerts.BySKI(aki.KeyIdentifier)

	slog.Debug("Certificate.Verify", "parentCerts(cnt)", len(parentCerts))

	// stop if no parent cert(s) found
	if len(parentCerts) < 1 {
		return certChain, fmt.Errorf("[Certificate.Verify] unable to locate parent certificate (SKI:%x)", aki.KeyIdentifier)
	}

	// test each parent cert until we find one that passes all checks
	for i := range parentCerts {
		if verifyParentCandidate(config, cert, &parentCerts[i], i, verifier, certDigest) != nil {
			continue
		}

		// record cert
		certChain = append(certChain, bytes.Clone(parentCerts[i].Raw))

		return certChain, nil
	}

	return certChain, fmt.Errorf("[Certificate.Verify] no valid CA parent found (matchCnt:%d,aki:%x)", len(parentCerts), aki.KeyIdentifier)
}

// verifyParentCandidate checks whether parent is an eligible CA (basicConstraints,
// pathLen, keyUsage, EKU), within its validity period, and the actual signer of cert.
// Rejection is logged at Warn when it indicates likely cert misconfiguration, or at
// Debug for benign non-matches (e.g. trying alternate candidates from cross-signing).
func verifyParentCandidate(config *CMSConfig, cert, parent *Certificate, idx int, verifier signatureVerifier, certDigest []byte) error {
	// reject parent with unrecognized critical extensions
	if unrecognized := parent.TbsCertificate.Extensions.UnrecognizedCriticalExtensions(); len(unrecognized) > 0 {
		slog.Warn("Certificate.Verify - skipping parent cert with unrecognized critical extension", "idx", idx, "oid", unrecognized[0].ObjectId)
		return fmt.Errorf("unrecognized critical extension: %v", unrecognized[0].ObjectId)
	}

	// parent must have basicConstraints CA:TRUE
	bc, bcErr := parent.TbsCertificate.Extensions.BasicConstraints()
	if bcErr != nil {
		slog.Warn("Certificate.Verify - skipping parent cert, BasicConstraints parse error", "idx", idx, "err", bcErr)
		return fmt.Errorf("BasicConstraints parse error: %w", bcErr)
	}
	if bc == nil || !bc.IsCA {
		slog.Warn("Certificate.Verify - skipping parent cert, not a CA", "idx", idx)
		return fmt.Errorf("not a CA")
	}

	// enforce pathLenConstraint: MaxPathLen >= 0 limits intermediate CAs below this CA.
	// intermediateDepth is 0 here (DS is directly issued by CSCA, no intermediates).
	const intermediateDepth = 0
	if bc.MaxPathLen >= 0 && intermediateDepth > bc.MaxPathLen {
		slog.Debug("Certificate.Verify - skipping parent cert, pathLen exceeded", "idx", idx, "maxPathLen", bc.MaxPathLen)
		return fmt.Errorf("pathLen exceeded (maxPathLen:%d)", bc.MaxPathLen)
	}

	// parent must have keyUsage with keyCertSign (ICAO 9303 Part 12)
	ku, kuErr := parent.TbsCertificate.Extensions.KeyUsage()
	if kuErr != nil {
		slog.Warn("Certificate.Verify - skipping parent cert, KeyUsage parse error", "idx", idx, "err", kuErr)
		return fmt.Errorf("KeyUsage parse error: %w", kuErr)
	}
	if ku == nil {
		slog.Warn("Certificate.Verify - skipping parent cert, missing keyUsage extension", "idx", idx)
		return fmt.Errorf("missing keyUsage extension")
	}
	if !ku.HasBit(KeyUsageKeyCertSign) {
		slog.Warn("Certificate.Verify - skipping parent cert, missing keyCertSign", "idx", idx)
		return fmt.Errorf("missing keyCertSign")
	}

	// if parent has critical EKU, it must include anyExtendedKeyUsage (RFC 5280 4.2.1.12)
	eku, ekuErr := parent.TbsCertificate.Extensions.ExtKeyUsage()
	if ekuErr != nil {
		slog.Warn("Certificate.Verify - skipping parent cert, ExtKeyUsage parse error", "idx", idx, "err", ekuErr)
		return fmt.Errorf("ExtKeyUsage parse error: %w", ekuErr)
	}
	if eku != nil && parent.TbsCertificate.Extensions.ExtKeyUsageIsCritical() && !eku.HasOID(oid.OidAnyExtendedKeyUsage) {
		slog.Warn("Certificate.Verify - skipping parent cert, critical EKU without anyExtendedKeyUsage", "idx", idx)
		return fmt.Errorf("critical EKU without anyExtendedKeyUsage")
	}

	// parent cert must be within validity period at reference time (ICAO 9303 Part 11 §5.1)
	if err := checkParentValidityPeriod(parent.TbsCertificate.Validity, config.ReferenceTime, idx); err != nil {
		return err
	}

	// verify the cryptographic signature
	if tmpErr := verifier.verify(parent.TbsCertificate.SubjectPublicKeyInfo.FullBytes, certDigest, cert.SignatureValue.Bytes); tmpErr != nil {
		slog.Debug("Certificate.Verify - skipping parent cert as it failed to verify the signature", "idx", idx)
		return fmt.Errorf("signature verification failed: %w", tmpErr)
	}

	return nil
}

// checkParentValidityPeriod verifies a parent cert's validity period against refTime,
// logging at Warn for a validity parse error (likely cert misconfiguration) and at
// Debug for a benign not-yet-valid/expired mismatch (e.g. trying other cross-signed candidates).
func checkParentValidityPeriod(validity Validity, refTime *time.Time, idx int) error {
	if refTime == nil {
		return nil
	}

	pNotBefore, pNotAfter, pVErr := validity.Parse()
	if pVErr != nil {
		slog.Warn("Certificate.Verify - skipping parent cert, Validity parse error", "idx", idx, "err", pVErr)
		return fmt.Errorf("Validity parse error: %w", pVErr)
	}
	if refTime.Before(pNotBefore) {
		slog.Debug("Certificate.Verify - skipping parent cert, not yet valid", "idx", idx, "notBefore", pNotBefore)
		return fmt.Errorf("not yet valid (notBefore: %s)", pNotBefore.UTC())
	}
	if refTime.After(pNotAfter) {
		slog.Debug("Certificate.Verify - skipping parent cert, expired", "idx", idx, "notAfter", pNotAfter)
		return fmt.Errorf("expired (notAfter: %s)", pNotAfter.UTC())
	}

	return nil
}

// Verify is VerifyWithConfig with NewDefaultCMSConfig. Because the default config has no
// reference time, validity periods are not checked.
func (cert *Certificate) Verify(trustedCerts CertPool) (certChain [][]byte, err error) {
	return cert.VerifyWithConfig(NewDefaultCMSConfig(), trustedCerts)
}

func asn1decodeOid(config *CMSConfig, data []byte) (asn1.ObjectIdentifier, error) {
	var out asn1.ObjectIdentifier

	err := config.Parser.ParseAsn1(data, false, &out)
	if err != nil {
		return nil, fmt.Errorf("[asn1decodeOid] ParseAsn1 error: %w", err)
	}

	return out, nil
}

func asn1decodeBytes(config *CMSConfig, data []byte) ([]byte, error) {
	var out []byte

	err := config.Parser.ParseAsn1(data, false, &out)
	if err != nil {
		return nil, fmt.Errorf("[asn1decodeBytes] ParseAsn1 error: %w", err)
	}

	return out, nil
}

// Asn1decodeSubjectPublicKeyInfo parses data as a DER SubjectPublicKeyInfo, returning an
// error if decoding fails or bytes remain after it. The key itself is not validated.
func Asn1decodeSubjectPublicKeyInfo(data []byte) (SubjectPublicKeyInfo, error) {
	var out SubjectPublicKeyInfo

	err := utils.ParseAsn1(data, false, &out)
	if err != nil {
		return SubjectPublicKeyInfo{}, fmt.Errorf("[Asn1decodeSubjectPublicKeyInfo] ParseAsn1 error: %w", err)
	}

	return out, nil
}

// EcNamedCurve pairs a named-curve OID with its elliptic curve, as returned by
// CurveLookup.GetNamedCurves.
type EcNamedCurve struct {
	oid   asn1.ObjectIdentifier
	curve *cryptoutils.Curve
}

// IsEC reports whether the key's algorithm is id-ecPublicKey.
func (subPubKeyInfo *SubjectPublicKeyInfo) IsEC() bool {
	// verify Algorithm OID
	var expOid asn1.ObjectIdentifier = oid.OidEcPublicKey
	if !subPubKeyInfo.Algorithm.Algorithm.Equal(expOid) {
		return false
	}

	return true
}

// CurveWithConfig resolves the elliptic curve of an EC key. Explicitly specified domain
// parameters are matched to a known curve by their prime p only (see
// ECSpecifiedDomain.StandardCurve); otherwise the parameters are read as a named-curve OID.
// It returns an error for non-EC keys and unsupported curves.
func (subPubKeyInfo *SubjectPublicKeyInfo) CurveWithConfig(config *CMSConfig) (curve *cryptoutils.Curve, err error) {
	/*
	* Note: We avoid using 'ParsePKIXPublicKey' as it follows PKIX standard and only allows names curves,
	*       but passports tend to use specified curves (i.e. curve parameters, even if corresponding to well-known curves)
	 */

	// verify this is an EC key
	if !subPubKeyInfo.IsEC() {
		return nil, fmt.Errorf("[EcCurve] Not an EC key")
	}

	var specDomain *ECSpecifiedDomain
	specDomain, err = ParseECSpecifiedDomain(&subPubKeyInfo.Algorithm)
	if err == nil {
		curve, err = specDomain.StandardCurve(config)
		if err != nil {
			return nil, fmt.Errorf("[EcCurve] EcCurve error: %w", err)
		}
	} else {
		/*
		* may be 'named curve'...
		 */
		var tmpOid asn1.ObjectIdentifier

		err = config.Parser.ParseAsn1(subPubKeyInfo.Algorithm.Parameters.FullBytes, false, &tmpOid)
		if err != nil {
			return nil, fmt.Errorf("[EcCurve] ParseAsn1 error: %w", err)
		}

		namedCurves := config.CurveLookup.GetNamedCurves()
		for i := range namedCurves {
			if namedCurves[i].oid.Equal(tmpOid) {
				// found
				curve = namedCurves[i].curve
				break
			}
		}

		if curve == nil {
			// unsupported named curve
			return nil, fmt.Errorf("[EcCurve] Unsupported EC Named Curve (OID:%s)", tmpOid.String())
		}
	}

	return curve, nil
}

// Curve is CurveWithConfig with NewDefaultCMSConfig.
func (subPubKeyInfo *SubjectPublicKeyInfo) Curve() (curve *cryptoutils.Curve, err error) {
	return subPubKeyInfo.CurveWithConfig(NewDefaultCMSConfig())
}

// EcCurveWithConfig is CurveWithConfig, with the curve as a curve of crypto/elliptic.
//
// Deprecated: use CurveWithConfig. The methods of an elliptic.Curve are deprecated.
func (subPubKeyInfo *SubjectPublicKeyInfo) EcCurveWithConfig(config *CMSConfig) (curve *elliptic.Curve, err error) {
	return ellipticCurve(subPubKeyInfo.CurveWithConfig(config))
}

// EcCurve is EcCurveWithConfig with NewDefaultCMSConfig.
//
// Deprecated: use Curve. The methods of an elliptic.Curve are deprecated.
func (subPubKeyInfo *SubjectPublicKeyInfo) EcCurve() (curve *elliptic.Curve, err error) {
	return ellipticCurve(subPubKeyInfo.Curve())
}

func ellipticCurve(curve *cryptoutils.Curve, err error) (*elliptic.Curve, error) {
	if err != nil {
		return nil, err
	}
	out := curve.Elliptic()
	return &out, nil
}

// EcPubKeyOnCurve extracts and decodes the EC public key from the SubjectPublicKeyInfo
// using the caller-provided elliptic curve.
//
// This function does NOT derive the curve from the key itself. Instead, it assumes the
// provided curve is correct and attempts to decode the public key bytes (in X9.62
// uncompressed format) against that curve.
//
// Callers MUST ensure that the supplied curve matches the expected domain parameters
// for the key. Providing an incorrect curve may result in decoding failure or,
// worse, successful decoding of a point that happens to lie on the wrong curve.
//
// Returns an error if:
//   - the SubjectPublicKeyInfo does not represent an EC key
//   - the public key bytes cannot be decoded into a point on the given curve
func (subPubKeyInfo *SubjectPublicKeyInfo) EcPubKeyOnCurve(curve *cryptoutils.Curve) (pubKey *cryptoutils.EcPoint, err error) {
	// verify this is an EC key
	if !subPubKeyInfo.IsEC() {
		return nil, fmt.Errorf("[EcPubKeyOnCurve] Not an EC key")
	}

	pubKey, err = curve.DecodePoint(subPubKeyInfo.SubjectPublicKey.Bytes)
	if err != nil {
		return nil, fmt.Errorf("[EcPubKeyOnCurve] %w", err)
	}

	return pubKey, nil
}

// EcPubKeyForCurve is EcPubKeyOnCurve for a curve of crypto/elliptic.
//
// Deprecated: use EcPubKeyOnCurve. The methods of an elliptic.Curve are deprecated.
func (subPubKeyInfo *SubjectPublicKeyInfo) EcPubKeyForCurve(curve elliptic.Curve) (pubKey *cryptoutils.EcPoint, err error) {
	// verify this is an EC key
	if !subPubKeyInfo.IsEC() {
		return nil, fmt.Errorf("[EcPubKeyForCurve] Not an EC key")
	}

	// get the chip's public key
	var chipPubKeyBytes []byte = subPubKeyInfo.SubjectPublicKey.Bytes
	pubKey, err = cryptoutils.DecodeX962EcPoint(curve, chipPubKeyBytes)
	if err != nil {
		return nil, fmt.Errorf("[EcPubKeyForCurve] %w", err)
	}

	return pubKey, nil
}

// EcPubKeyWithConfig resolves the elliptic curve and decodes the EC public key
// from the SubjectPublicKeyInfo.
//
// The function first determines the curve from the key metadata (via CurveWithConfig)
// and attempts to decode the public key using that curve. If decoding fails,
// it may optionally attempt a fallback by trying a set of alternative curves.
//
// The set of alternative curves is controlled by the caller (e.g. via
// getAlternativeCurvesFn). Callers can disable fallback entirely, restrict the
// allowed curves, or enforce strict matching with the advertised curve.
//
// Returns:
//   - curve: pointer to the resolved elliptic curve used for decoding
//   - pubKey: decoded EC point
//   - error: if the key is not EC, the curve cannot be determined, or no valid
//     curve can successfully decode the public key
//
// Behavior:
//   - Validates that the SubjectPublicKeyInfo represents an EC key
//   - Uses the advertised curve first
//   - Optionally falls back to caller-defined alternative curves if decoding fails
//
// Security note:
// Curve fallback may allow successful decoding under a curve different from the
// one advertised in the key metadata. This can indicate malformed, non-compliant,
// or malicious inputs. Callers SHOULD carefully configure or disable fallback
// depending on their trust model. In high-assurance contexts, strict enforcement
// of the advertised curve is typically preferred.
func (subPubKeyInfo *SubjectPublicKeyInfo) EcPubKeyWithConfig(config *CMSConfig, allowCurveFallback bool) (curve *cryptoutils.Curve, pubKey *cryptoutils.EcPoint, err error) {
	// verify this is an EC key
	if !subPubKeyInfo.IsEC() {
		return nil, nil, fmt.Errorf("[EcCurveAndPubKey] Not an EC key")
	}

	curve, err = subPubKeyInfo.CurveWithConfig(config)
	if err != nil {
		return nil, nil, fmt.Errorf("[EcCurveAndPubKey] EcCurve error: %w", err)
	}

	pubKey, err = subPubKeyInfo.EcPubKeyOnCurve(curve)
	if err != nil {
		if !allowCurveFallback {
			return nil, nil, fmt.Errorf("[EcCurveAndPubKey] EcPubKeyForCurve error: %w", err)
		} else {
			// log warning AND reset error, as we'll be attempting alternative curves
			slog.Warn("[EcCurveAndPubKey] unable to get PublicKey for Curve, possible Curve mismatch, trying alternative curves", "origCurve", curve.Name(), "subjectPublicKey", utils.BytesToHex(subPubKeyInfo.SubjectPublicKey.Bytes))
			err = nil
		}
	} else {
		// finish if no error
		return curve, pubKey, nil
	}

	// try to find an alternative curve, as the advertised curve was not valid for the public-key
	{
		slog.Debug("[EcCurveAndPubKey] evaluating alternative curves...")

		for _, altCurve := range getAlternativeCurvesFn(curve) {
			slog.Debug("[EcCurveAndPubKey] trying alternative curve", "curve", altCurve.Name())

			pubKey, err := subPubKeyInfo.EcPubKeyOnCurve(altCurve)
			if err != nil {
				slog.Debug("[EcCurveAndPubKey] alternative curve not valid for public-key", "altCurve", altCurve.Name())
			}

			if pubKey != nil {
				slog.Warn("[EcCurveAndPubKey] valid alternative curve found", "origCurve", curve.Name(), "altCurve", altCurve.Name(), "subjectPublicKey", utils.BytesToHex(subPubKeyInfo.SubjectPublicKey.Bytes))
				return altCurve, pubKey, nil
			}
		}
	}

	return nil, nil, fmt.Errorf("[EcCurveAndPubKey] Unable to get PublicKey")
}

// EcPubKey is EcPubKeyWithConfig with NewDefaultCMSConfig.
func (subPubKeyInfo *SubjectPublicKeyInfo) EcPubKey(allowCurveFallback bool) (curve *cryptoutils.Curve, pubKey *cryptoutils.EcPoint, err error) {
	return subPubKeyInfo.EcPubKeyWithConfig(NewDefaultCMSConfig(), allowCurveFallback)
}

// EcCurveAndPubKeyWithConfig is EcPubKeyWithConfig, with the curve as a curve of
// crypto/elliptic.
//
// Deprecated: use EcPubKeyWithConfig. The methods of an elliptic.Curve are deprecated.
func (subPubKeyInfo *SubjectPublicKeyInfo) EcCurveAndPubKeyWithConfig(config *CMSConfig, allowCurveFallback bool) (curve *elliptic.Curve, pubKey *cryptoutils.EcPoint, err error) {
	resolved, pubKey, err := subPubKeyInfo.EcPubKeyWithConfig(config, allowCurveFallback)
	if err != nil {
		return nil, nil, err
	}
	out := resolved.Elliptic()
	return &out, pubKey, nil
}

// EcCurveAndPubKey is EcCurveAndPubKeyWithConfig with NewDefaultCMSConfig.
//
// Deprecated: use EcPubKey. The methods of an elliptic.Curve are deprecated.
func (subPubKeyInfo *SubjectPublicKeyInfo) EcCurveAndPubKey(allowCurveFallback bool) (curve *elliptic.Curve, pubKey *cryptoutils.EcPoint, err error) {
	return subPubKeyInfo.EcCurveAndPubKeyWithConfig(NewDefaultCMSConfig(), allowCurveFallback)
}

// IsRSA reports whether the key's algorithm is rsaEncryption.
func (subPubKeyInfo *SubjectPublicKeyInfo) IsRSA() bool {
	// verify Algorithm OID
	var expOid asn1.ObjectIdentifier = oid.OidRsaEncryption
	if !subPubKeyInfo.Algorithm.Algorithm.Equal(expOid) {
		return false
	}

	return true
}

// maxRsaModulusBits bounds the RSA keys accepted from untrusted certificates and DG15: the
// cost of using a key grows with its size, and keys are used before their certificate chain
// is checked. It is OpenSSL's limit (OPENSSL_RSA_MAX_MODULUS_BITS); the largest CSCA key in
// the 2026 ICAO and German master lists is 6144 bits.
const maxRsaModulusBits = 16384

// maxRsaPublicExponent is crypto/rsa's limit. Enforcing it when decoding means Active
// Authentication, which uses raw RSA rather than crypto/rsa, accepts the same keys as CMS
// verification, on 32- and 64-bit platforms alike.
const maxRsaPublicExponent = 1<<31 - 1

// RsaPubKey decodes the RSA public key, returning an error if the key is not RSA, cannot be
// decoded, or has a non-positive modulus or an exponent that is even or not greater than 1.
// It also rejects a modulus over 16384 bits and an exponent over 2^31-1.
func (subPubKeyInfo *SubjectPublicKeyInfo) RsaPubKey() (*cryptoutils.RsaPublicKey, error) {
	var err error
	var out cryptoutils.RsaPublicKey

	// verify this is an RSA key
	if !subPubKeyInfo.IsRSA() {
		return nil, fmt.Errorf("[RsaPubKey] Not an RSA key")
	}

	err = utils.ParseAsn1(subPubKeyInfo.SubjectPublicKey.Bytes, false, &out)
	if err != nil {
		return nil, fmt.Errorf("[RsaPubKey] ParseAsn1 error: %w", err)
	}

	err = validateRsaPublicKey(out)
	if err != nil {
		return nil, fmt.Errorf("[RsaPubKey] validateRSAPublicKey error: %w", err)
	}

	return &out, nil
}

func validateRsaPublicKey(pubKey cryptoutils.RsaPublicKey) error {
	if pubKey.N == nil || pubKey.N.Sign() <= 0 {
		return fmt.Errorf("[validateRSAPublicKey] invalid modulus N")
	}

	if bits := pubKey.N.BitLen(); bits > maxRsaModulusBits {
		return fmt.Errorf("[validateRSAPublicKey] modulus too large (%d bits, maximum %d)", bits, maxRsaModulusBits)
	}

	if pubKey.E <= 1 {
		return fmt.Errorf("[validateRSAPublicKey] invalid exponent E")
	}

	if pubKey.E > maxRsaPublicExponent {
		return fmt.Errorf("[validateRSAPublicKey] exponent too large (maximum %d)", maxRsaPublicExponent)
	}

	if pubKey.E%2 == 0 { // even check
		return fmt.Errorf("[validateRSAPublicKey] exponent must be odd")
	}

	return nil
}

// ECSpecifiedDomain holds explicitly specified EC domain parameters (the SpecifiedECDomain
// form of id-ecPublicKey parameters), which passports often use instead of a named-curve
// OID. Only prime fields are accepted by ParseECSpecifiedDomain.
type ECSpecifiedDomain struct {
	Raw      asn1.RawContent       `json:"raw"`
	Version  int                   `json:"version"`
	FieldId  cryptoutils.ECField   `json:"fieldId"`
	Curve    cryptoutils.ECCurve   `json:"curve"`
	Base     []byte                `json:"base"`
	Order    *big.Int              `json:"order"`
	Cofactor *big.Int              `json:"cofactor"`
	Hash     asn1.ObjectIdentifier `asn1:"optional" json:"hash"`
}

// parse ecPublicKey ASN1 object (aka EC Specified Domain)
func ParseECSpecifiedDomain(algIdentifier *AlgorithmIdentifier) (out *ECSpecifiedDomain, err error) {
	slog.Debug("ParseECSpecifiedDomain", "Algorithm Identifier", algIdentifier)

	if !algIdentifier.Algorithm.Equal(oid.OidEcPublicKey) {
		return nil, fmt.Errorf("(ParseECSpecifiedDomain) expected ecPublicKey OID (exp:%s, act:%s)", oid.OidEcPublicKey.String(), algIdentifier.Algorithm.String())
	}

	out = new(ECSpecifiedDomain)

	slog.Debug("ParseECSpecifiedDomain", "Parameters(bytes)", utils.BytesToHex(algIdentifier.Parameters.FullBytes))

	err = utils.ParseAsn1(algIdentifier.Parameters.FullBytes, true, out) // NB may have extra field after
	if err != nil {
		return nil, fmt.Errorf("(ParseECSpecifiedDomain) ASN1 parsing error: %w", err)
	}

	if !out.FieldId.FieldType.Equal(oid.OidPrimeField) {
		return nil, fmt.Errorf("(ParseECSpecifiedDomain) PrimeField OID expected")
	}

	slog.Debug("ParseECSpecifiedDomain",
		"Version", out.Version,
		"FieldId.FieldType", out.FieldId.FieldType.String(),
		"FieldId.Parameters", utils.BytesToHex(out.FieldId.Parameters.Bytes),
		"Curve.A", utils.BytesToHex(out.Curve.A),
		"Curve.B", utils.BytesToHex(out.Curve.B),
		"Curve.Seed", utils.BytesToHex(out.Curve.Seed.Bytes),
		"Base", utils.BytesToHex(out.Base),
		"Order", utils.BytesToHex(out.Order.Bytes()),
		"Cofactor", utils.BytesToHex(out.Cofactor.Bytes()),
	)

	return out, nil
}

// StandardCurve returns the supported curve over the prime field of these domain parameters,
// which are matched by their prime p only.
//
// Technically we should support 'total' cryptographic agility and allow the MRTD to
// dictate any DH/ECDH parameters of its choosing. However, it's more likely that MRTDs
// are referencing well-known parameters instead of using random (and potentially unsafe)
// settings, so we intentionally support a limited subset and will evaluate this over time.
//
// e.g. if OID = id-ecPublicKey
//
//	then get the curve (as here)
//	and then get/set the public key
//
// SubjectPublicKeyInfo is specified in x509, but basically
//
//	algorithmIdentifier (OID=id-ecPublicKey, params=specifiedDomain)
//	params? public key
//
//	SubjectPublicKeyInfo  ::=  SEQUENCE  {
//	   algorithm            AlgorithmIdentifier,
//	   subjectPublicKey     BIT STRING  }
func (specDomain ECSpecifiedDomain) StandardCurve(config *CMSConfig) (*cryptoutils.Curve, error) {
	slog.Debug("EcCurve", "Params", utils.BytesToHex(specDomain.FieldId.Parameters.Bytes))

	// NB sometimes there can be leading zero
	specDomainPBytes := utils.TrimLeadingZeroBytes(specDomain.FieldId.Parameters.Bytes)

	// look for matching 'standard' curve
	// NB we currently expect the use of standard curve, we may need to support custom curves in the future (but hopefully not)
	lookupCurves := config.CurveLookup.GetLookupCurves()
	for i := 0; i < len(lookupCurves); i++ {
		curve := cryptoutils.CurveFromElliptic(lookupCurves[i])

		// match using the 'prime field' (P)
		if curve != nil && slices.Equal(curve.Prime().Bytes(), specDomainPBytes) {
			slog.Debug("EcCurve", "curveIdx", i, "specDomain", specDomain)
			return curve, nil
		}
	}

	return nil, fmt.Errorf("(ECSpecifiedDomain.EcCurve) unsupported CA EC (Params:%x) (Raw:%x)", specDomain.FieldId.Parameters.Bytes, specDomain.Raw)
}

// EcCurve is StandardCurve, with the curve as a curve of crypto/elliptic.
//
// Deprecated: use StandardCurve. The methods of an elliptic.Curve are deprecated.
func (specDomain ECSpecifiedDomain) EcCurve(config *CMSConfig) (*elliptic.Curve, error) {
	return ellipticCurve(specDomain.StandardCurve(config))
}

/*
RFC 3447        PKCS #1: RSA Cryptography Specifications   February 2003

RSASSA-PSS-params ::= SEQUENCE {
          hashAlgorithm      [0] HashAlgorithm    DEFAULT sha1,
          maskGenAlgorithm   [1] MaskGenAlgorithm DEFAULT mgf1SHA1,
          saltLength         [2] INTEGER          DEFAULT 20,
          trailerField       [3] TrailerField     DEFAULT trailerFieldBC
      }
*/

// RsaSsaPssParams contains the optional encoded fields of RSASSA-PSS-params (RFC 4055).
type RsaSsaPssParams struct {
	HashAlgorithm    AlgorithmIdentifier `asn1:"explicit,optional,tag:0" json:"hashAlgorithm"`
	MaskGenAlgorithm AlgorithmIdentifier `asn1:"explicit,optional,tag:1" json:"maskGenAlgorithm"`
	SaltLength       *big.Int            `asn1:"explicit,optional,tag:2" json:"saltLength"`
	TrailerField     *big.Int            `asn1:"explicit,optional,tag:3" json:"trailerField"`
}

// determines the digest algorithm from the provided signature algorithm
// e.g. OidSha512WithRSAEncryption -> OidHashAlgorithmSHA512
func (signature AlgorithmIdentifier) DetermineDigestAlgFromSigAlgWithConfig(config *CMSConfig) (*asn1.ObjectIdentifier, error) {
	verifier, err := signature.signatureVerifier(config, nil)
	if err != nil {
		return nil, err
	}
	return &verifier.digestAlg, nil
}

// DetermineDigestAlgFromSigAlg is DetermineDigestAlgFromSigAlgWithConfig with
// NewDefaultCMSConfig.
func (signature AlgorithmIdentifier) DetermineDigestAlgFromSigAlg() (*asn1.ObjectIdentifier, error) {
	return signature.DetermineDigestAlgFromSigAlgWithConfig(NewDefaultCMSConfig())
}
