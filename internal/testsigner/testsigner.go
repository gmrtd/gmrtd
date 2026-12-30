// Package testsigner issues document signer certificates from a throwaway CSCA and signs
// EF.SOD and EF.CardSecurity content with them, for tests that need a signer real samples
// don't provide, such as one with a weak key. It is internal and only imported by test files.
package testsigner

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"

	"github.com/gmrtd/gmrtd/cms"
	"github.com/gmrtd/gmrtd/document"
	"github.com/gmrtd/gmrtd/oid"
	"github.com/gmrtd/gmrtd/tlv"
)

// Options describes the certificates to issue.
type Options struct {
	Issuer    []byte // DER name of the CSCA
	Serial    *big.Int
	PublicKey *rsa.PublicKey
}

// Signer is a document signer and the CSCA that issued it, both DER-encoded.
type Signer struct {
	Cert, CSCA []byte
}

// Name returns a DER-encoded issuer name.
func Name(t testing.TB, country, commonName string) []byte {
	t.Helper()
	return marshal(t, pkix.Name{Country: []string{country}, CommonName: commonName}.ToRDNSequence())
}

// Issue issues a document signer certificate. It does not need the private key.
func Issue(t testing.TB, opts Options) *Signer {
	t.Helper()

	cscaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csca := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		RawSubject:            opts.Issuer,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SubjectKeyId:          []byte{1, 2, 3, 4},
	}
	cscaDer, err := x509.CreateCertificate(rand.Reader, csca, csca, cscaKey.Public(), cscaKey)
	if err != nil {
		t.Fatal(err)
	}
	signer := &x509.Certificate{
		SerialNumber: opts.Serial,
		Subject:      pkix.Name{CommonName: "Test Document Signer"},
		NotBefore:    csca.NotBefore,
		NotAfter:     csca.NotAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, signer, csca, opts.PublicKey, cscaKey)
	if err != nil {
		t.Fatal(err)
	}
	return &Signer{Cert: der, CSCA: cscaDer}
}

// StrongKey returns a properly generated RSA key.
func StrongKey(t testing.TB) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// ClosePrimesKey returns an RSA key whose second prime is the next one after the first.
func ClosePrimesKey(t testing.TB) *rsa.PrivateKey {
	t.Helper()

	const e = 65537
	one := big.NewInt(1)
	for {
		p, err := rand.Prime(rand.Reader, 512)
		if err != nil {
			t.Fatal(err)
		}
		q := new(big.Int).Add(p, big.NewInt(2))
		for !q.ProbablyPrime(20) {
			q.Add(q, big.NewInt(2))
		}
		phi := new(big.Int).Mul(new(big.Int).Sub(p, one), new(big.Int).Sub(q, one))
		d := new(big.Int).ModInverse(big.NewInt(e), phi)
		if d == nil {
			continue
		}
		return &rsa.PrivateKey{
			PublicKey: rsa.PublicKey{N: new(big.Int).Mul(p, q), E: e},
			D:         d,
			Primes:    []*big.Int{p, q},
		}
	}
}

// SOD returns an EF.SOD file signed with key, holding the SHA-256 hashes of dgs.
func (signer *Signer) SOD(t testing.TB, key *rsa.PrivateKey, dgs map[int][]byte) []byte {
	t.Helper()

	type hash struct {
		Number int
		Value  []byte
	}
	hashes := []hash{}
	for number := 1; number <= 16; number++ {
		if dg, ok := dgs[number]; ok {
			digest := sha256.Sum256(dg)
			hashes = append(hashes, hash{number, digest[:]})
		}
	}
	content := marshal(t, struct {
		Version   int
		Algorithm pkix.AlgorithmIdentifier
		Hashes    []hash
	}{0, pkix.AlgorithmIdentifier{Algorithm: oid.OidHashAlgorithmSHA256}, hashes})

	return tlv.NewTlvSimpleNode(document.SODTag, signer.signedData(t, key, oid.OidLdsSecurityObject, content)).Encode()
}

// CardSecurity returns an EF.CardSecurity signed with key. Its content is not SecurityInfos,
// which Passive Authentication does not look at.
func (signer *Signer) CardSecurity(t testing.TB, key *rsa.PrivateKey) *document.CardSecurity {
	t.Helper()
	sd, err := cms.ParseSignedData(signer.signedData(t, key, oid.OidSecurityObject, []byte{0x31, 0x00}))
	if err != nil {
		t.Fatal(err)
	}
	return &document.CardSecurity{SD: sd}
}

type attribute struct {
	Type   asn1.ObjectIdentifier
	Values []asn1.RawValue `asn1:"set"`
}

func (signer *Signer) signedData(t testing.TB, key *rsa.PrivateKey, contentType asn1.ObjectIdentifier, content []byte) []byte {
	t.Helper()

	cert, err := x509.ParseCertificate(signer.Cert)
	if err != nil {
		t.Fatal(err)
	}

	digest := sha256.Sum256(content)
	attrs := []attribute{
		{oid.OidContentType, []asn1.RawValue{{FullBytes: marshal(t, contentType)}}},
		{oid.OidMessageDigest, []asn1.RawValue{{FullBytes: marshal(t, digest[:])}}},
	}
	attrsDer, err := asn1.MarshalWithParams(attrs, "set")
	if err != nil {
		t.Fatal(err)
	}

	type issuerAndSerial struct {
		Issuer asn1.RawValue
		Serial *big.Int
	}
	type signerInfo struct {
		Version      int
		Sid          issuerAndSerial
		Digest       pkix.AlgorithmIdentifier
		SignedAttrs  []attribute `asn1:"set,tag:0"`
		SignatureAlg pkix.AlgorithmIdentifier
		Signature    []byte
	}
	type encapContent struct {
		Type    asn1.ObjectIdentifier
		Content []byte `asn1:"explicit,tag:0"`
	}
	type signedData struct {
		Version      int
		Digests      []pkix.AlgorithmIdentifier `asn1:"set"`
		Content      encapContent
		Certificates []asn1.RawValue `asn1:"set,tag:0"`
		SignerInfos  []signerInfo    `asn1:"set"`
	}

	sha := pkix.AlgorithmIdentifier{Algorithm: oid.OidHashAlgorithmSHA256}
	return marshal(t, struct {
		Type    asn1.ObjectIdentifier
		Content signedData `asn1:"explicit,tag:0"`
	}{oid.OidSignedData, signedData{
		Version:      3,
		Digests:      []pkix.AlgorithmIdentifier{sha},
		Content:      encapContent{contentType, content},
		Certificates: []asn1.RawValue{{FullBytes: signer.Cert}},
		SignerInfos: []signerInfo{{
			Version:      1,
			Sid:          issuerAndSerial{asn1.RawValue{FullBytes: cert.RawIssuer}, cert.SerialNumber},
			Digest:       sha,
			SignedAttrs:  attrs,
			SignatureAlg: pkix.AlgorithmIdentifier{Algorithm: oid.OidRsaEncryption, Parameters: asn1.NullRawValue},
			Signature:    sign(t, key, attrsDer),
		}},
	}})
}

// sign makes a PKCS #1 v1.5 signature. crypto/rsa refuses to sign with close primes.
func sign(t testing.TB, key *rsa.PrivateKey, message []byte) []byte {
	t.Helper()
	digest := sha256.Sum256(message)
	digestInfo := marshal(t, struct {
		Algorithm pkix.AlgorithmIdentifier
		Digest    []byte
	}{pkix.AlgorithmIdentifier{Algorithm: oid.OidHashAlgorithmSHA256, Parameters: asn1.NullRawValue}, digest[:]})

	block := bytes.Repeat([]byte{0xFF}, key.Size())
	block[0], block[1] = 0x00, 0x01
	block[len(block)-len(digestInfo)-1] = 0x00
	copy(block[len(block)-len(digestInfo):], digestInfo)
	return new(big.Int).Exp(new(big.Int).SetBytes(block), key.D, key.N).FillBytes(block)
}

func marshal(t testing.TB, value any) []byte {
	t.Helper()
	der, err := asn1.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return der
}
