// Package activeauth implements the 'Active Authentication' mechanism for verifying the authenticity of the Contactless IC.
package activeauth

import (
	"bytes"
	"crypto"
	"encoding/asn1"
	"fmt"
	"log/slog"
	"math/big"
	"slices"
	"strings"

	cms "github.com/gmrtd/gmrtd/cms"
	"github.com/gmrtd/gmrtd/cryptoutils"
	"github.com/gmrtd/gmrtd/document"
	"github.com/gmrtd/gmrtd/iso7816"
	"github.com/gmrtd/gmrtd/oid"
	"github.com/gmrtd/gmrtd/utils"
)

// TODO - verify-signature has similar code for parsing ECDSA signature... should unify
//			- parseEcdsaSignaturePlain / parseEcdsaSignatureDER... with similar code in CMS

// ecdsaSignature represents an ASN.1/DER encoded ECDSA signature
type EcdsaSignature struct {
	R, S *big.Int
}

func (sig EcdsaSignature) isWellFormed() bool {
	if sig.R == nil || sig.R.Sign() <= 0 || sig.S == nil || sig.S.Sign() <= 0 {
		return false
	}
	return true
}

// parseEcdsaSignaturePlain parses an ECDSA signature in plain r||s format
// (TR-03110 "ecdsa-plain" style, used by ICAO 9303 passports)
func parseEcdsaSignaturePlain(sigBytes []byte) (sig *EcdsaSignature, err error) {
	if len(sigBytes) == 0 {
		return nil, fmt.Errorf("empty signature")
	}

	if len(sigBytes)%2 != 0 {
		return nil, fmt.Errorf("plain signature must have even length, got %d", len(sigBytes))
	}

	half := len(sigBytes) / 2
	sig = &EcdsaSignature{}
	sig.R = new(big.Int).SetBytes(sigBytes[:half])
	sig.S = new(big.Int).SetBytes(sigBytes[half:])

	if !sig.isWellFormed() {
		return nil, fmt.Errorf("[parseEcdsaSignaturePlain] EcdsaSignature.isWellFormed failed")
	}

	return sig, nil
}

// parseEcdsaSignatureDER parses an ECDSA signature in ASN.1/DER format
// (X9.62 standard, used by some national ID cards like Portuguese Cartão de Cidadão)
func parseEcdsaSignatureDER(sigBytes []byte) (sig *EcdsaSignature, err error) {
	if len(sigBytes) == 0 {
		return nil, fmt.Errorf("empty signature")
	}

	sig = &EcdsaSignature{}
	rest, err := asn1.Unmarshal(sigBytes, sig)
	if err != nil {
		return nil, fmt.Errorf("failed to parse DER-encoded ECDSA signature: %w", err)
	}
	if len(rest) > 0 {
		slog.Debug("parseEcdsaSignatureDER", "trailing_bytes", len(rest))
	}

	if !sig.isWellFormed() {
		return nil, fmt.Errorf("[parseEcdsaSignatureDER] EcdsaSignature.isWellFormed failed")
	}

	return sig, nil
}

// ActiveAuth runs Active Authentication against a chip over an NFC session, using the AA
// public key from the document's DG15. Create one with NewActiveAuth.
type ActiveAuth struct {
	randomBytesFn cryptoutils.RandomBytesFn
	nfcSession    **iso7816.NfcSession
	document      **document.Document
	challenge     []byte // optional caller-supplied RND.IFD
}

// NewActiveAuth returns an ActiveAuth for the given NFC session and document. It sends
// nothing to the chip; call DoActiveAuth to run the protocol.
func NewActiveAuth(nfc *iso7816.NfcSession, doc *document.Document) *ActiveAuth {
	var activeAuth ActiveAuth
	activeAuth.randomBytesFn = cryptoutils.RandomBytes
	activeAuth.nfcSession = &nfc
	activeAuth.document = &doc
	return &activeAuth
}

func decodeF(f []byte) (m1 []byte, d []byte, hashAlg crypto.Hash, err error) {
	var tmpF []byte = bytes.Clone(f)

	slog.Debug("decodeF", "f", utils.BytesToHex(f))

	if len(tmpF) < 4 {
		return nil, nil, 0, fmt.Errorf("(decodeF) must have at least 4 bytes")
	}

	// should start with 0x6A
	if tmpF[0] != 0x6A {
		return nil, nil, 0, fmt.Errorf("(decodeF) must start with 0x6A")
	}
	tmpF = tmpF[1:]

	// detect hash from trailer
	{
		var trailerLen int

		switch tmpF[len(tmpF)-1] {
		case 0xBC:
			// SHA-1
			hashAlg = crypto.SHA1
			trailerLen = 1
		case 0xCC:
			// trailer is 2 bytes (i.e. xxCC)
			switch tmpF[len(tmpF)-2] {
			case 0x38:
				hashAlg = crypto.SHA224
			case 0x34:
				hashAlg = crypto.SHA256
			case 0x36:
				hashAlg = crypto.SHA384
			case 0x35:
				hashAlg = crypto.SHA512
			default:
				return nil, nil, 0, fmt.Errorf("(decodeF) unknown hashAlg for 2-byte trailer (%x,CC)", tmpF[len(tmpF)-2])
			}
			trailerLen = 2
		default:
			return nil, nil, 0, fmt.Errorf("(decodeF) unable to determine hash alg from trailer byte (lastByte:%x)", tmpF[len(tmpF)-1])
		}

		// remove the trailer byte(s)
		tmpF = tmpF[:len(tmpF)-trailerLen]
	}

	var digestSize int = cryptoutils.CryptoHashDigestSize(hashAlg)

	// verify we have enough bytes remaining for the digest
	if len(tmpF) < digestSize {
		return nil, nil, 0, fmt.Errorf("(decodeF) insufficient bytes remaining to extract digest (req:%d) (rem:%d)", digestSize, len(tmpF))
	}

	// extract digest (d) and m1
	d = bytes.Clone(tmpF[len(tmpF)-digestSize:])
	m1 = bytes.Clone(tmpF[:len(tmpF)-digestSize])

	slog.Debug("decodeF", "m1", utils.BytesToHex(m1), "d", utils.BytesToHex(d), "hashAlg", hashAlg)

	return
}

// WithChallenge sets a caller-supplied RND.IFD challenge (must be exactly 8 bytes).
// If not called, DoActiveAuth generates a random 8-byte challenge internally.
//
// Security-conscious callers should always supply their own challenge rather
// than relying on the internally generated random value. When the library
// generates the challenge it is ephemeral — if it is not captured and passed
// to the verifier, there is no way to confirm the AA response was generated
// for this specific session (relay-attack prevention). The recommended pattern:
//
//  1. Generate a cryptographically random 8-byte value.
//  2. Supply it here via WithChallenge before calling DoActiveAuth.
//  3. Pass the same value to verifier.Verifier.WithAAChallenge when verifying
//     the captured evidence; the verifier will hard-error on a nonce mismatch.
func (activeAuth *ActiveAuth) WithChallenge(challenge []byte) (*ActiveAuth, error) {
	if len(challenge) != 8 {
		return nil, fmt.Errorf("[WithChallenge] challenge must be exactly 8 bytes, got %d", len(challenge))
	}
	activeAuth.challenge = bytes.Clone(challenge)
	return activeAuth, nil
}

func (activeAuth *ActiveAuth) randomIfd() []byte {
	if activeAuth.challenge != nil {
		slog.Debug("randomIfd", "rndIfd", utils.BytesToHex(activeAuth.challenge), "source", "caller-supplied")
		return bytes.Clone(activeAuth.challenge)
	}
	var rndIfd []byte = activeAuth.randomBytesFn(8) // RND.IFD
	slog.Debug("randomIfd", "rndIfd", utils.BytesToHex(rndIfd))
	return rndIfd
}

// DoActiveAuth performs ICAO 9303 Active Authentication (AA) against the
// eMRTD chip to confirm possession of the private key associated with DG15.
//
// Flow:
//  1. Checks presence of DG15 (AA public key). If missing, returns (nil, nil)
//     to indicate AA is skipped without error.
//  2. Produces a challenge (RND.IFD) — the caller-supplied value if WithChallenge
//     was called, otherwise a freshly generated random 8-byte value — and sends
//     it to the chip via INTERNAL AUTHENTICATE. The nonce used is recorded in
//     ActiveAuthResult.Evidence.Nonce and must be passed to the verifier for
//     relay-attack prevention (see WithChallenge).
//  3. Validates the returned signature using the public key from DG15 and, for an
//     ECDSA key, the hash that DG14's ActiveAuthenticationInfo declares.
//  4. Emits debug logs for secure messaging (pre/post) when enabled.
//
// Returns:
//   - ActiveAuthResult on successful AA verification.
//   - A wrapped error if INTERNAL AUTHENTICATE or signature verification fails.
//   - (nil, nil) if AA cannot be performed due to missing DG15.
func (activeAuth *ActiveAuth) DoActiveAuth() (result *document.ActiveAuthResult, err error) {
	// skip if DG15 is missing
	if (*activeAuth.document).Mf.Lds1.Dg15 == nil {
		slog.Debug("DoActiveAuth - skipping AA as DG15 is not present")
		return nil, nil
	}

	if (*activeAuth.nfcSession).SM() != nil {
		slog.Debug("DoActiveAuth", "SM(pre)", (*activeAuth.nfcSession).SM().String())
	}

	var rndIfd []byte = activeAuth.randomIfd()

	var intAuthRspBytes []byte

	intAuthRspBytes, err = (*activeAuth.nfcSession).InternalAuthenticate(rndIfd)
	if err != nil {
		return &document.ActiveAuthResult{Success: false}, fmt.Errorf("[DoActiveAuth] doInternalAuthenticate error: %w", err)
	}

	lds1 := &(*activeAuth.document).Mf.Lds1
	result, err = validateActiveAuthSignature(lds1.Dg15, lds1.Dg14, intAuthRspBytes, rndIfd)
	if err != nil {
		return result, fmt.Errorf("[DoActiveAuth] ValidateActiveAuthSignature error: %w", err)
	}

	if (*activeAuth.nfcSession).SM() != nil {
		slog.Debug("DoActiveAuth", "SM(post)", (*activeAuth.nfcSession).SM().String())
	}

	return result, err
}

// validateRsaAaSignature verifies an Active Authentication signature produced by an
// RSA key, per ISO/IEC 9796-2 signature recovery.
func validateRsaAaSignature(subPubKeyInfo *cms.SubjectPublicKeyInfo, intAuthRspBytes, rndIfd []byte) error {
	pubKey, err := subPubKeyInfo.RsaPubKey()
	if err != nil {
		return fmt.Errorf("(ValidateActiveAuthSignature) RsaPubKey error: %w", err)
	}

	modulusBits := pubKey.N.BitLen()
	if modulusBits < 1024 {
		return fmt.Errorf("(ValidateActiveAuthSignature) RSA modulus too small (%d bits, minimum 1024)", modulusBits)
	}
	if modulusBits < 2048 {
		slog.Warn("ValidateActiveAuthSignature - RSA modulus below ICAO recommended minimum of 2048 bits", "bits", modulusBits)
	}

	// S = rapdu-data
	s := intAuthRspBytes

	// Add context before decryption for debugging
	keyWidth := (pubKey.N.BitLen() + 7) / 8
	errContext := fmt.Sprintf("sigLen:%d,keyWidth:%d,sig:%x", len(s), keyWidth, s)

	f, err := cryptoutils.RsaDecryptWithPublicKey(s, *pubKey)
	if err != nil {
		return fmt.Errorf("[ValidateActiveAuthSignature] RsaDecryptWithPublicKey error: %w", err)
	}

	// Log decrypted data for debugging
	slog.Debug("ValidateActiveAuthSignature", "f_len", len(f), "f", utils.BytesToHex(f))

	// ISO/IEC 9796-2: Strip leading zero bytes before decoding
	// The meaningful signature data starts at 0x6A, any leading zeros are padding
	f = utils.TrimLeadingZeroBytes(f)

	m1, d, hashAlg, err := decodeF(f)
	if err != nil {
		return fmt.Errorf("(ValidateActiveAuthSignature) decodeF error: %w (Context:%s)", err, errContext)
	}

	// m is concat of m1 and m2 (rnd-ifd)
	m := bytes.Clone(m1)
	m = append(m, rndIfd...)
	expD := cryptoutils.CryptoHash(hashAlg, m)

	// verify the hash
	if !bytes.Equal(d, expD) {
		return fmt.Errorf("(ValidateActiveAuthSignature) hash mismatch (exp:%x,act:%x) (Context:%s)", expD, d, errContext)
	}

	return nil
}

/*
6.1.2.3 ECDSA
For ECDSA, the plain signature format according to [TR-03111] SHALL be used. Only prime curves with uncompressed
points SHALL be used. A hash algorithm, whose output length is of the same length or shorter than the length of the
ECDSA key in use, SHALL be used. Only SHA-224, SHA-256, SHA-384 or SHA-512 are supported as hash functions.
RIPEMD-160 and SHA-1 SHALL NOT be used.
The message M to be signed is the nonce RND.IFD provided by the Inspection System.

Note: While ICAO 9303 specifies plain r||s format, some national ID cards (e.g., Portuguese Cartão de Cidadão)
use ASN.1/DER encoded signatures (X9.62 standard). This implementation tries plain format first, then falls
back to DER if plain fails and the signature starts with 0x30 (SEQUENCE tag).

declared holds the hashes named by DG14's ActiveAuthenticationInfo (see declaredAaHashes) and may be empty.
*/
func validateEcdsaAaSignature(subPubKeyInfo *cms.SubjectPublicKeyInfo, declared []crypto.Hash, intAuthRspBytes, rndIfd []byte) error {
	curve, pub, err := subPubKeyInfo.EcPubKey(true)
	if err != nil {
		return fmt.Errorf("(ValidateActiveAuthSignature) EcCurveAndPubKey error: %w", err)
	}

	// Parse the signature once in each supported encoding. ICAO 9303
	// specifies plain r||s (TR-03111, used by most passports); some
	// national ID cards (e.g. the Portuguese Cartão de Cidadão) use
	// ASN.1/DER (X9.62), which starts with a 0x30 SEQUENCE tag.
	plainSig, plainErr := parseEcdsaSignaturePlain(intAuthRspBytes)
	var derSig *EcdsaSignature
	if len(intAuthRspBytes) > 0 && intAuthRspBytes[0] == 0x30 {
		derSig, _ = parseEcdsaSignatureDER(intAuthRspBytes)
	}

	// The exact hash algorithm is only signalled via DG14's
	// ActiveAuthenticationInfo, so a declared hash is tried first. When
	// none is declared the verifier cannot know it in advance, so try each
	// ICAO-permitted hash for the curve (curve-matched default first).
	// This lets cards that sign with a hash shorter than the curve (e.g. a
	// P-384 key signed with SHA-256, as the Portuguese Cartão de Cidadão
	// does) verify.
	candidateHashes := hashesToTry(declared, curve)

	for _, alg := range candidateHashes {
		hash := cryptoutils.CryptoHash(alg, rndIfd)

		if plainErr == nil && curve.VerifyECDSA(pub, hash, plainSig.R, plainSig.S) {
			slog.Debug("ValidateActiveAuthSignature", "format", "plain r||s", "hashAlg", alg.String())
			return nil
		}
		if derSig != nil && curve.VerifyECDSA(pub, hash, derSig.R, derSig.S) {
			slog.Debug("ValidateActiveAuthSignature", "format", "DER/ASN.1", "hashAlg", alg.String())
			return nil
		}
	}

	// No permitted hash / encoding combination verified.
	triedHashes := make([]string, len(candidateHashes))
	for i, alg := range candidateHashes {
		triedHashes[i] = alg.String()
	}
	return fmt.Errorf("(ValidateActiveAuthSignature) AA signature did not verify for the provided nonce (tried hashes: %s; formats: plain r||s and DER)", strings.Join(triedHashes, ", "))
}

// The plain-format ECDSA algorithms that ICAO 9303 part 11 (6.1.2.3) allows for Active
// Authentication, by identifier. It rules out SHA-1 and RIPEMD-160, so those are not listed.
var aaPlainEcdsaHashes = map[string]crypto.Hash{
	oid.OidEcdsaPlainSHA224.String(): crypto.SHA224,
	oid.OidEcdsaPlainSHA256.String(): crypto.SHA256,
	oid.OidEcdsaPlainSHA384.String(): crypto.SHA384,
	oid.OidEcdsaPlainSHA512.String(): crypto.SHA512,
}

// declaredAaHashes returns the hashes named by the ActiveAuthenticationInfo records in
// dg14, in file order and without repeats, so however many records a file holds there are
// at most four. A record naming any other algorithm is skipped. dg14 may be nil.
func declaredAaHashes(dg14 *document.DG14) []crypto.Hash {
	if dg14 == nil || dg14.SecInfos == nil {
		return nil
	}

	var hashes []crypto.Hash
	for _, info := range dg14.SecInfos.ActiveAuthInfos {
		alg, ok := aaPlainEcdsaHashes[info.SignatureAlgorithm.String()]
		if ok && !slices.Contains(hashes, alg) {
			hashes = append(hashes, alg)
		}
	}
	return hashes
}

// hashesToTry puts the declared hashes ahead of the ones ICAO 9303 permits for the curve.
//
// A declared hash is tried even when it is longer than the key, which 6.1.2.3 does not
// permit: ECDSA uses only the leading bits of a longer digest, so the signature is no
// weaker, and the chip has said which hash it uses. The permitted hashes still follow, so
// a chip that declares one hash and signs with another verifies as it would with no
// declaration.
func hashesToTry(declared []crypto.Hash, curve *cryptoutils.Curve) []crypto.Hash {
	hashes := slices.Clone(declared)
	for _, alg := range cryptoutils.CandidateAaHashesForCurve(curve) {
		if !slices.Contains(hashes, alg) {
			hashes = append(hashes, alg)
		}
	}
	return hashes
}

// ValidateActiveAuthSignature verifies the chip's INTERNAL AUTHENTICATE response against
// the public key in DG15 and the challenge rndIfd. It does not need an ActiveAuth, which
// callers do not always have fully set up.
//
// It is given only DG15, so for an ECDSA key it cannot use the hash that DG14 declares and
// tries each hash ICAO 9303 permits for the curve. DoActiveAuth and VerifyEvidence have
// the whole document and do use the declaration.
func ValidateActiveAuthSignature(dg15 *document.DG15, intAuthRspBytes, rndIfd []byte) (result *document.ActiveAuthResult, err error) {
	return validateActiveAuthSignature(dg15, nil, intAuthRspBytes, rndIfd)
}

// validateActiveAuthSignature is ValidateActiveAuthSignature with the document's DG14,
// which may be nil.
func validateActiveAuthSignature(dg15 *document.DG15, dg14 *document.DG14, intAuthRspBytes, rndIfd []byte) (result *document.ActiveAuthResult, err error) {
	var subPubKeyInfo cms.SubjectPublicKeyInfo

	subPubKeyInfo, err = cms.Asn1decodeSubjectPublicKeyInfo(dg15.SubjectPublicKeyInfoBytes)
	if err != nil {
		return nil, fmt.Errorf("[ValidateActiveAuthSignature]Asn1decodeSubjectPublicKeyInfo error: %w", err)
	}

	// setup result - but set success to FALSE (initially)
	result = &document.ActiveAuthResult{
		Success: false,
		Evidence: &document.ActiveAuthEvidence{
			Algorithm: subPubKeyInfo.Algorithm.Algorithm,
			Nonce:     bytes.Clone(rndIfd),
			Signature: bytes.Clone(intAuthRspBytes),
		},
	}

	switch subPubKeyInfo.Algorithm.Algorithm.String() {
	case oid.OidRsaEncryption.String():
		err = validateRsaAaSignature(&subPubKeyInfo, intAuthRspBytes, rndIfd)
	case oid.OidEcPublicKey.String():
		err = validateEcdsaAaSignature(&subPubKeyInfo, declaredAaHashes(dg14), intAuthRspBytes, rndIfd)
	default:
		err = fmt.Errorf("(ValidateActiveAuthSignature) unsupported SubjectPublicKeyInfo (OID:%s)", subPubKeyInfo.Algorithm.Algorithm.String())
	}

	if err != nil {
		return result, err
	}

	// update result to indicate SUCCESS
	result.Success = true

	return result, nil
}

const maxEvidenceFieldLen = 4096

// VerifyEvidence independently verifies Active Authentication evidence without a live
// NFC session. It requires only the Document (which supplies the AA public key from DG15
// and, for an ECDSA key, the hash declared in DG14) and the evidence captured during the
// original AA session (algorithm, nonce, signature).
//
// Verification re-executes the signature validation using the public key from DG15 and
// the nonce/signature pair from the evidence.
//
// A successful result proves the chip held the private key matching the public key in DG15
// during the original session. However, this alone does not prove the chip is genuine — a
// clone could generate its own keypair. Callers must also verify the Document via Passive
// Authentication to confirm that DG15 is bound to a trusted CSCA chain.
//
// This function does not enforce that the nonce matches the challenge used in
// the original session. For relay-attack prevention, callers must additionally
// verify that evidence.Nonce matches the challenge they supplied during reading,
// either by comparing directly or by using verifier.Verifier.WithAAChallenge.
func VerifyEvidence(doc *document.Document, evidence *document.ActiveAuthEvidence) (*document.ActiveAuthResult, error) {
	if evidence == nil {
		return nil, fmt.Errorf("[VerifyEvidence] evidence is nil")
	}

	if len(evidence.Algorithm) == 0 || len(evidence.Nonce) == 0 || len(evidence.Signature) == 0 {
		return nil, fmt.Errorf("[VerifyEvidence] evidence has empty field(s)")
	}

	if len(evidence.Nonce) > maxEvidenceFieldLen || len(evidence.Signature) > maxEvidenceFieldLen {
		return nil, fmt.Errorf("[VerifyEvidence] evidence field exceeds maximum length (%d)", maxEvidenceFieldLen)
	}

	if doc.Mf.Lds1.Dg15 == nil {
		return nil, fmt.Errorf("[VerifyEvidence] DG15 is nil")
	}

	return validateActiveAuthSignature(doc.Mf.Lds1.Dg15, doc.Mf.Lds1.Dg14, evidence.Signature, evidence.Nonce)
}
