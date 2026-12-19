// Package chipauth implements the 'Chip Authentication' mechanism for verifying the authenticity of the Contactless IC.
package chipauth

import (
	"bytes"
	"crypto/elliptic"
	"encoding/asn1"
	"errors"
	"fmt"
	"log/slog"
	"math/big"

	"github.com/gmrtd/gmrtd/cryptoutils"
	"github.com/gmrtd/gmrtd/document"
	"github.com/gmrtd/gmrtd/iso7816"
	"github.com/gmrtd/gmrtd/oid"
	"github.com/gmrtd/gmrtd/tlv"
	"github.com/gmrtd/gmrtd/utils"
)

// ChipAuth runs Chip Authentication against a chip over an NFC session, using the security
// infos from the document's DG14. Create one with NewChipAuth.
type ChipAuth struct {
	keyGeneratorEc cryptoutils.KeyGeneratorEcFn
	nfcSession     **iso7816.NfcSession
	document       **document.Document
}

// NewChipAuth returns a ChipAuth for the given NFC session and document. It sends nothing
// to the chip; call DoChipAuth to run the protocol.
func NewChipAuth(nfc *iso7816.NfcSession, doc *document.Document) *ChipAuth {
	var chipAuth ChipAuth
	chipAuth.keyGeneratorEc = cryptoutils.KeyGeneratorEc
	chipAuth.nfcSession = &nfc
	chipAuth.document = &doc
	return &chipAuth
}

// ChipAuthParams holds the resolved CA parameters selected from the document.
type ChipAuthParams struct {
	Info        *document.ChipAuthenticationInfo
	AlgInfo     *CaAlgorithmInfo
	PubKeyInfo  *document.ChipAuthenticationPublicKeyInfo
	AlgInferred bool
}

type caEcdhEvidence struct {
	termPri    []byte
	termPubKey []byte
	smRapdu    []byte
	smSsc      []byte
}

func selectChipAuthParams(doc *document.Document) (*ChipAuthParams, error) {
	if doc == nil || doc.Mf.Lds1.Dg14 == nil || doc.Mf.Lds1.Dg14.SecInfos == nil {
		return nil, fmt.Errorf("[selectChipAuthParams] DG14 security infos are required")
	}
	secInfos := doc.Mf.Lds1.Dg14.SecInfos

	caInfo, caAlgInfo, algInferred, err := resolveCAInfo(secInfos)
	if err != nil {
		return nil, fmt.Errorf("[selectChipAuthParams] resolveCAInfo error: %w", err)
	}

	caPubKeyInfo, err := selectCAPubKeyInfo(caInfo, caAlgInfo, doc)
	if err != nil {
		return nil, fmt.Errorf("[selectChipAuthParams] selectCAPubKeyInfo error: %w", err)
	}

	return &ChipAuthParams{
		Info:        caInfo,
		AlgInfo:     caAlgInfo,
		PubKeyInfo:  caPubKeyInfo,
		AlgInferred: algInferred,
	}, nil
}

// DoChipAuth performs Chip Authentication using the parameters advertised in DG14. Only the
// ECDH variant is implemented; a DH key is reported as an error.
//
// On success it replaces the NFC session's secure messaging with keys derived from the CA
// key agreement, confirms them with a SELECT of DG14, and returns a result with Success set
// and the captured Evidence (see VerifyEvidence). It returns (nil, nil) without sending
// anything if DG14 is absent or advertises no CA info or CA public key. On failure it
// returns the error with a non-nil result whose Success is false, and the session's secure
// messaging is put back as it was before the call, even if the failure came after the new keys
// were installed (e.g. the confirming SELECT failed). The chip may already have discarded its
// session keys at that point, so later commands on the session can fail.
func (chipAuth *ChipAuth) DoChipAuth() (result *document.ChipAuthResult, err error) {
	if !caAdvertised(*chipAuth.document) {
		slog.Debug("doChipAuth - skipping CA as not advertised")
		// NB no need to return result or error
		return nil, nil
	}

	// setup the result (but mark as !success)
	result = &document.ChipAuthResult{Success: false}

	// Keys from a CA that was not confirmed must not stay in use.
	prior := (*chipAuth.nfcSession).SM()
	defer func() {
		if err != nil {
			(*chipAuth.nfcSession).SetSecureMessaging(prior)
		}
	}()

	if (*chipAuth.nfcSession).SM() != nil {
		slog.Debug("doChipAuth", "SM(pre)", (*chipAuth.nfcSession).SM().String())
	}

	params, err := selectChipAuthParams(*chipAuth.document)
	if err != nil {
		return result, fmt.Errorf("[DoChipAuth] selectChipAuthParams error: %w", err)
	}

	evidence, err := chipAuth.executeCA(params)
	if err != nil {
		return result, fmt.Errorf("[DoChipAuth] executeCA error: %w", err)
	}

	// update result to indicate success
	result.Success = true

	if evidence != nil {
		result.Evidence = &document.ChipAuthEvidence{
			TermPri:    evidence.termPri,
			TermPubKey: evidence.termPubKey,
			SmRapdu:    evidence.smRapdu,
			SmSsc:      evidence.smSsc,
		}
	}

	if (*chipAuth.nfcSession).SM() != nil {
		slog.Debug("doChipAuth", "SM(post)", (*chipAuth.nfcSession).SM().String())
	}

	return result, nil
}

func caAdvertised(doc *document.Document) bool {
	// DG14 must be present
	if doc.Mf.Lds1.Dg14 == nil {
		slog.Debug("caAdvertised - DG14 is not present")
		return false
	}

	// ChipAuthInfos OR ChipAuthPubKeyInfos must be present (i.e. advertising CA)
	if len(doc.Mf.Lds1.Dg14.SecInfos.ChipAuthInfos) < 1 &&
		len(doc.Mf.Lds1.Dg14.SecInfos.ChipAuthPubKeyInfos) < 1 {
		slog.Debug("caAdvertised - ChipAuthInfos/ChipAuthPubKeyInfos not present")
		return false
	}

	return true
}

func resolveCAInfo(secInfos *document.SecurityInfos) (
	caInfo *document.ChipAuthenticationInfo,
	caAlgInfo *CaAlgorithmInfo,
	algInferred bool,
	err error,
) {
	caInfo, caAlgInfo, err = selectCAInfo(secInfos)
	if err != nil {
		return nil, nil, false, fmt.Errorf("[resolveCAInfo] selectCAInfo error: %w", err)
	}

	if caInfo != nil && caAlgInfo != nil {
		return caInfo, caAlgInfo, false, nil
	}

	// try to infer from any available CA key
	caInfo, caAlgInfo, err = inferCAInfoFromKey(secInfos.ChipAuthPubKeyInfos)
	if err != nil {
		return nil, nil, false, fmt.Errorf("[resolveCAInfo] inferCAInfoFromKey error: %w", err)
	}

	if caInfo != nil && caAlgInfo != nil {
		return caInfo, caAlgInfo, true, nil
	}

	return nil, nil, false, fmt.Errorf("[resolveCAInfo] Unable to resolve caInfo/caAlgInfo")
}

func (chipAuth *ChipAuth) executeCA(params *ChipAuthParams) (*caEcdhEvidence, error) {
	// process based on the type of key (DH/ECDH)
	switch {
	case params.PubKeyInfo.Protocol.Equal(oid.OidPkDh):
		// DH
		return nil, fmt.Errorf("[executeCA] DH not currently supported (Raw:%x)", params.PubKeyInfo.Raw)

	case params.PubKeyInfo.Protocol.Equal(oid.OidPkEcdh):
		// ECDH
		evidence, err := chipAuth.doCaEcdh(params)
		if err != nil {
			return nil, fmt.Errorf("[executeCA] doCaEcdh error: %w", err)
		}
		return evidence, nil

	default:
		return nil, fmt.Errorf("[executeCA] unsupported public key type (OID:%s)", params.PubKeyInfo.Protocol.String())
	}
}

// selects the 'preferred' CA entry (if any are present)
// returns: nil (caAuthInfo/caAlgInfo) if none found, otherwise preferred CA entry
func selectCAInfo(secInfos *document.SecurityInfos) (caInfo *document.ChipAuthenticationInfo, caAlgInfo *CaAlgorithmInfo, err error) {
	slog.Debug("selectCAInfo")

	var bestCaInfo *document.ChipAuthenticationInfo
	var bestCaAlgInfo *CaAlgorithmInfo

	for i := range secInfos.ChipAuthInfos {
		var curCaInfo *document.ChipAuthenticationInfo
		var curCaAlgInfo *CaAlgorithmInfo

		curCaInfo = &(secInfos.ChipAuthInfos[i])

		curCaAlgInfo, err = algInfo(curCaInfo.Protocol)
		if err != nil {
			return nil, nil, fmt.Errorf("[selectCAInfo] algInfo error: %w", err)
		}

		// first valid entry, so record as best
		// *OR* current has higher weight, so record as best
		if (bestCaInfo == nil && bestCaAlgInfo == nil) ||
			(bestCaAlgInfo != nil && curCaAlgInfo.weighting > bestCaAlgInfo.weighting) {
			bestCaInfo = curCaInfo
			bestCaAlgInfo = curCaAlgInfo
		}
	}

	slog.Debug("selectCAInfo", "caInfo(best)", bestCaInfo, "caAlgInfo(best)", bestCaAlgInfo)

	return bestCaInfo, bestCaAlgInfo, nil
}

// infer the CA entry (based on available CA keys)
// returns: nil (caAuthInfo/caAlgInfo) if none found, otherwise CA entry
func inferCAInfoFromKey(chipAuthPubKeyInfos []document.ChipAuthenticationPublicKeyInfo) (caInfo *document.ChipAuthenticationInfo, caAlgInfo *CaAlgorithmInfo, err error) {
	slog.Debug("inferCAInfoFromKey")

	/*
	* Some passports (e.g. FR) are missing the ca-info, so we default to 3DES
	 */

	if len(chipAuthPubKeyInfos) > 0 {
		// just go with the 1st key
		var keyInfo *document.ChipAuthenticationPublicKeyInfo = &(chipAuthPubKeyInfos[0])

		caInfo, err = inferCAInfoFromKeyProtocol(keyInfo.Protocol)
		if err != nil {
			return nil, nil, fmt.Errorf("[inferCAInfoFromKey] inferCAInfoFromKeyProtocol error: %w", err)
		}

		caAlgInfo, err = algInfo(caInfo.Protocol)
		if err != nil {
			return nil, nil, fmt.Errorf("[inferCAInfoFromKey] algInfo error: %w", err)
		}
	} else {
		slog.Debug("inferCAInfoFromKey - skip due to lack of ChipAuthPubKeyInfos")
	}

	return caInfo, caAlgInfo, nil
}

// infer the CAInfo from the provided Protocol(OID)
// returns: caInfo or error
func inferCAInfoFromKeyProtocol(protocol asn1.ObjectIdentifier) (caInfo *document.ChipAuthenticationInfo, err error) {
	// process based on the type of key (DH/ECDH)
	if protocol.Equal(oid.OidPkDh) {
		// DH
		caInfo = &document.ChipAuthenticationInfo{Protocol: oid.OidCaDh3DesCbcCbc, Version: 1}
	} else if protocol.Equal(oid.OidPkEcdh) {
		// ECDH
		caInfo = &document.ChipAuthenticationInfo{Protocol: oid.OidCaEcdh3DesCbcCbc, Version: 1}
	} else {
		return nil, fmt.Errorf("[inferCAInfoFromKeyProtocol] unsupported key type (OID:%s)", protocol.String())
	}

	return caInfo, nil
}

// selects the public key matching the target OID (i.e. oidPkDh / oidPkEcdh) as well as the 'KeyId' (if specified)
func selectCAPubKeyInfo(caInfo *document.ChipAuthenticationInfo, caAlgInfo *CaAlgorithmInfo, doc *document.Document) (*document.ChipAuthenticationPublicKeyInfo, error) {
	for i := range doc.Mf.Lds1.Dg14.SecInfos.ChipAuthPubKeyInfos {
		var curPubKey *document.ChipAuthenticationPublicKeyInfo = &(doc.Mf.Lds1.Dg14.SecInfos.ChipAuthPubKeyInfos[i])

		if curPubKey.Protocol.Equal(caAlgInfo.targetOid) {
			// no key-id specified, so good to use any matching public-key
			// *OR* key-id specified, so need to find matching public-key
			if (caInfo.KeyId == nil) ||
				((curPubKey.KeyId != nil) && (caInfo.KeyId.Cmp(curPubKey.KeyId) == 0)) {
				return curPubKey, nil
			}
		}
	}

	return nil, fmt.Errorf("[selectCAPubKeyInfo] unable to locate public key (oid:%s) (keyId:%s)", caAlgInfo.targetOid.String(), caInfo.KeyId)
}

// CaAlgorithmInfo describes a Chip Authentication protocol OID: its key-agreement type
// (DH/ECDH), cipher and key size. Its fields are internal to the package.
type CaAlgorithmInfo struct {
	targetOid   asn1.ObjectIdentifier
	cipherAlg   cryptoutils.BlockCipherAlg
	keySizeBits int
	weighting   int
}

// NB weighting: we prioritise ECDH (2xxx) over DH (1xxx), then select based on key-bits
var caAlgInfoLookup = map[string]CaAlgorithmInfo{
	oid.OidCaDh3DesCbcCbc.String():    {oid.OidPkDh, cryptoutils.TDES, 112, 1112},
	oid.OidCaDhAesCbcCmac128.String(): {oid.OidPkDh, cryptoutils.AES, 128, 1128},
	oid.OidCaDhAesCbcCmac192.String(): {oid.OidPkDh, cryptoutils.AES, 192, 1192},
	oid.OidCaDhAesCbcCmac256.String(): {oid.OidPkDh, cryptoutils.AES, 256, 1256},

	oid.OidCaEcdh3DesCbcCbc.String():    {oid.OidPkEcdh, cryptoutils.TDES, 112, 2112},
	oid.OidCaEcdhAesCbcCmac128.String(): {oid.OidPkEcdh, cryptoutils.AES, 128, 2128},
	oid.OidCaEcdhAesCbcCmac192.String(): {oid.OidPkEcdh, cryptoutils.AES, 192, 2192},
	oid.OidCaEcdhAesCbcCmac256.String(): {oid.OidPkEcdh, cryptoutils.AES, 256, 2256},
}

func algInfo(oid asn1.ObjectIdentifier) (*CaAlgorithmInfo, error) {
	out, ok := caAlgInfoLookup[oid.String()]

	if !ok {
		return nil, fmt.Errorf("[algInfo] OID not found (%s)", oid.String())
	}

	return &out, nil
}

// keyReference encodes a Chip Authentication key ID as the value of the key reference (0x84):
// an unsigned big-endian integer of at least one byte, so a negative key ID is an error.
// big.Int.Bytes alone would send key ID 0 as an empty reference, and a negative key ID as its
// absolute value, which names a different key.
func keyReference(keyId *big.Int) ([]byte, error) {
	switch keyId.Sign() {
	case -1:
		return nil, fmt.Errorf("[keyReference] negative key ID (%s)", keyId)
	case 0:
		return []byte{0x00}, nil
	default:
		return keyId.Bytes(), nil
	}
}

func (chipAuth *ChipAuth) doMseSetKAT(curve *elliptic.Curve, termKeypair cryptoutils.EcKeypair, caInfo *document.ChipAuthenticationInfo) error {
	// MSE:Set KAT
	//
	// INS: 0x22
	// P1/P2: 0x41A6
	// Data: 0x91 - Ephemeral Public Key (mandatory)
	//       0x84 - KeyId			     (conditional)		<-- if multiple public keys are available
	//
	// Exp Rsp: 9000
	//			Exp errors: 6A80 / ...

	var nodes *tlv.TlvNodes = &tlv.TlvNodes{}

	nodes.AddNode(tlv.NewTlvSimpleNode(0x91, cryptoutils.EncodeX962EcPoint(*curve, termKeypair.Pub)))

	// specify key-id (if required)
	if caInfo.KeyId != nil {
		keyRef, err := keyReference(caInfo.KeyId)
		if err != nil {
			return fmt.Errorf("[doMseSetKAT] keyReference error: %w", err)
		}
		nodes.AddNode(tlv.NewTlvSimpleNode(0x84, keyRef))
	}

	// MSE:Set KAT (0x41A6: Set Key Agreement Template for computation)
	err := (*chipAuth.nfcSession).MseSetKAT(nodes.Encode())
	if err != nil {
		return fmt.Errorf("[doMseSetKAT] MseSetKAT error: %w", err)
	}

	return nil
}

func (chipAuth *ChipAuth) doMseSetAT(caInfo *document.ChipAuthenticationInfo) error {
	// MSE:Set AT
	//
	// INS: 0x22
	// P1/P2: 0x41A4
	// Data: 0x80 - OID of protocol (mandatory)			<-- caInfo.Protocol
	//		 0x84 - KeyId			(conditional)		<-- if multiple public keys are available
	//
	// Exp Rsp: 9000
	//			Exp errors: 6A80 / 6A88 / ...

	slog.Debug("doCaECdh - doMseSetAT")

	var nodes *tlv.TlvNodes = &tlv.TlvNodes{}

	nodes.AddNode(tlv.NewTlvSimpleNode(0x80, oid.OidBytes(caInfo.Protocol)))
	// specify key-id (if required)
	if caInfo.KeyId != nil {
		keyRef, err := keyReference(caInfo.KeyId)
		if err != nil {
			return fmt.Errorf("[doMseSetAT] keyReference error: %w", err)
		}
		nodes.AddNode(tlv.NewTlvSimpleNode(0x84, keyRef))
	}

	// MSE:Set AT (0x41A4: Chip Authentication)
	err := (*chipAuth.nfcSession).MseSetAT(0x41, 0xA4, nodes.Encode())

	return err
}

func (chipAuth *ChipAuth) doMseSetATAndGeneralAuthenticate(curve *elliptic.Curve, termKeypair cryptoutils.EcKeypair, info *document.ChipAuthenticationInfo) error {
	if err := chipAuth.doMseSetAT(info); err != nil {
		return fmt.Errorf("[doCaEcdh] doMseSetAT error: %w", err)
	}

	if err := chipAuth.doGeneralAuthenticate(curve, termKeypair); err != nil {
		return fmt.Errorf("[doCaEcdh] doGeneralAuthenticate error: %w", err)
	}

	return nil
}

func (chipAuth *ChipAuth) doGeneralAuthenticate(curve *elliptic.Curve, termKeypair cryptoutils.EcKeypair) error {
	// General Authenticate
	//
	// INS: 0x86
	// P1/P2: 0x0000
	// Data: 0x7C - Dynamic Authentication Data
	//			0x80 - Ephemeral Public Key				<-- termPub
	//
	// Exp Rsp: 9000
	//			+ 0x7C - Dynamic Authentication Data
	//			Exp errors: 6300 / 6A80 / 6A88 / ...

	slog.Debug("doGeneralAuthenticate")

	rApduBytes, err := (*chipAuth.nfcSession).GeneralAuthenticate(false, encodeDynAuthData(0x80, cryptoutils.EncodeX962EcPoint(*curve, termKeypair.Pub)))
	if err != nil {
		return fmt.Errorf("[doGeneralAuthenticate] GeneralAuthenticate error: %w", err)
	}

	slog.Debug("doGeneralAuthenticate", "rApdu-bytes", utils.BytesToHex(rApduBytes))

	// verify that the response includes a 7C tag
	{
		tmpNodes, err := tlv.Decode(rApduBytes)
		if err != nil {
			return fmt.Errorf("[doGeneralAuthenticate] tlv.Decode error: %w", err)
		}
		if !tmpNodes.NodeByTag(0x7C).IsValidNode() {
			return fmt.Errorf("[doGeneralAuthenticate] missing 7C tag in response (rspBytes:%x)", rApduBytes)
		}
	}

	return nil
}

func deriveSessionKeys(curve *elliptic.Curve, termKeypair cryptoutils.EcKeypair, chipPubKey *cryptoutils.EcPoint, caAlgInfo *CaAlgorithmInfo) (ksEnc []byte, ksMac []byte) {
	sharedSecret := cryptoutils.EcDhSharedSecret(termKeypair.Pri, chipPubKey, *curve)
	ksEnc = cryptoutils.KDF(sharedSecret, cryptoutils.KDF_COUNTER_KSENC, caAlgInfo.cipherAlg, caAlgInfo.keySizeBits)
	ksMac = cryptoutils.KDF(sharedSecret, cryptoutils.KDF_COUNTER_KSMAC, caAlgInfo.cipherAlg, caAlgInfo.keySizeBits)
	return ksEnc, ksMac
}

// doCaKeyAgreement sends the Chip Authentication commands that hand the terminal's ephemeral
// public key to the chip (ICAO 9303-11 6.2.4):
//   - MSE:Set KAT, when the algorithm was inferred and the mode is 3DES-CBC
//   - otherwise MSE:Set AT followed by GENERAL AUTHENTICATE, restarted once from MSE:Set AT
//     if the chip rejects the extended Le of GENERAL AUTHENTICATE
//   - in 3DES mode, if the chip refuses MSE:Set AT with a status word, MSE:Set KAT. Some 3DES
//     chips implement only MSE:Set KAT, and both routes derive the same session keys. Transport
//     and secure messaging failures are not retried.
func (chipAuth *ChipAuth) doCaKeyAgreement(curve *elliptic.Curve, termKeypair cryptoutils.EcKeypair, params *ChipAuthParams) error {
	is3DES := params.Info.Protocol.Equal(oid.OidCaEcdh3DesCbcCbc)

	if params.AlgInferred && is3DES {
		if err := chipAuth.doMseSetKAT(curve, termKeypair, params.Info); err != nil {
			return fmt.Errorf("[doCaEcdh] doMseSetKAT error: %w", err)
		}
		return nil
	}

	err := chipAuth.doMseSetATAndGeneralAuthenticate(curve, termKeypair, params.Info)
	if errors.Is(err, iso7816.ErrExtendedLeRejected) {
		// the chip may have aborted CA when rejecting the extended Le, so restart from
		// MSE:Set AT - the session now uses a short Le for GENERAL AUTHENTICATE
		slog.Warn("[doCaEcdh] extended Le rejected, restarting Chip Authentication with short Le")
		err = chipAuth.doMseSetATAndGeneralAuthenticate(curve, termKeypair, params.Info)
	}

	var refused *iso7816.StatusError
	if is3DES && errors.As(err, &refused) && refused.Command == iso7816.CmdMseSetAT {
		slog.Warn("[doCaEcdh] MSE:Set AT refused in 3DES mode, falling back to MSE:Set KAT", "status", fmt.Sprintf("%04x", refused.Status))
		if errKAT := chipAuth.doMseSetKAT(curve, termKeypair, params.Info); errKAT != nil {
			return katFallbackError(err, errKAT)
		}
		return nil
	}

	return err
}

// katFallbackError reports a failed MSE:Set KAT fallback along with the MSE:Set AT refusal that
// led to it. The refusal is wrapped only if MSE:Set KAT was refused too: when the MSE:Set KAT
// exchange broke, errors.As must not find a StatusError, which would report a refusal by the chip.
func katFallbackError(errSetAT, errSetKAT error) error {
	var refused *iso7816.StatusError
	if errors.As(errSetKAT, &refused) {
		return fmt.Errorf("%w; [doCaEcdh] MSE:Set KAT fallback: %w", errSetAT, errSetKAT)
	}
	return fmt.Errorf("%v; [doCaEcdh] MSE:Set KAT fallback: %w", errSetAT, errSetKAT)
}

// performs Chip Authentication in ECDH mode (see doCaKeyAgreement for the commands sent)
func (chipAuth *ChipAuth) doCaEcdh(params *ChipAuthParams) (evidence *caEcdhEvidence, err error) {
	slog.Debug("doCaEcdh", "OID", params.Info.Protocol.String())

	var curve *elliptic.Curve
	var chipPubKey *cryptoutils.EcPoint
	curve, chipPubKey, err = params.PubKeyInfo.ChipAuthenticationPublicKey.EcCurveAndPubKey(true)
	if err != nil {
		return nil, fmt.Errorf("[doCaEcdh] EcCurveAndPubKey error: %w", err)
	}

	slog.Debug("doCaEcdh", "chipPubKey", chipPubKey.String())

	// generate ephemeral key
	var termKeypair cryptoutils.EcKeypair = chipAuth.keyGeneratorEc(*curve)

	evidence = &caEcdhEvidence{
		termPri:    bytes.Clone(termKeypair.Pri),
		termPubKey: cryptoutils.EncodeX962EcPoint(*curve, termKeypair.Pub),
	}

	slog.Debug("doCaEcdh", "algInferred", params.AlgInferred)

	if err = chipAuth.doCaKeyAgreement(curve, termKeypair, params); err != nil {
		return nil, err
	}

	ksEnc, ksMac := deriveSessionKeys(curve, termKeypair, chipPubKey, params.AlgInfo)

	// setup secure-messaging
	// NB no need to set SSC for ChipAuth
	slog.Debug("doCaECdh - Setup Secure Messaging")
	{
		var err error

		sm, err := iso7816.NewSecureMessaging(params.AlgInfo.cipherAlg, ksEnc, ksMac)
		if err != nil {
			return nil, fmt.Errorf("[doCaEcdh] NewSecureMessaging error: %w", err)
		}
		(*chipAuth.nfcSession).SetSecureMessaging(sm)
	}

	/*
	* Chip Authentication has completed and we've setup/updated Secure Messaging accordingly
	* **BUT** we don't know whether it was really successful until we perform an APDU with the new
	* Secure Messaging, so we perform a lightweight APDU (Select EF - DG14) to confirm success.
	 */

	slog.Debug("doCaECdh - Select EF (DG14) - to verify ChipAuth")
	{
		const MRTDFileIdDG14 = uint16(0x010E)

		selected, err := (*chipAuth.nfcSession).SelectEF(MRTDFileIdDG14)
		if err != nil {
			return nil, fmt.Errorf("[doCaEcdh] SelectEF(DG14) error: %w", err)
		}
		if !selected {
			return nil, fmt.Errorf("[doCaEcdh] unable to select DG14 after performing CA")
		}
	}

	// capture the SM-encrypted RAPDU and the post-decode SSC from the verification SelectEF
	lastApdu := (*chipAuth.nfcSession).LastApdu()
	if lastApdu != nil && lastApdu.Child != nil {
		evidence.smRapdu = bytes.Clone(lastApdu.Child.Rx)
	}
	if sm := (*chipAuth.nfcSession).SM(); sm != nil {
		evidence.smSsc = bytes.Clone(sm.SSC())
	}

	return evidence, nil
}

// maxEvidenceFieldLen bounds each untrusted evidence field accepted by VerifyEvidence.
const maxEvidenceFieldLen = 1024

// VerifyEvidence verifies the internal cryptographic consistency of Chip Authentication
// evidence captured during a previous NFC session. It requires only the Document (which
// supplies the chip's EC public key from DG14).
//
// Verification steps:
//  1. Resolve CA parameters from the Document (algorithm, chip public key, curve).
//  2. Reconstruct the terminal keypair from the evidence.
//  3. Re-derive the shared secret and session keys (ksEnc, ksMac) via ECDH + KDF.
//  4. Verify the SM MAC on the captured RAPDU using ksMac.
//  5. Confirm the decrypted RAPDU status is 9000 (success).
//
// Security limitation: this function cannot prove a genuine chip was present. The CA
// shared secret is sharedSecret = TermPri·chipPubKey = skCA_IC·TermPub — both the
// terminal and the chip can compute the same value. Because TermPri is known to the
// terminal and chipPubKey is public (from DG14), a forger can derive ksMac without
// holding skCA_IC and construct a MAC-valid SmRapdu with status 9000. The live session
// is secure because the chip must decrypt the SM-protected command (requiring skCA_IC)
// before it can respond, but the command is not captured in the evidence, so the
// verifier cannot check this.
//
// This function is therefore best understood as tamper-detection on evidence captured
// by a trusted terminal: any post-capture modification to any field breaks the MAC
// chain. It must be paired with Passive Authentication (binding DG14 to a CSCA chain)
// and trust in the capturing terminal for the overall claim to be meaningful.
//
// This function does not perform replay detection. Applications should implement
// their own checks (e.g. tracking previously seen evidence) to prevent a valid
// evidence payload from being replayed.
func VerifyEvidence(doc *document.Document, evidence *document.ChipAuthEvidence) (*document.ChipAuthResult, error) {
	if evidence == nil {
		return nil, fmt.Errorf("[VerifyEvidence] evidence is nil")
	}

	if len(evidence.TermPri) == 0 || len(evidence.TermPubKey) == 0 || len(evidence.SmRapdu) == 0 {
		return nil, fmt.Errorf("[VerifyEvidence] evidence has empty field(s)")
	}

	if len(evidence.TermPri) > maxEvidenceFieldLen ||
		len(evidence.TermPubKey) > maxEvidenceFieldLen ||
		len(evidence.SmRapdu) > maxEvidenceFieldLen {
		return nil, fmt.Errorf("[VerifyEvidence] evidence field exceeds maximum length (%d)", maxEvidenceFieldLen)
	}

	params, err := selectChipAuthParams(doc)
	if err != nil {
		return nil, fmt.Errorf("[VerifyEvidence] selectChipAuthParams error: %w", err)
	}

	var curve *elliptic.Curve
	var chipPubKey *cryptoutils.EcPoint
	curve, chipPubKey, err = params.PubKeyInfo.ChipAuthenticationPublicKey.EcCurveAndPubKey(true)
	if err != nil {
		return nil, fmt.Errorf("[VerifyEvidence] EcCurveAndPubKey error: %w", err)
	}
	if err = cryptoutils.CheckScalarLen(*curve, evidence.TermPri); err != nil {
		return nil, fmt.Errorf("[VerifyEvidence] TermPri: %w", err)
	}

	// reconstruct the terminal keypair from the evidence
	termPub, err := cryptoutils.DecodeX962EcPoint(*curve, evidence.TermPubKey)
	if err != nil {
		return nil, fmt.Errorf("[VerifyEvidence] DecodeX962EcPoint error: %w", err)
	}

	// verify that the terminal public key is consistent with the private key
	expX, expY := (*curve).ScalarBaseMult(evidence.TermPri)
	if termPub.X.Cmp(expX) != 0 || termPub.Y.Cmp(expY) != 0 {
		return nil, fmt.Errorf("[VerifyEvidence] terminal public key does not match private key")
	}

	termKeypair := cryptoutils.EcKeypair{
		Pri: evidence.TermPri,
		Pub: termPub,
	}

	ksEnc, ksMac := deriveSessionKeys(curve, termKeypair, chipPubKey, params.AlgInfo)

	sm, err := iso7816.NewSecureMessaging(params.AlgInfo.cipherAlg, ksEnc, ksMac)
	if err != nil {
		return nil, fmt.Errorf("[VerifyEvidence] NewSecureMessaging error: %w", err)
	}

	// Set SSC to (captured − 1) so sm.Decode (which increments before verifying) reaches
	// the exact SSC that was in effect when SmRapdu was captured. Legacy bundles without
	// SmSsc default to 1, which is correct when SelectEF was the first SM command (SSC=2).
	sscInit := big.NewInt(1)
	if len(evidence.SmSsc) > 0 {
		// evidence.SmSsc is untrusted (e.g. from a serialised file); big.Int.FillBytes below
		// panics if the value doesn't fit the algorithm's fixed SSC width, so bound it first -
		// subtracting 1 from a value that already fits in that width can never need more bytes.
		if len(evidence.SmSsc) > len(sm.SSC()) {
			return nil, fmt.Errorf("[VerifyEvidence] SmSsc length exceeds SSC width (len:%d, max:%d)", len(evidence.SmSsc), len(sm.SSC()))
		}
		sscInit.Sub(new(big.Int).SetBytes(evidence.SmSsc), big.NewInt(1))
	}
	ssc := make([]byte, len(sm.SSC()))
	sscInit.FillBytes(ssc)
	if err = sm.SetSSC(ssc); err != nil {
		return nil, fmt.Errorf("[VerifyEvidence] SetSSC error: %w", err)
	}

	rApdu, err := sm.Decode(evidence.SmRapdu)
	if err != nil {
		return nil, fmt.Errorf("[VerifyEvidence] SM MAC verification failed: %w", err)
	}

	if !rApdu.IsSuccess() {
		return nil, fmt.Errorf("[VerifyEvidence] RAPDU status is not success (status:%04x)", rApdu.Status)
	}

	return &document.ChipAuthResult{Success: true, Evidence: evidence}, nil
}

// dynamic authentication data - (TLV) 7C <tag> <data>
func encodeDynAuthData(tag byte, data []byte) []byte {
	node := tlv.NewTlvConstructedNode(0x7C)
	node.AddChild(tlv.NewTlvSimpleNode(tlv.TlvTag(tag), data))
	return node.Encode()
}
