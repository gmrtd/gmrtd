// Package pace supports the 'Password Authenticated Connection Establishment' (PACE) authentication protocol.
package pace

//	4.4.1 Protocol Specification
//
//	The inspection system reads the parameters for PACE supported by the eMRTD chip from the file EF.CardAccess (cf. Section 9.2.11) and selects the parameters to be used, followed by the protocol execution.
//
//	The following commands SHALL be used:
//		• READ BINARY as specified in Doc 9303-10;
//		• MSE:Set AT (MANAGE SECURITY ENVIRONMENT command with Set Authentication Template function) as specified in Section 4.4.4.1;
//
//	The following steps SHALL be performed by the inspection system and the eMRTD chip using a chain of GENERAL AUTHENTICATE commands as specified in Section 4.4.4.2:
//
//	1) The eMRTD chip randomly and uniformly chooses a nonce s, encrypts the nonce to z = E(Kπ,s), where Kπ = KDFπ (π) is derived from the shared password π, and sends the ciphertext z to the inspection system.
//	2) The inspection system recovers the plaintext s = D(Kπ,z) with the help of the shared password π.
// 	3) Both the eMRTD chip and the inspection system perform the following steps:
//  	a) They exchange additional data required for the mapping of the nonce:
//   		i) for the generic mapping, the eMRTD chip and the inspection system exchange ephemeral key public keys.
//   		ii) for the integrated mapping, the inspection system sends an additional nonce to the eMRTD chip.
//  	b) They compute the ephemeral domain parameters D = Map(DIC,s,...) as described in Section 4.4.3.3.
//  	c) They perform an anonymous Diffie-Hellman key agreement (cf. Section 9.6) based on the ephemeral domain parameters and generate the shared secret K = KA(SKDH,IC, PKDH,IFD,D) = KA(SKDH,IFD, PKDH,IC,D).
//  	d) During Diffie-Hellman key agreement, the IC and the inspection system SHOULD check that the two public keys PKDH,IC and PKDH,IFD differ.
//  	e) They derive session keys KSMAC = KDFMAC(K) and KSEnc = KDFEnc(K) as described in Section 9.7.1.
//  	f) They exchange and verify the authentication token TIFD = MAC(KSMAC,PKDH,IC) and TIC = MAC(KSMAC,PKDH,IFD) as described in Section 4.4.3.4.
// 4) Conditionally, the eMRTD chip computes Chip Authentication Data CAIC, encrypts them AIC = E(KSEnc, CAIC) and sends them to the terminal (cf. Section 4.4.3.5.1). The terminal decrypts AIC and verifies the authenticity of the chip using the recovered Chip Authentication Data CAIC (cf. Section 4.4.3.5.2).

import (
	"bytes"
	"cmp"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/hmac"
	"encoding/asn1"
	"errors"
	"fmt"
	"log/slog"
	"math/big"

	"github.com/gmrtd/gmrtd/cms"
	"github.com/gmrtd/gmrtd/cryptoutils"
	"github.com/gmrtd/gmrtd/document"
	"github.com/gmrtd/gmrtd/iso7816"
	"github.com/gmrtd/gmrtd/oid"
	"github.com/gmrtd/gmrtd/password"
	"github.com/gmrtd/gmrtd/tlv"
	"github.com/gmrtd/gmrtd/utils"
)

// Pace runs PACE against a chip over an NFC session, using the PACEInfos advertised in the
// document's EF.CardAccess and an MRZi or CAN password. Create one with NewPace.
type Pace struct {
	keyGeneratorEc func(*cryptoutils.Curve) (cryptoutils.EcKeypair, error)
	randomBytes    cryptoutils.RandomBytesFn
	nfcSession     *iso7816.NfcSession
	document       *document.Document
	password       *password.Password
}

type paceCamEvidence struct {
	nonce      []byte
	termMapPri []byte
	termMapPub []byte
	chipMapPub []byte
	termKaPri  []byte
	termKaPub  []byte
	chipKaPub  []byte
	ecadIC     []byte
}

// NewPace returns a Pace for the given NFC session, document and password. It sends nothing
// to the chip; call DoPACE to run the protocol.
func NewPace(nfc *iso7816.NfcSession, doc *document.Document, pass *password.Password) *Pace {
	var pace Pace
	pace.keyGeneratorEc = (*cryptoutils.Curve).GenerateKey
	pace.randomBytes = cryptoutils.RandomBytes
	pace.nfcSession = nfc
	pace.document = doc
	pace.password = pass
	return &pace
}

// PACEMapping identifies the PACE nonce mapping a protocol OID uses.
type PACEMapping int

const (
	// GM is Generic Mapping.
	GM PACEMapping = iota
	// IM is Integrated Mapping, which this package implements for ECDH only.
	IM
	// CAM is Chip Authentication Mapping: Generic Mapping plus chip authentication.
	CAM
)

// PACESeccureMessaging is unused; secure messaging is inferred from the cipher instead.
type PACESeccureMessaging int

// PACEAuthToken identifies the MAC used for the PACE authentication tokens.
type PACEAuthToken int

const (
	// CBC is the 3DES retail MAC (ISO/IEC 9797-1 MAC algorithm 3), used with 3DES.
	CBC PACEAuthToken = iota
	// CMAC is AES-CMAC with an 8-byte MAC, used with AES.
	CMAC
)

// NB secure-messaging is currently inferred from 'cipher'
type PaceConfig struct {
	oid           asn1.ObjectIdentifier
	mapping       PACEMapping
	cipher        cryptoutils.BlockCipherAlg
	keyLengthBits int
	authToken     PACEAuthToken
	weighting     int
}

// String returns the configuration's fields in a form suited to debug logging.
func (cfg *PaceConfig) String() string {
	return fmt.Sprintf("(oid:%s, mapping:%d, cipher:%d, keyLenBits:%d, authToken:%d, weighting:%d)",
		cfg.oid.String(), cfg.mapping, cfg.cipher, cfg.keyLengthBits, cfg.authToken, cfg.weighting)
}

/*
	OID									Mapping					Cipher	Keylength	Secure Messaging	Auth. Token

	id-PACE-DH-GM-3DES-CBC-CBC 			Generic 				3DES 	112 		CBC / CBC 			CBC
	id-PACE-DH-GM-AES-CBC-CMAC-128 		Generic 				AES 	128 		CBC / CMAC 			CMAC
	id-PACE-DH-GM-AES-CBC-CMAC-192 		Generic 				AES 	192 		CBC / CMAC 			CMAC
	id-PACE-DH-GM-AES-CBC-CMAC-256 		Generic 				AES 	256 		CBC / CMAC 			CMAC
	id-PACE-ECDH-GM-3DES-CBC-CBC 		Generic 				3DES 	112 		CBC / CBC 			CBC
	id-PACE-ECDH-GM-AES-CBC-CMAC-128 	Generic 				AES 	128 		CBC / CMAC 			CMAC
	id-PACE-ECDH-GM-AES-CBC-CMAC-192 	Generic 				AES 	192 		CBC / CMAC 			CMAC
	id-PACE-ECDH-GM-AES-CBC-CMAC-256 	Generic 				AES 	256 		CBC / CMAC 			CMAC
	id-PACE-DH-IM-3DES-CBC-CBC 			Integrated 				3DES 	112			CBC / CBC 			CBC
	id-PACE-DH-IM-AES-CBC-CMAC-128 		Integrated 				AES 	128 		CBC / CMAC 			CMAC
	id-PACE-DH-IM-AES-CBC-CMAC-192 		Integrated 				AES 	192 		CBC / CMAC 			CMAC
	id-PACE-DH-IM-AES-CBC-CMAC-256 		Integrated 				AES 	256 		CBC / CMAC 			CMAC
	id-PACE-ECDH-IM-3DES-CBC-CBC 		Integrated 				3DES 	112 		CBC / CBC 			CBC
	id-PACE-ECDH-IM-AES-CBC-CMAC-128 	Integrated 				AES 	128 		CBC / CMAC 			CMAC
	id-PACE-ECDH-IM-AES-CBC-CMAC-192 	Integrated 				AES 	192 		CBC / CMAC 			CMAC
	id-PACE-ECDH-IM-AES-CBC-CMAC-256 	Integrated 				AES 	256 		CBC / CMAC 			CMAC
	id-PACE-ECDH-CAM-AES-CBC-CMAC-128 	Chip Authentication 	AES 	128 		CBC / CMAC 			CMAC
	id-PACE-ECDH-CAM-AES-CBC-CMAC-192 	Chip Authentication 	AES 	192 		CBC / CMAC 			CMAC
	id-PACE-ECDH-CAM-AES-CBC-CMAC-256 	Chip Authentication 	AES 	256 		CBC / CMAC 			CMAC
*/

var paceConfig = map[string]PaceConfig{

	oid.OidPaceDhGm3DesCbcCbc.String():    {oid.OidPaceDhGm3DesCbcCbc, GM, cryptoutils.TDES, 112, CBC, 200},
	oid.OidPaceDhGmAesCbcCmac128.String(): {oid.OidPaceDhGmAesCbcCmac128, GM, cryptoutils.AES, 128, CMAC, 201},
	oid.OidPaceDhGmAesCbcCmac192.String(): {oid.OidPaceDhGmAesCbcCmac192, GM, cryptoutils.AES, 192, CMAC, 202},
	oid.OidPaceDhGmAesCbcCmac256.String(): {oid.OidPaceDhGmAesCbcCmac256, GM, cryptoutils.AES, 256, CMAC, 203},

	oid.OidPaceEcdhGm3DesCbcCbc.String():    {oid.OidPaceEcdhGm3DesCbcCbc, GM, cryptoutils.TDES, 112, CBC, 250},
	oid.OidPaceEcdhGmAesCbcCmac128.String(): {oid.OidPaceEcdhGmAesCbcCmac128, GM, cryptoutils.AES, 128, CMAC, 251},
	oid.OidPaceEcdhGmAesCbcCmac192.String(): {oid.OidPaceEcdhGmAesCbcCmac192, GM, cryptoutils.AES, 192, CMAC, 252},
	oid.OidPaceEcdhGmAesCbcCmac256.String(): {oid.OidPaceEcdhGmAesCbcCmac256, GM, cryptoutils.AES, 256, CMAC, 253},

	oid.OidPaceDhIm3DesCbcCbc.String():    {oid.OidPaceDhIm3DesCbcCbc, IM, cryptoutils.TDES, 112, CBC, 100},
	oid.OidPaceDhImAesCbcCmac128.String(): {oid.OidPaceDhImAesCbcCmac128, IM, cryptoutils.AES, 128, CMAC, 101},
	oid.OidPaceDhImAesCbcCmac192.String(): {oid.OidPaceDhImAesCbcCmac192, IM, cryptoutils.AES, 192, CMAC, 102},
	oid.OidPaceDhImAesCbcCmac256.String(): {oid.OidPaceDhImAesCbcCmac256, IM, cryptoutils.AES, 256, CMAC, 103},

	oid.OidPaceEcdhIm3DesCbcCbc.String():    {oid.OidPaceEcdhIm3DesCbcCbc, IM, cryptoutils.TDES, 112, CBC, 150},
	oid.OidPaceEcdhImAesCbcCmac128.String(): {oid.OidPaceEcdhImAesCbcCmac128, IM, cryptoutils.AES, 128, CMAC, 151},
	oid.OidPaceEcdhImAesCbcCmac192.String(): {oid.OidPaceEcdhImAesCbcCmac192, IM, cryptoutils.AES, 192, CMAC, 152},
	oid.OidPaceEcdhImAesCbcCmac256.String(): {oid.OidPaceEcdhImAesCbcCmac256, IM, cryptoutils.AES, 256, CMAC, 153},

	oid.OidPaceEcdhCamAesCbcCmac128.String(): {oid.OidPaceEcdhCamAesCbcCmac128, CAM, cryptoutils.AES, 128, CMAC, 300},
	oid.OidPaceEcdhCamAesCbcCmac192.String(): {oid.OidPaceEcdhCamAesCbcCmac192, CAM, cryptoutils.AES, 192, CMAC, 301},
	oid.OidPaceEcdhCamAesCbcCmac256.String(): {oid.OidPaceEcdhCamAesCbcCmac256, CAM, cryptoutils.AES, 256, CMAC, 302},
}

func paceConfigGetByOID(oid asn1.ObjectIdentifier) (*PaceConfig, error) {
	out, ok := paceConfig[oid.String()]

	if !ok {
		return nil, fmt.Errorf("[paceConfigGetByOID] unknown OID (%s)", oid)
	}

	return &out, nil
}

// selects the preferred pace-config based on the options advertised in the card-access file
//
// ICAO 9303 lets the terminal use any advertised PACEInfo it supports, so entries this reader
// cannot use are skipped (with a warning) rather than ending selection, and the highest-weighted
// usable entry wins. If none is usable, the error only wraps ErrPACEUnsupportedLocally when every
// entry was merely unsupported here; a non-conformant entry (e.g. RFU domain parameters or a
// missing ParameterId) is reported as-is so callers keep failing closed on it.
func selectPaceConfig(cardAccess *document.CardAccess) (*PaceConfig, *DomainParams, error) {
	slog.Debug("selectPaceConfig: evaluating PACE configs")

	if cardAccess == nil || cardAccess.SecurityInfos == nil || len(cardAccess.SecurityInfos.PaceInfos) < 1 {
		return nil, nil, fmt.Errorf("[selectPaceConfig] invalid cardAccess: missing CardAccess or SecurityInfos or PaceInfos")
	}

	var selectedConfig *PaceConfig
	var selectedParams *DomainParams
	var nonConformantErr, unsupportedErr error

	for i := range cardAccess.SecurityInfos.PaceInfos {
		paceInfo := &cardAccess.SecurityInfos.PaceInfos[i]
		slog.Debug("selectPaceConfig: evaluating paceInfo", "protocol", paceInfo.Protocol, "parameterId", paceInfo.ParameterId)

		config, params, err := usablePaceInfo(paceInfo)
		if err != nil {
			slog.Warn("selectPaceConfig: skipping PACE info", "protocol", paceInfo.Protocol, "parameterId", paceInfo.ParameterId, "error", err)
			if errors.Is(err, ErrPACEUnsupportedLocally) {
				unsupportedErr = cmp.Or(unsupportedErr, err)
			} else {
				nonConformantErr = cmp.Or(nonConformantErr, err)
			}
			continue
		}

		if selectedConfig == nil || config.weighting > selectedConfig.weighting {
			selectedConfig = config
			selectedParams = params
		}
	}

	if selectedConfig != nil {
		return selectedConfig, selectedParams, nil
	}

	if nonConformantErr != nil {
		return nil, nil, fmt.Errorf("[selectPaceConfig] no usable PACE info found: %w", nonConformantErr)
	}

	return nil, nil, fmt.Errorf("[selectPaceConfig] no supported PACE info found: %w", unsupportedErr)
}

// usablePaceInfo resolves the PACE config and domain parameters for a single advertised
// PACEInfo. Errors wrap ErrPACEUnsupportedLocally when the entry is valid but this reader cannot
// perform it; any other error means the entry itself is non-conformant.
func usablePaceInfo(paceInfo *document.PaceInfo) (*PaceConfig, *DomainParams, error) {
	config, err := paceConfigGetByOID(paceInfo.Protocol)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrPACEUnsupportedLocally, err)
	}

	// rejected here, rather than in DoPACE, so no PACE command is sent for a mapping we can't complete
	if config.mapping == IM && !isEcdhIm(config.oid) {
		return nil, nil, fmt.Errorf("[usablePaceInfo] %w: PACE-IM (DH) not implemented", ErrPACEUnsupportedLocally)
	}

	if paceInfo.ParameterId == nil {
		return nil, nil, fmt.Errorf("[usablePaceInfo] missing ParameterId")
	}

	params, err := standardisedDomainParams(int(paceInfo.ParameterId.Int64()))
	if err != nil {
		if errors.Is(err, ErrPACEParamNotImplemented) || errors.Is(err, ErrPACEParamUnsupported) {
			return nil, nil, fmt.Errorf("%w: %w", ErrPACEUnsupportedLocally, err)
		}
		return nil, nil, err
	}

	if config.mapping == IM {
		if err = checkIntegratedMappingCurve(params.ec); err != nil {
			return nil, nil, fmt.Errorf("[usablePaceInfo] parameterId %d: %w", params.id, err)
		}
	}

	return config, params, nil
}

// maxNonceBlocks is the longest PACE nonce accepted, in cipher blocks. ICAO 9303-11 allows any
// whole number of blocks, and chips send one. The generic curve code multiplies by the nonce
// bit by bit, so a long one from a hostile chip or relay would stall the read, and an empty one
// decrypts to a nonce that doesn't depend on the password.
const maxNonceBlocks = 4

// checkNonceLen returns an error unless nonce is one to maxNonceBlocks whole cipher blocks.
func checkNonceLen(nonce []byte, blockSize int) error {
	if len(nonce) == 0 || len(nonce)%blockSize != 0 || len(nonce) > maxNonceBlocks*blockSize {
		return fmt.Errorf("invalid nonce length (%d)", len(nonce))
	}
	return nil
}

// blockSize returns the block size of the PACE cipher, which is 3DES or AES.
func (paceConfig *PaceConfig) blockSize() int {
	if paceConfig.cipher == cryptoutils.TDES {
		return des.BlockSize
	}
	return aes.BlockSize
}

func (paceConfig *PaceConfig) decryptNonce(key, encryptedNonce []byte) ([]byte, error) {
	var err error
	var bcipher cipher.Block

	bcipher, err = cryptoutils.CipherForKey(paceConfig.cipher, key)
	if err != nil {
		return nil, fmt.Errorf("[decryptNonce] CipherForKey error: %w", err)
	}

	if err = checkNonceLen(encryptedNonce, bcipher.BlockSize()); err != nil {
		return nil, fmt.Errorf("[decryptNonce] %w", err)
	}

	iv := make([]byte, bcipher.BlockSize()) // 0'd IV

	tmpDecryptedNonce, err := cryptoutils.CryptCBC(bcipher, iv, encryptedNonce, false)
	if err != nil {
		return nil, fmt.Errorf("[decryptNonce] CryptCBC error: %w", err)
	}

	return tmpDecryptedNonce, nil
}

// s: nonce (from chip)
// Hxy: shared secret (derived earlier from ECDH)
// ec: elliptic curve (domain parameters)
//
// A nonce that is zero modulo the group order is an error: the mapped generator would be H
// alone, which doesn't depend on the password. So is a mapped generator at the point at
// infinity (s*G = -H), which generates nothing.
func doGenericMappingEC(s []byte, H *cryptoutils.EcPoint, ec *cryptoutils.Curve) (*cryptoutils.EcPoint, error) {
	// s*G is the point at infinity, which is the one error here, only for such a nonce
	sG, err := ec.ScalarBaseMult(s)
	if err != nil {
		return nil, fmt.Errorf("[doGenericMappingEC] nonce is zero modulo the group order: %w", err)
	}

	mapped, err := ec.Add(sG, H)
	if err != nil {
		return nil, fmt.Errorf("[doGenericMappingEC] %w", err)
	}

	return mapped, nil
}

// dynamic authentication data - (TLV) 7C <tag> <data>
func encodeDynAuthData(tag byte, data []byte) []byte {
	node := tlv.NewTlvConstructedNode(0x7C)
	node.AddChild(tlv.NewTlvSimpleNode(tlv.TlvTag(tag), data))
	return node.Encode()
}

// dynamic authentication data - (TLV) 7C <tag> <data>
func decodeDynAuthData(tag byte, data []byte) ([]byte, error) {
	nodes, err := tlv.Decode(data)
	if err != nil {
		return nil, fmt.Errorf("decodeDynAuthData: TLV decode error: %w", err)
	}

	node7C := nodes.NodeByTag(0x7C)
	if !node7C.IsValidNode() {
		return nil, fmt.Errorf("decodeDynAuthData: missing tag 7C")
	}

	nodeTag := node7C.NodeByTag(tlv.TlvTag(tag))
	if !nodeTag.IsValidNode() {
		return nil, fmt.Errorf("decodeDynAuthData: missing tag %02X within 7C", tag)
	}

	return nodeTag.Value(), nil
}

// encodes a public-key template (7F49) containing the OID and the public-key (86)
// NB caller should ensure that tag86data is encoded correctly for the underlying key type (DH/ECDH)
func encodePubicKeyTemplate7F49(paceOid, tag86data []byte) []byte {
	// 7F49
	//		06 - OID
	//		86 - Uncompressed EC point (x/y)

	node := tlv.NewTlvConstructedNode(0x7F49)
	node.AddChild(tlv.NewTlvSimpleNode(0x06, paceOid))
	node.AddChild(tlv.NewTlvSimpleNode(0x86, tag86data))

	return node.Encode()
}

func (pace *Pace) doApduMseSetAT(paceConfig *PaceConfig, domainParams *DomainParams) (err error) {
	slog.Debug("doApduMseSetAT")

	paceOidBytes := oid.OidBytes(paceConfig.oid)

	var passType byte

	passType, err = pace.password.Type()
	if err != nil {
		return fmt.Errorf("[doApduMseSetAT] password.Type error: %w", err)
	}

	var nodes *tlv.TlvNodes = &tlv.TlvNodes{}
	nodes.AddNode(tlv.NewTlvSimpleNode(0x80, paceOidBytes))
	nodes.AddNode(tlv.NewTlvSimpleNode(0x83, []byte{passType}))
	// this should be CONDITIONAL and only provided where there is ambiguity, but
	// we've seen some passports that always expect this to be provided
	nodes.AddNode(tlv.NewTlvSimpleNode(0x84, []byte{byte(domainParams.id)}))

	// MSE:Set AT (0xC1A4: Set Authentication Template for mutual authentication)
	err = pace.nfcSession.MseSetAT(0xC1, 0xA4, nodes.Encode())
	if err != nil {
		return fmt.Errorf("[doApduMseSetAT] MseSetAT error: %w", err)
	}

	return nil
}

// mapNonce(GM-EC)
//   - creates keypair
//   - exchanges with chip
//   - generates shared secret
//   - do generic mapping (and return G)
func (pace *Pace) mapNonceGmEcDh(domainParams *DomainParams, s []byte) (mapped_g *cryptoutils.EcPoint, pubMapIC *cryptoutils.EcPoint, termMapPri []byte, termMapPub []byte, err error) {

	// generate terminal key (private/public)
	termKeypair, err := pace.keyGeneratorEc(domainParams.ec)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("[mapNonceGmEcDh] %w", err)
	}

	termMapPri = bytes.Clone(termKeypair.Pri)
	termMapPub, err = domainParams.ec.EncodePoint(termKeypair.Pub)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("[mapNonceGmEcDh] %w", err)
	}

	// do public-key exchange to get chip pub-key
	{
		reqData := encodeDynAuthData(0x81, termMapPub)

		rApduBytes, err := pace.nfcSession.GeneralAuthenticate(true, reqData)
		if err != nil {
			return nil, nil, nil, nil, fmt.Errorf("[mapNonceGmEcDh] GeneralAuthenticate error: %w", err)
		}

		dynAuthBytes, err := decodeDynAuthData(0x82, rApduBytes)
		if err != nil {
			return nil, nil, nil, nil, fmt.Errorf("[mapNonceGmEcDh] %w", err)
		}
		pubMapIC, err = domainParams.ec.DecodePoint(dynAuthBytes)
		if err != nil {
			return nil, nil, nil, nil, fmt.Errorf("[mapNonceGmEcDh] %w", err)
		}
		slog.Debug("mapNonceGmEcDh", "pubMapIC", pubMapIC.String())
	}

	// verify terminal and chip mapping public-keys are not the same
	// analogous to the key-agreement check (ICAO 9303-11 §4.4.1 d)
	if termKeypair.Pub.Equal(*pubMapIC) {
		return nil, nil, nil, nil, fmt.Errorf("[mapNonceGmEcDh] terminal and chip mapping public-keys must not be the same")
	}

	//
	// Shared Secret H
	//
	termShared, err := domainParams.ec.ScalarMult(pubMapIC, termKeypair.Pri)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("[mapNonceGmEcDh] %w", err)
	}

	//
	// Mapped G
	//
	mapped_g, err = doGenericMappingEC(s, termShared, domainParams.ec)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("[mapNonceGmEcDh] %w", err)
	}

	return mapped_g, pubMapIC, termMapPri, termMapPub, nil
}

func (pace *Pace) keyAgreementGmEcDh(domainParams *DomainParams, G *cryptoutils.EcPoint) (sharedSecret []byte, termKeypair *cryptoutils.EcKeypair, chipPub *cryptoutils.EcPoint, err error) {
	// reader and chip generate/exchange another set of public-keys
	//			- needs to be generated using mapped-g.x/y
	//			- new keys for terminal
	//			- exchange to get chip keys

	slog.Debug("keyAgreementGmEcDh", "curve", domainParams.ec.Name())

	// generate key based on domain-params
	// NB ignore public-key as we'll generate later using the mapped generator (Gx/y)
	{
		tmpTermKeypair, err := pace.keyGeneratorEc(domainParams.ec)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("[keyAgreementGmEcDh] %w", err)
		}
		termKeypair = &tmpTermKeypair
	}

	// generate the public-key, using the mapped generator (Gxy)
	termPub, errPub := domainParams.ec.ScalarMult(G, termKeypair.Pri)
	termPubBytes, errEncode := domainParams.ec.EncodePoint(termPub)
	if err = errors.Join(errPub, errEncode); err != nil {
		return nil, nil, nil, fmt.Errorf("[keyAgreementGmEcDh] %w", err)
	}
	termKeypair.Pub = termPub

	slog.Debug("keyAgreementGmEcDh", "termKeypair", termKeypair.String())

	// exchange terminal public-key with chip and get chip's public-key
	{
		reqData := encodeDynAuthData(0x83, termPubBytes)

		rApduBytes, err := pace.nfcSession.GeneralAuthenticate(true, reqData)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("[keyAgreementGmEcDh] GeneralAuthenticate error: %w", err)
		}

		dynAuthBytes, err := decodeDynAuthData(0x84, rApduBytes)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("[keyAgreementGmEcDh] %w", err)
		}
		chipPub, err = domainParams.ec.DecodePoint(dynAuthBytes)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("[keyAgreementGmEcDh] %w", err)
		}
	}

	// verify the terminal and chip public-keys are not the same
	// 9303p11 4.4.1 d) During Diffie-Hellman key agreement, the IC and the inspection system SHOULD check that the two public keys PKDH,IC and PKDH,IFD differ.
	if termKeypair.Pub.Equal(*chipPub) {
		return nil, nil, nil, fmt.Errorf("[keyAgreementGmEcDh] terminal and chip public-keys must not be the same (Term:%s) (Chip:%s)", termKeypair.Pub.String(), chipPub.String())
	}

	// NB secret is just based on 'x', encoded at field size
	sharedSecret, err = domainParams.ec.SharedSecret(termKeypair.Pri, chipPub)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("[keyAgreementGmEcDh] %w", err)
	}

	return sharedSecret, termKeypair, chipPub, nil
}

// performs mutual authentication and sets up secure messaging
// ecadIC: only populated for CAM
func (pace *Pace) mutualAuthGmEcDh(paceConfig *PaceConfig, domainParams *DomainParams, sharedSecret []byte, termPub, chipPub *cryptoutils.EcPoint) (ecadIC []byte, err error) {
	// derive KSenc / KSmac
	var ksEnc, ksMac []byte
	ksEnc = cryptoutils.KDF(sharedSecret, cryptoutils.KDF_COUNTER_KSENC, paceConfig.cipher, paceConfig.keyLengthBits)
	ksMac = cryptoutils.KDF(sharedSecret, cryptoutils.KDF_COUNTER_KSMAC, paceConfig.cipher, paceConfig.keyLengthBits)

	// generate auth tokens
	var tIfd, tIc []byte
	tIfd, tIc, err = paceConfig.computeAuthTokens(ksMac, domainParams.ec, termPub, chipPub)
	if err != nil {
		return nil, fmt.Errorf("[mutualAuthGmEcDh] computeAuthTokens error: %w", err)
	}

	// exchange/verify auth tokens (tifd/tic) with passport
	{
		reqData := encodeDynAuthData(0x85, tIfd)

		rApduBytes, err := pace.nfcSession.GeneralAuthenticate(false, reqData)
		if err != nil {
			return nil, fmt.Errorf("[mutualAuthGmEcDh] GeneralAuthenticate error: %w", err)
		}

		tIc2, err := decodeDynAuthData(0x86, rApduBytes)
		if err != nil {
			return nil, fmt.Errorf("[mutualAuthGmEcDh] %w", err)
		}

		// verify that chip responded with the expected 'tIC' value
		if !hmac.Equal(tIc2, tIc) {
			return nil, fmt.Errorf("[mutualAuthGmEcDh] Incorrect TIC returned by chip")
		}

		// get Encrypted Chip Authentication Data' (tag:8A) if CAM
		// Encrypted Chip Authentication Data (cf. Section 4.4.3.5) MUST be present if Chip Authentication Mapping is used and MUST NOT be present otherwise.
		if paceConfig.mapping == CAM {
			ecadIC, err = decodeDynAuthData(0x8A, rApduBytes)
			if err != nil {
				return nil, fmt.Errorf("[mutualAuthGmEcDh] Encrypted Chip Authentication Data (Tag:8A) is mandatory for PACE CAM: %w", err)
			}
		}
	}

	// setup secure messaging
	{
		slog.Debug("mutualAuthGmEcDh - setting up SM")
		sm, err := iso7816.NewSecureMessaging(paceConfig.cipher, ksEnc, ksMac)
		if err != nil {
			return nil, fmt.Errorf("[mutualAuthGmEcDh] NewSecureMessaging error: %w", err)
		}
		pace.nfcSession.SetSecureMessaging(sm)
		slog.Debug("mutualAuthGmEcDh", "SM", pace.nfcSession.SM().String())
	}

	return ecadIC, nil
}

// a document may carry more than one Chip Authentication public key on the same curve, e.g. one
// for the mapping and one for generic Chip Authentication, in which case the domain parameters
// alone cannot tell them apart. BSI TR-03110 part 3 s A.1.1.2 states that for PACE-CAM the
// parameterId in PACEInfo also references the KeyId of the key used for the mapping, so prefer
// that key and only fall back to the first key on the curve when no KeyId matches.
// standardizedDomainParameterID returns the standardized domain-parameter ID carried as the
// key's algorithm parameters: a one-byte, non-negative INTEGER (BSI TR-03110 IDs are 0-31). It
// reports false for anything else rather than reading an arbitrary byte string as a number.
func standardizedDomainParameterID(params asn1.RawValue) (int, bool) {
	if params.Class != asn1.ClassUniversal || params.Tag != asn1.TagInteger || len(params.Bytes) != 1 || params.Bytes[0]&0x80 != 0 {
		return 0, false
	}
	return int(params.Bytes[0]), true
}

func icPubKeyECForCAM(domainParams *DomainParams, cardSecurity *document.CardSecurity) (*cryptoutils.EcPoint, error) {
	slog.Debug("icPubKeyECForCAM")

	if !domainParams.isECDH {
		return nil, fmt.Errorf("[icPubKeyECForCAM] Cannot get EC public key for !EC crypto")
	}
	if cardSecurity == nil || cardSecurity.SecurityInfos == nil {
		return nil, fmt.Errorf("[icPubKeyECForCAM] EF.CardSecurity security infos are required for PACE-CAM")
	}

	caPubKeyInfos := cardSecurity.SecurityInfos.ChipAuthPubKeyInfos
	var fallbackPoint *cryptoutils.EcPoint

	for i := range caPubKeyInfos {
		var subjectPubKeyInfo *cms.SubjectPublicKeyInfo = &caPubKeyInfos[i].ChipAuthenticationPublicKey

		// only evaluate EC keys
		if !subjectPubKeyInfo.Algorithm.Algorithm.Equal(oid.OidBsiDeEcKeyType) {
			continue
		}

		if id, ok := standardizedDomainParameterID(subjectPubKeyInfo.Algorithm.Parameters); !ok || id != domainParams.id {
			continue
		}

		var tmpKey []byte = subjectPubKeyInfo.SubjectPublicKey.Bytes
		point, err := domainParams.ec.DecodePoint(tmpKey)
		if err != nil {
			return nil, fmt.Errorf("[icPubKeyECForCAM] %w", err)
		}

		var keyId *big.Int = caPubKeyInfos[i].KeyId
		if (keyId != nil) && keyId.IsInt64() && (keyId.Int64() == int64(domainParams.id)) {
			slog.Debug("icPubKeyECForCAM - selected key by KeyId", "keyId", keyId)
			return point, nil
		}

		if fallbackPoint == nil {
			fallbackPoint = point
		}
	}

	if fallbackPoint != nil {
		return fallbackPoint, nil
	}

	return nil, fmt.Errorf("[icPubKeyECForCAM] Unable to get Public-Key for CAM")
}

func decryptEcadIC(cipherAlg cryptoutils.BlockCipherAlg, ksEnc, ecadIC []byte) ([]byte, error) {
	blockCipher, err := cryptoutils.CipherForKey(cipherAlg, ksEnc)
	if err != nil {
		return nil, fmt.Errorf("[decryptEcadIC] CipherForKey error: %w", err)
	}

	// IV = E(KSenc, 0xFF...)
	var iv []byte = make([]byte, blockCipher.BlockSize())
	// Note: suppress secure mode and padding scheme warning in sonar
	//		 - this is required for CAM ECDH to generate the IV
	blockCipher.Encrypt(iv, bytes.Repeat([]byte{0xff}, blockCipher.BlockSize())) // NOSONAR

	tmpDecryptedValue, err := cryptoutils.CryptCBC(blockCipher, iv, ecadIC, false)
	if err != nil {
		return nil, fmt.Errorf("[decryptEcadIC] CryptCBC error: %w", err)
	}

	caIC, err := cryptoutils.ISO9797Method2UnpadBlock(tmpDecryptedValue, blockCipher.BlockSize())
	if err != nil {
		return nil, fmt.Errorf("[decryptEcadIC] ISO9797Method2UnpadBlock error: %w", err)
	}

	return caIC, nil
}

// pubMapIC: IC Public Key from earlier mapping operation
// ecadIC: encrypted chip authentication data (tag:8A) from 'mutual auth' response
func (pace *Pace) doCamEcdh(paceConfig *PaceConfig, domainParams *DomainParams, pubMapIC *cryptoutils.EcPoint, ecadIC []byte) (err error) {
	if paceConfig.mapping != CAM {
		return fmt.Errorf("[doCamEcdh] Unexpected mapping during CAM processing (Mapping:%d)", paceConfig.mapping)
	}
	if len(ecadIC) < 1 {
		return fmt.Errorf("[doCamEcdh] ECAD missing")
	}

	slog.Debug("doCamEcdh", "ECAD-IC", utils.BytesToHex(ecadIC))

	// ICAO9303 p11... 4.4.3.3.3 Chip Authentication Mapping

	caIC, err := decryptEcadIC(paceConfig.cipher, pace.nfcSession.SM().KsEnc(), ecadIC)
	if err != nil {
		return fmt.Errorf("[doCamEcdh] %w", err)
	}
	if err = domainParams.ec.CheckScalarLen(caIC); err != nil {
		return fmt.Errorf("[doCamEcdh] CA_IC: %w", err)
	}

	// 4.4.3.5.2 Verification by the terminal
	// The terminal SHALL decrypt AIC to recover CAIC and verify PKMap,IC = KA(CAIC, PKIC, DIC), where PKIC is the static public
	// key of the eMRTD chip.
	// t_ic_dcad --> CAic

	// NB we assume that CAM needs to use the same domain-params as used earlier, so we scan card-security file
	//    to find a key that matches the param-id

	// get IC PubKey (EC) for paramId
	var pkIC *cryptoutils.EcPoint
	pkIC, err = icPubKeyECForCAM(domainParams, pace.document.Mf.CardSecurity)
	if err != nil {
		return fmt.Errorf("[doCamEcdh] icPubKeyECForCAM error: %w", err)
	}

	KA, err := domainParams.ec.ScalarMult(pkIC, caIC)
	if err != nil {
		return fmt.Errorf("[doCamEcdh] PACE CAM verification failed: %w", err)
	}
	slog.Debug("doCamEcdh", "KA", KA.String())

	// Verify that PKMAP,IC = KA(CAIC, PKIC, DIC).
	if !KA.Equal(*pubMapIC) {
		return fmt.Errorf("[doCamEcdh] PACE CAM verification failed (Bad KA.X/Y) KA:%s, pubMapIC:%s", KA.String(), pubMapIC.String())
	}

	return nil
}

func keyForPassword(paceConfig *PaceConfig, pass *password.Password) ([]byte, error) {
	key, err := pass.Key()
	if err != nil {
		return nil, fmt.Errorf("[keyForPassword] password.Key error: %w", err)
	}

	return cryptoutils.KDF(key, cryptoutils.KDF_COUNTER_PACE, paceConfig.cipher, paceConfig.keyLengthBits), nil
}

func (pace *Pace) getNonce(paceConfig *PaceConfig, kKdf []byte) ([]byte, error) {
	var nonceE []byte
	{
		reqData := []byte{0x7C, 0x00}
		rApduBytes, err := pace.nfcSession.GeneralAuthenticate(true, reqData)
		if err != nil {
			// TODO -this is firing for NZ.. maxRead=65536... RAPDU=6982
			//			- maybe we can include this as a catch.. and try to decrease max-read
			//			** needs to be handled somewhere common like doAPDU
			return nil, fmt.Errorf("[getNonce] GeneralAuthenticate error: %w", err)
		}

		nonceE, err = decodeDynAuthData(0x80, rApduBytes)
		if err != nil {
			return nil, fmt.Errorf("[getNonce] %w", err)
		}
	}

	// decrypt the nonce (s)
	tmpDecryptedNonce, err := paceConfig.decryptNonce(kKdf, nonceE)
	if err != nil {
		return nil, fmt.Errorf("[getNonce] decryptNonce error: %w", err)
	}

	return tmpDecryptedNonce, nil
}

// loads the Card Security file and stores it within the Document
func (pace *Pace) loadCardSecurityFile() error {
	const MRTDFileIdCardSecurity = uint16(0x011D)

	fileBytes, err := pace.nfcSession.ReadFile(MRTDFileIdCardSecurity)
	if err != nil {
		return fmt.Errorf("[loadCardSecurityFile] ReadFile error: %w", err)
	}
	if len(fileBytes) == 0 {
		return fmt.Errorf("[loadCardSecurityFile] EF.CardSecurity is required for PACE-CAM")
	}

	pace.document.Mf.CardSecurity, err = document.NewCardSecurity(fileBytes)
	if err != nil {
		return fmt.Errorf("[loadCardSecurityFile] NewCardSecurity error: %w", err)
	}

	return nil
}

// withKeys returns the evidence with the public keys added in their encoded form.
func (evidence *paceCamEvidence) withKeys(ec *cryptoutils.Curve, chipMapPub, termKaPub, chipKaPub *cryptoutils.EcPoint) (*paceCamEvidence, error) {
	var err error
	if evidence.chipMapPub, err = ec.EncodePoint(chipMapPub); err != nil {
		return nil, fmt.Errorf("[paceCamEvidence.withKeys] chip mapping public-key: %w", err)
	}
	if evidence.termKaPub, err = ec.EncodePoint(termKaPub); err != nil {
		return nil, fmt.Errorf("[paceCamEvidence.withKeys] terminal public-key: %w", err)
	}
	if evidence.chipKaPub, err = ec.EncodePoint(chipKaPub); err != nil {
		return nil, fmt.Errorf("[paceCamEvidence.withKeys] chip public-key: %w", err)
	}
	return evidence, nil
}

func (pace *Pace) doGenericMappingGmCam(paceConfig *PaceConfig, domainParams *DomainParams, s []byte) (evidence *paceCamEvidence, err error) {
	switch domainParams.isECDH {
	case true: // ECDH
		// map the nonce
		var mappedG, pubMapIC *cryptoutils.EcPoint
		var termMapPri []byte
		var termMapPub []byte
		mappedG, pubMapIC, termMapPri, termMapPub, err = pace.mapNonceGmEcDh(domainParams, s)
		if err != nil {
			return nil, fmt.Errorf("[doGenericMappingGmCam] mapNonceGmEcDh error: %w", err)
		}

		// Perform Key Agreement
		var sharedSecret []byte
		var kaTermKeypair *cryptoutils.EcKeypair
		var kaChipPub *cryptoutils.EcPoint

		sharedSecret, kaTermKeypair, kaChipPub, err = pace.keyAgreementGmEcDh(domainParams, mappedG)
		if err != nil {
			return nil, fmt.Errorf("[doGenericMappingGmCam] keyAgreementGmEcDh error: %w", err)
		}

		var ecadIC []byte
		ecadIC, err = pace.mutualAuthGmEcDh(paceConfig, domainParams, sharedSecret, kaTermKeypair.Pub, kaChipPub)
		if err != nil {
			return nil, fmt.Errorf("[doGenericMappingGmCam] mutualAuthGmEcDh error: %w", err)
		}

		// Perform Chip Authentication - CAM (if applicable)
		if paceConfig.mapping == CAM {
			// load Card Security file (if required)
			if pace.document.Mf.CardSecurity == nil {
				if err = pace.loadCardSecurityFile(); err != nil {
					return nil, fmt.Errorf("[doGenericMappingGmCam] loadCardSecurityFile error: %w", err)
				}
			}

			if err = pace.doCamEcdh(paceConfig, domainParams, pubMapIC, ecadIC); err != nil {
				return nil, fmt.Errorf("[doGenericMappingGmCam] doCamEcdh error: %w", err)
			}

			// capture evidence for independent re-verification
			evidence = &paceCamEvidence{
				nonce:      bytes.Clone(s),
				termMapPri: termMapPri,
				termMapPub: termMapPub,
				termKaPri:  bytes.Clone(kaTermKeypair.Pri),
				ecadIC:     bytes.Clone(ecadIC),
			}
			return evidence.withKeys(domainParams.ec, pubMapIC, kaTermKeypair.Pub, kaChipPub)
		}
	case false: // DH
		return nil, fmt.Errorf("[doGenericMappingGmCam] PACE GM (DH) NOT IMPLEMENTED")
	}

	return evidence, nil
}

// DoPACE selects the highest-weighted PACE configuration this package can perform from
// EF.CardAccess and runs PACE with it. Generic Mapping, Integrated Mapping and Chip
// Authentication Mapping are implemented, all for ECDH only. If the chip rejects an extended
// Le, PACE is restarted once.
//
// On success it installs secure messaging on the NFC session and returns a result with
// Success, Oid and ParameterId set. For CAM it also reads EF.CardSecurity if not already
// loaded (storing it in the document), verifies the chip's mapping key against it, and
// returns a camResult with the captured Evidence (see VerifyEvidence); otherwise camResult
// is nil. It returns (nil, nil, nil) without sending anything if the document has no
// EF.CardAccess. On failure it returns the error with a non-nil result whose Success is
// false; the error wraps ErrPACEUnsupportedLocally when no advertised configuration is
// usable here and none was non-conformant, in which case no PACE command was sent. Secure
// messaging is installed once the chip's authentication token verifies (the CAM steps need
// it), but on any failure the session's secure messaging is put back as it was before the
// call, so keys from a PACE that did not complete are never left in use.
func (pace *Pace) DoPACE() (result *document.PaceResult, camResult *document.PaceCamResult, err error) {
	slog.Debug("DoPACE")

	// A later step (e.g. BAC fallback) relies on SM() reflecting only completed access control.
	prior := pace.nfcSession.SM()
	defer func() {
		if err != nil {
			pace.nfcSession.SetSecureMessaging(prior)
		}
	}()

	// PACE requires card-access
	if pace.document.Mf.CardAccess == nil {
		slog.Debug("DoPACE - SKIPPING as no CardAccess file is present")
		return nil, nil, nil
	}

	// setup the result (but mark as !success)
	result = &document.PaceResult{Success: false}

	var paceConfig *PaceConfig
	var domainParams *DomainParams

	paceConfig, domainParams, err = selectPaceConfig(pace.document.Mf.CardAccess)
	if err != nil {
		return result, nil, fmt.Errorf("[DoPACE] selectPaceConfig error: %w", err)
	}

	// update result to indicate the selected OID/ParameterId
	result.Oid = paceConfig.oid
	result.ParameterId = domainParams.id

	slog.Debug("DoPace", "selected paceConfig", paceConfig.String())

	var kKdf []byte

	kKdf, err = keyForPassword(paceConfig, pace.password)
	if err != nil {
		return result, nil, fmt.Errorf("[DoPACE] keyForPassword error: %w", err)
	}

	camEvidence, err := pace.runProtocol(paceConfig, domainParams, kKdf)
	if errors.Is(err, iso7816.ErrExtendedLeRejected) {
		// the chip rejected an extended Le and may have aborted PACE in doing so (e.g. French ID
		// cards answer a resend with 6985), so restart from MSE:Set AT - the session now uses a
		// short Le for GENERAL AUTHENTICATE
		slog.Warn("[DoPACE] extended Le rejected, restarting PACE with short Le")
		camEvidence, err = pace.runProtocol(paceConfig, domainParams, kKdf)
	}
	if err != nil {
		return result, nil, err
	}
	if paceConfig.mapping == CAM && camEvidence != nil {
		camResult = &document.PaceCamResult{
			Success: true,
			Evidence: &document.PaceCamEvidence{
				PaceOid:     paceConfig.oid,
				ParameterId: domainParams.id,
				Nonce:       camEvidence.nonce,
				TermMapPri:  camEvidence.termMapPri,
				TermMapPub:  camEvidence.termMapPub,
				ChipMapPub:  camEvidence.chipMapPub,
				TermKaPri:   camEvidence.termKaPri,
				TermKaPub:   camEvidence.termKaPub,
				ChipKaPub:   camEvidence.chipKaPub,
				EcadIC:      camEvidence.ecadIC,
			},
		}
	}

	// update result to indicate success
	result.Success = true

	slog.Debug("DoPACE - Completed", "SM", pace.nfcSession.SM().String())

	return result, camResult, nil
}

// runProtocol runs the PACE protocol from 'MSE:Set AT' through to mutual authentication.
// It always starts from MSE:Set AT, so it can be re-run to restart PACE after a failure.
func (pace *Pace) runProtocol(paceConfig *PaceConfig, domainParams *DomainParams, kKdf []byte) (*paceCamEvidence, error) {
	// init PACE (via 'MSE:Set AT' command)
	if err := pace.doApduMseSetAT(paceConfig, domainParams); err != nil {
		return nil, fmt.Errorf("[DoPACE] doApduMseSetAT error: %w", err)
	}

	// get nonce
	s, err := pace.getNonce(paceConfig, kKdf)
	if err != nil {
		return nil, fmt.Errorf("[DoPACE] getNonce error: %w", err)
	}

	camEvidence, err := pace.doMapping(paceConfig, domainParams, s)
	if err != nil {
		return nil, fmt.Errorf("[DoPACE] doMapping error: %w", err)
	}

	return camEvidence, nil
}

// doMapping performs the nonce mapping and key agreement for the selected mapping type. An
// unexpected mapping must error rather than let DoPACE report success.
func (pace *Pace) doMapping(paceConfig *PaceConfig, domainParams *DomainParams, s []byte) (*paceCamEvidence, error) {
	switch paceConfig.mapping {
	case GM, CAM:
		return pace.doGenericMappingGmCam(paceConfig, domainParams, s)
	case IM:
		return nil, pace.doIntegratedMapping(paceConfig, domainParams, s)
	default:
		return nil, fmt.Errorf("[doMapping] unsupported PACE mapping (%d)", paceConfig.mapping)
	}
}

// rederiveKeyAgreement follows the terminal's side of the mapping and of the key agreement
// from the evidence (steps 1 to 5 of VerifyEvidence). It returns the chip's mapping public
// key and the key-agreement shared secret.
func rederiveKeyAgreement(ec *cryptoutils.Curve, evidence *document.PaceCamEvidence) (chipMapPub *cryptoutils.EcPoint, sharedSecret []byte, err error) {
	if err = ec.CheckScalarLen(evidence.TermMapPri); err != nil {
		return nil, nil, fmt.Errorf("[VerifyEvidence] TermMapPri: %w", err)
	}
	if err = ec.CheckScalarLen(evidence.TermKaPri); err != nil {
		return nil, nil, fmt.Errorf("[VerifyEvidence] TermKaPri: %w", err)
	}

	chipMapPub, err = ec.DecodePoint(evidence.ChipMapPub)
	if err != nil {
		return nil, nil, fmt.Errorf("[VerifyEvidence] DecodePoint(ChipMapPub) error: %w", err)
	}

	chipKaPub, err := ec.DecodePoint(evidence.ChipKaPub)
	if err != nil {
		return nil, nil, fmt.Errorf("[VerifyEvidence] DecodePoint(ChipKaPub) error: %w", err)
	}

	// re-derive terminal mapping public key and the mapping shared secret from TermMapPri
	termMapPub, errPub := ec.ScalarBaseMult(evidence.TermMapPri)
	H, errShared := ec.ScalarMult(chipMapPub, evidence.TermMapPri)
	if err = errors.Join(errPub, errShared); err != nil {
		return nil, nil, fmt.Errorf("[VerifyEvidence] TermMapPri: %w", err)
	}

	// verify that the stored TermMapPub is the re-derived one
	storedTermMapPub, err := ec.DecodePoint(evidence.TermMapPub)
	if err != nil {
		return nil, nil, fmt.Errorf("[VerifyEvidence] DecodePoint(TermMapPub) error: %w", err)
	}
	if !termMapPub.Equal(*storedTermMapPub) {
		return nil, nil, fmt.Errorf("[VerifyEvidence] TermMapPub is inconsistent with TermMapPri")
	}

	// ICAO 9303-11 §4.4.1 — terminal and chip mapping public keys must not be the same
	if termMapPub.Equal(*chipMapPub) {
		return nil, nil, fmt.Errorf("[VerifyEvidence] terminal and chip mapping public keys must not be the same")
	}

	// re-derive the mapped generator
	G, err := doGenericMappingEC(evidence.Nonce, H, ec)
	if err != nil {
		return nil, nil, fmt.Errorf("[VerifyEvidence] %w", err)
	}

	// re-derive terminal KA public key using the mapped generator (mirrors keyAgreementGmEcDh)
	// and the key-agreement shared secret from TermKaPri
	termKaPub, errPub := ec.ScalarMult(G, evidence.TermKaPri)
	sharedSecret, errShared = ec.SharedSecret(evidence.TermKaPri, chipKaPub)
	if err = errors.Join(errPub, errShared); err != nil {
		return nil, nil, fmt.Errorf("[VerifyEvidence] TermKaPri: %w", err)
	}

	// verify that the stored TermKaPub is consistent with TermKaPri and the mapped generator
	storedTermKaPub, err := ec.DecodePoint(evidence.TermKaPub)
	if err != nil {
		return nil, nil, fmt.Errorf("[VerifyEvidence] DecodePoint(TermKaPub) error: %w", err)
	}
	if !termKaPub.Equal(*storedTermKaPub) {
		return nil, nil, fmt.Errorf("[VerifyEvidence] TermKaPub is inconsistent with TermKaPri and the mapped generator")
	}

	// ICAO 9303-11 §4.4.1 — terminal and chip KA public keys must not be the same
	if termKaPub.Equal(*chipKaPub) {
		return nil, nil, fmt.Errorf("[VerifyEvidence] terminal and chip KA public keys must not be the same")
	}

	return chipMapPub, sharedSecret, nil
}

// maxEvidenceFieldLen bounds each untrusted evidence field accepted by VerifyEvidence.
const maxEvidenceFieldLen = 1024

// VerifyEvidence verifies the internal cryptographic consistency of PACE-CAM evidence
// captured during a previous NFC session. It requires the Document (which supplies the
// chip's static EC public key from CardSecurity).
//
// Verification replays the PACE key-derivation chain from the captured ephemeral keys:
//  1. Re-derives TermMapPub from TermMapPri and verifies it matches the stored value.
//  2. Verifies TermMapPub != ChipMapPub (ICAO 9303-11 §4.4.1).
//  3. Re-derives the mapping shared secret H and the mapped generator G' from the nonce
//     and TermMapPri.
//  4. Re-derives the terminal KA public key from G' and TermKaPri, verifies it matches
//     the stored TermKaPub, and verifies it differs from ChipKaPub (ICAO 9303-11 §4.4.1).
//  5. Re-derives the key-agreement shared secret and session keys (ksEnc).
//  6. Decrypts the encrypted chip authentication data (EcadIC) using ksEnc to recover
//     caIC.
//  7. Verifies KA(caIC, pkIC, ec) == ChipMapPub (the CAM formula).
//
// Steps 1–7 form a complete chain: TermMapPri determines TermMapPub (equality-checked
// against the stored value), Nonce and TermMapPri determine G', G' and TermKaPri
// determine TermKaPub (equality-checked against the stored value), and the KA shared
// secret derives ksEnc that decrypts EcadIC for the CAM proof. Changing one field alone
// breaks the chain, but that is not tamper detection: the bundle holds every terminal
// private key, so whoever holds it can change fields together and rebuild the chain.
//
// For example, ChipKaPub and EcadIC can be replaced together by anyone who reads the
// bundle. Because TermKaPri is stored (it is needed to verify TermKaPub in step 4), an
// attacker can compute kaShared = TermKaPri·ChipKaPub, extract caIC =
// Decrypt(ksEnc, EcadIC), choose any replacement ChipKaPub', derive ksEnc' from
// TermKaPri·ChipKaPub', and produce EcadIC' = Encrypt(ksEnc', caIC). The CAM formula
// passes because caIC and pkIC are unchanged. This gap cannot be closed without removing
// TermKaPri from the bundle, which would break the TermKaPub consistency check.
//
// Security limitation: this function cannot prove a genuine chip was present. Because
// pkIC is publicly readable from CardSecurity before PACE begins, an attacker can
// fabricate a passing evidence bundle without holding the chip's CA private key — by
// choosing an arbitrary caIC scalar and computing ChipMapPub = caIC·pkIC (the forward
// direction, which requires no discrete-log). The temporal commitment that makes the
// live session secure (ChipMapPub is sent before TermKaPub is known, so ksEnc is not
// yet determined) is not preserved in the offline evidence.
//
// A result therefore only means something when the evidence came, unaltered, from a
// terminal the caller trusts, and CardSecurity passed Passive Authentication.
func VerifyEvidence(doc *document.Document, evidence *document.PaceCamEvidence) (*document.PaceCamResult, error) {
	if evidence == nil {
		return nil, fmt.Errorf("[VerifyEvidence] evidence is nil")
	}

	if len(evidence.Nonce) == 0 || len(evidence.TermMapPri) == 0 || len(evidence.TermMapPub) == 0 ||
		len(evidence.ChipMapPub) == 0 || len(evidence.TermKaPri) == 0 || len(evidence.TermKaPub) == 0 ||
		len(evidence.ChipKaPub) == 0 || len(evidence.EcadIC) == 0 {
		return nil, fmt.Errorf("[VerifyEvidence] evidence has empty field(s)")
	}

	if len(evidence.Nonce) > maxEvidenceFieldLen || len(evidence.TermMapPri) > maxEvidenceFieldLen ||
		len(evidence.TermMapPub) > maxEvidenceFieldLen || len(evidence.ChipMapPub) > maxEvidenceFieldLen ||
		len(evidence.TermKaPri) > maxEvidenceFieldLen || len(evidence.TermKaPub) > maxEvidenceFieldLen ||
		len(evidence.ChipKaPub) > maxEvidenceFieldLen || len(evidence.EcadIC) > maxEvidenceFieldLen {
		return nil, fmt.Errorf("[VerifyEvidence] evidence field exceeds maximum length (%d)", maxEvidenceFieldLen)
	}

	if doc.Mf.CardSecurity == nil {
		return nil, fmt.Errorf("[VerifyEvidence] CardSecurity is nil")
	}

	paceConfig, err := paceConfigGetByOID(evidence.PaceOid)
	if err != nil {
		return nil, fmt.Errorf("[VerifyEvidence] paceConfigGetByOID error: %w", err)
	}

	if paceConfig.mapping != CAM {
		return nil, fmt.Errorf("[VerifyEvidence] evidence OID is not PACE-CAM")
	}

	domainParams, err := standardisedDomainParams(evidence.ParameterId)
	if err != nil {
		return nil, fmt.Errorf("[VerifyEvidence] standardisedDomainParams error: %w", err)
	}

	if !domainParams.isECDH {
		return nil, fmt.Errorf("[VerifyEvidence] domain params are not ECDH")
	}

	if err = checkNonceLen(evidence.Nonce, paceConfig.blockSize()); err != nil {
		return nil, fmt.Errorf("[VerifyEvidence] Nonce: %w", err)
	}

	ec := domainParams.ec
	chipMapPub, sharedSecret, err := rederiveKeyAgreement(ec, evidence)
	if err != nil {
		return nil, err
	}

	// re-derive session keys
	ksEnc := cryptoutils.KDF(sharedSecret, cryptoutils.KDF_COUNTER_KSENC, paceConfig.cipher, paceConfig.keyLengthBits)

	// decrypt EcadIC to recover caIC
	caIC, err := decryptEcadIC(paceConfig.cipher, ksEnc, evidence.EcadIC)
	if err != nil {
		return nil, fmt.Errorf("[VerifyEvidence] %w", err)
	}
	if err = ec.CheckScalarLen(caIC); err != nil {
		return nil, fmt.Errorf("[VerifyEvidence] CA_IC: %w", err)
	}

	// get chip static public key from CardSecurity
	pkIC, err := icPubKeyECForCAM(domainParams, doc.Mf.CardSecurity)
	if err != nil {
		return nil, fmt.Errorf("[VerifyEvidence] icPubKeyECForCAM error: %w", err)
	}

	// verify KA(caIC, pkIC, ec) == chipMapPub
	KA, err := ec.ScalarMult(pkIC, caIC)
	if err != nil {
		return nil, fmt.Errorf("[VerifyEvidence] PACE CAM verification failed: %w", err)
	}
	if !KA.Equal(*chipMapPub) {
		return nil, fmt.Errorf("[VerifyEvidence] PACE CAM verification failed")
	}

	return &document.PaceCamResult{
		Success:  true,
		Evidence: evidence,
	}, nil
}
