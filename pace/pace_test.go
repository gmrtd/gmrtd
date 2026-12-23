package pace

import (
	"bytes"
	"encoding/asn1"
	"errors"
	"github.com/gmrtd/gmrtd/internal/testlog"
	"log/slog"
	"math/big"
	"reflect"
	"strings"
	"testing"

	"github.com/gmrtd/gmrtd/cryptoutils"
	"github.com/gmrtd/gmrtd/document"
	"github.com/gmrtd/gmrtd/iso7816"
	"github.com/gmrtd/gmrtd/oid"
	"github.com/gmrtd/gmrtd/password"
	"github.com/gmrtd/gmrtd/tlv"
	"github.com/gmrtd/gmrtd/utils"
)

func mustDecodeX962EcPoint(t *testing.T, ec *cryptoutils.Curve, data []byte) *cryptoutils.EcPoint {
	t.Helper()
	point, err := ec.DecodePoint(data)
	if err != nil {
		t.Fatalf("DecodePoint error: %s", err)
	}
	return point
}

func mustEncodePoint(tb testing.TB, ec *cryptoutils.Curve, point *cryptoutils.EcPoint) []byte {
	tb.Helper()
	encoded, err := ec.EncodePoint(point)
	if err != nil {
		tb.Fatalf("EncodePoint error: %s", err)
	}
	return encoded
}

func mustScalarBaseMult(tb testing.TB, ec *cryptoutils.Curve, k []byte) *cryptoutils.EcPoint {
	tb.Helper()
	point, err := ec.ScalarBaseMult(k)
	if err != nil {
		tb.Fatalf("ScalarBaseMult error: %s", err)
	}
	return point
}

func mustBasePoint(tb testing.TB, ec *cryptoutils.Curve) *cryptoutils.EcPoint {
	tb.Helper()
	return mustScalarBaseMult(tb, ec, []byte{1})
}

// fixedKeys makes a key generator for Pace from one that returns fixed test keys, which
// cannot fail.
func fixedKeys(generate func(ec *cryptoutils.Curve) cryptoutils.EcKeypair) func(*cryptoutils.Curve) (cryptoutils.EcKeypair, error) {
	return func(ec *cryptoutils.Curve) (cryptoutils.EcKeypair, error) {
		return generate(ec), nil
	}
}

func mustStandardisedDomainParams(t *testing.T, paramID int) *DomainParams {
	t.Helper()

	dp, err := standardisedDomainParams(paramID)
	if err != nil {
		t.Fatalf("standardisedDomainParams(%d) failed: %v", paramID, err)
	}

	if dp == nil {
		t.Fatalf("standardisedDomainParams(%d) returned nil without error", paramID)
	}

	return dp
}

func TestPaceConfigGetByOIDError(t *testing.T) {
	// NB error as we're using an invalid OID
	_, err := paceConfigGetByOID(oid.OidBsiDe)
	if err == nil {
		t.Errorf("expected error")
	}
}

func TestDecryptNonce(t *testing.T) {

	pace, err := paceConfigGetByOID(oid.OidPaceEcdhGmAesCbcCmac128)
	if err != nil {
		t.Errorf("paceConfigGetByOID error: %s", err)
	}

	encryptedNonce := utils.HexToBytes("95A3A016522EE98D01E76CB6B98B42C3")
	kKdf := utils.HexToBytes("89DED1B26624EC1E634C1989302849DD")

	decryptedNonce, err := pace.decryptNonce(kKdf, encryptedNonce)
	if err != nil {
		t.Fatalf("Unexpected error: %s", err)
	}

	decryptedNonceExp := utils.HexToBytes("3F00C4D39D153F2B2A214A078D899B22")

	if !bytes.Equal(decryptedNonce, decryptedNonceExp) {
		t.Errorf("Nonce decryption failed")
	}
}

// The nonce must be one to maxNonceBlocks whole cipher blocks: an empty one decrypts to a nonce
// that doesn't depend on the password, and a long one stalls the generic curve code.
func TestDecryptNonceLength(t *testing.T) {
	pace, err := paceConfigGetByOID(oid.OidPaceEcdhGmAesCbcCmac128)
	if err != nil {
		t.Fatalf("paceConfigGetByOID error: %s", err)
	}
	kKdf := utils.HexToBytes("89DED1B26624EC1E634C1989302849DD")

	testCases := []struct {
		name   string
		len    int
		expErr bool
	}{
		{name: "empty", len: 0, expErr: true},
		{name: "partial block", len: 15, expErr: true},
		{name: "one block", len: 16},
		{name: "maximum", len: maxNonceBlocks * 16},
		{name: "one block too many", len: (maxNonceBlocks + 1) * 16, expErr: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := pace.decryptNonce(kKdf, make([]byte, tc.len))
			if tc.expErr != (err != nil) {
				t.Fatalf("expected error: %v, got %v", tc.expErr, err)
			}
			if tc.expErr && !strings.Contains(err.Error(), "invalid nonce length") {
				t.Errorf("unexpected error: %v", err)
			}
		})
	}
}

func TestPaceConfigBlockSize(t *testing.T) {
	testCases := []struct {
		oid asn1.ObjectIdentifier
		exp int
	}{
		{oid: oid.OidPaceEcdhGm3DesCbcCbc, exp: 8},
		{oid: oid.OidPaceEcdhGmAesCbcCmac128, exp: 16},
		{oid: oid.OidPaceEcdhCamAesCbcCmac256, exp: 16},
	}

	for _, tc := range testCases {
		paceConfig, err := paceConfigGetByOID(tc.oid)
		if err != nil {
			t.Fatalf("paceConfigGetByOID error: %s", err)
		}
		if got := paceConfig.blockSize(); got != tc.exp {
			t.Errorf("blockSize for %s = %d, expected %d", tc.oid, got, tc.exp)
		}
	}
}

func TestDecryptNonceKeyLengthErr(t *testing.T) {
	pace, err := paceConfigGetByOID(oid.OidPaceEcdhGmAesCbcCmac128)
	if err != nil {
		t.Errorf("paceConfigGetByOID error: %s", err)
	}

	encryptedNonce := utils.HexToBytes("95A3A016522EE98D01E76CB6B98B42C3")
	kKdf := utils.HexToBytes("89DED1B26624EC1E634C1989302849DD00") // 1 byte too long

	_, err = pace.decryptNonce(kKdf, encryptedNonce)
	if err == nil {
		t.Fatalf("Expected error")
	}
}

func TestDoGenericMappingEC(t *testing.T) {
	domainParams := mustStandardisedDomainParams(t, 13) // 0x0D

	s := utils.HexToBytes("3F00C4D39D153F2B2A214A078D899B22")

	var termShared *cryptoutils.EcPoint = cryptoutils.NewEcPoint(
		utils.HexToBytes("60332EF2450B5D247EF6D3868397D398852ED6E8CAF6FFEEF6BF85CA57057FD5"),
		utils.HexToBytes("0840CA7415BAF3E43BD414D35AA4608B93A2CAF3A4E3EA4E82C9C13D03EB7181"))

	mappedG, err := doGenericMappingEC(s, termShared, domainParams.ec)
	if err != nil {
		t.Fatalf("doGenericMappingEC error: %v", err)
	}

	var expMappedG *cryptoutils.EcPoint = cryptoutils.NewEcPoint(
		utils.HexToBytes("8CED63C91426D4F0EB1435E7CB1D74A46723A0AF21C89634F65A9AE87A9265E2"),
		utils.HexToBytes("8C879506743F8611AC33645C5B985C80B5F09A0B83407C1B6A4D857AE76FE522"))

	if !expMappedG.Equal(*mappedG) {
		t.Errorf("Generic Mapping (EC) error")
	}
}

func TestBuild7F49(t *testing.T) {
	domainParams := mustStandardisedDomainParams(t, 13) // 0x0D

	var termPub *cryptoutils.EcPoint = cryptoutils.NewEcPoint(
		utils.HexToBytes("2DB7A64C0355044EC9DF190514C625CBA2CEA48754887122F3A5EF0D5EDD301C"),
		utils.HexToBytes("3556F3B3B186DF10B857B58F6A7EB80F20BA5DC7BE1D43D9BF850149FBB36462"))

	var chipPub *cryptoutils.EcPoint = cryptoutils.NewEcPoint(
		utils.HexToBytes("9E880F842905B8B3181F7AF7CAA9F0EFB743847F44A306D2D28C1D9EC65DF6DB"),
		utils.HexToBytes("7764B22277A2EDDC3C265A9F018F9CB852E111B768B326904B59A0193776F094"))

	rawOID := []byte{0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x04, 0x02, 0x02}

	tifdData := encodePubicKeyTemplate7F49(rawOID, mustEncodePoint(t, domainParams.ec, chipPub))
	ticData := encodePubicKeyTemplate7F49(rawOID, mustEncodePoint(t, domainParams.ec, termPub))

	expTifdData := utils.HexToBytes("7F494F060A04007F000702020402028641049E880F842905B8B3181F7AF7CAA9F0EFB743847F44A306D2D28C1D9EC65DF6DB7764B22277A2EDDC3C265A9F018F9CB852E111B768B326904B59A0193776F094")
	if !bytes.Equal(expTifdData, tifdData) {
		t.Errorf("Incorrect tifd-data\n[Exp] %x\n[Act] %x", expTifdData, tifdData)
	}

	expTicData := utils.HexToBytes("7F494F060A04007F000702020402028641042DB7A64C0355044EC9DF190514C625CBA2CEA48754887122F3A5EF0D5EDD301C3556F3B3B186DF10B857B58F6A7EB80F20BA5DC7BE1D43D9BF850149FBB36462")
	if !bytes.Equal(expTicData, ticData) {
		t.Errorf("Incorrect tic-data\n[Exp] %x\n[Act] %x", expTicData, ticData)
	}

}

func TestSelectPaceConfig(t *testing.T) {
	// NB card-access file has 2 entries.. we test with both in different orders to verify priority based selection
	testCases := []struct {
		cardAccessBytes []byte
		expOid          asn1.ObjectIdentifier
		expIsEcdh       bool
		expEc           *cryptoutils.Curve
	}{
		{
			cardAccessBytes: utils.HexToBytes("31283012060a04007f000702020402040201020201103012060a04007f00070202040604020102020110"),
			expOid:          oid.OidPaceEcdhCamAesCbcCmac256,
			expIsEcdh:       true,
			expEc:           cryptoutils.BrainpoolP384r1(),
		},
		{
			cardAccessBytes: utils.HexToBytes("31283012060a04007f000702020406040201020201103012060a04007f00070202040204020102020110"),
			expOid:          oid.OidPaceEcdhCamAesCbcCmac256,
			expIsEcdh:       true,
			expEc:           cryptoutils.BrainpoolP384r1(),
		},
	}
	for _, tc := range testCases {
		var err error

		var cardAccess *document.CardAccess
		cardAccess, err = document.NewCardAccess(tc.cardAccessBytes)
		if err != nil {
			t.Errorf("Unexpected NewCardAccess() error: %s", err)
		}

		paceConfig, domainParams, err := selectPaceConfig(cardAccess)
		if err != nil {
			t.Fatalf("unexpected selectPaceConfig error: %s", err)
		}

		if !paceConfig.oid.Equal(tc.expOid) {
			t.Errorf("Invalid PACE OID (%s)", paceConfig.oid)
		}

		if (domainParams.isECDH != tc.expIsEcdh) || (domainParams.ec != tc.expEc) {
			t.Errorf("Invaid domain-params (1)")
		}
	}
}

func TestSelectPaceConfigErrors(t *testing.T) {
	testCases := []struct {
		cardAccessBytes []byte
	}{
		{
			// error: card-access file is required
			cardAccessBytes: nil,
		},
		{
			// error: unsupported PACE OIDs
			// took valid example and created invalid OIDs by changing the last part of the OID to 127
			// - NB the first part has to at least match [OidPace] in order to quality as a PACE-Info
			cardAccessBytes: utils.HexToBytes("31283012060a04007f0007020204027f0201020201103012060a04007f0007020204067f020102020110"),
		},
		{
			// error: missing ParameterId
			cardAccessBytes: utils.HexToBytes("3111300F060a04007f00070202040604020102"),
		},
	}
	for _, tc := range testCases {
		var err error
		var cardAccess *document.CardAccess

		if tc.cardAccessBytes != nil {
			cardAccess, err = document.NewCardAccess(tc.cardAccessBytes)
			if err != nil {
				t.Fatalf("Unexpected NewCardAccess() error: %s", err)
			}
		}

		_, _, err = selectPaceConfig(cardAccess)

		if err == nil {
			t.Fatal("Error expected")
		}
	}
}

// An advertised entry this reader can't use must not stop it from using another, supported one
// (ICAO 9303 lets the terminal choose any advertised PACEInfo it supports).
func TestSelectPaceConfigSkipsUnusable(t *testing.T) {
	const (
		camAes256Proprietary = "3012060a04007f00070202040604020102020120" // ECDH-CAM-AES-256, id 32 (proprietary)
		camAes256Rfu         = "3012060a04007f00070202040604020102020103" // ECDH-CAM-AES-256, id 3 (RFU)
		camAes256NoParamId   = "300f060a04007f00070202040604020102"       // ECDH-CAM-AES-256, no ParameterId
		gmAes128Bp256        = "3012060a04007f0007020204020202010202010d" // ECDH-GM-AES-128, id 13 (brainpoolP256r1)
	)

	testCases := []struct {
		name            string
		cardAccessBytes []byte
	}{
		{name: "proprietary params preferred by weighting", cardAccessBytes: utils.HexToBytes("3128" + camAes256Proprietary + gmAes128Bp256)},
		{name: "proprietary params, reversed order", cardAccessBytes: utils.HexToBytes("3128" + gmAes128Bp256 + camAes256Proprietary)},
		{name: "RFU params", cardAccessBytes: utils.HexToBytes("3128" + camAes256Rfu + gmAes128Bp256)},
		{name: "missing ParameterId", cardAccessBytes: utils.HexToBytes("3125" + camAes256NoParamId + gmAes128Bp256)},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			prevLogger := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
			t.Cleanup(func() { slog.SetDefault(prevLogger) })

			cardAccess, err := document.NewCardAccess(tc.cardAccessBytes)
			if err != nil {
				t.Fatalf("Unexpected NewCardAccess() error: %s", err)
			}

			paceConfig, domainParams, err := selectPaceConfig(cardAccess)
			if err != nil {
				t.Fatalf("unexpected selectPaceConfig error: %s", err)
			}

			if !paceConfig.oid.Equal(oid.OidPaceEcdhGmAesCbcCmac128) {
				t.Errorf("Invalid PACE OID (%s)", paceConfig.oid)
			}
			if domainParams.id != 13 {
				t.Errorf("Invalid ParameterId (%d)", domainParams.id)
			}
			if !strings.Contains(logs.String(), "level=WARN msg=\"selectPaceConfig: skipping PACE info\" protocol=0.4.0.127.0.7.2.2.4.6.4") {
				t.Errorf("expected a warning for the skipped CAM entry, got logs:\n%s", logs.String())
			}
		})
	}
}

func TestSelectPaceConfigUnsupportedLocally(t *testing.T) {
	testCases := []struct {
		name            string
		cardAccessBytes []byte
		local           bool
	}{
		{
			// no PACE protocol OID implemented by this reader
			name:            "unknown protocol OIDs",
			cardAccessBytes: utils.HexToBytes("31283012060a04007f0007020204027f0201020201103012060a04007f0007020204067f020102020110"),
			local:           true,
		},
		{
			// ECDH-GM-AES-256 with proprietary domain parameters (id 32)
			name:            "proprietary domain parameters",
			cardAccessBytes: utils.HexToBytes("31143012060A04007F00070202040204020102020120"),
			local:           true,
		},
		{
			// ECDH-GM-AES-256 with standardised but not implemented domain parameters (id 1)
			name:            "domain parameters not implemented",
			cardAccessBytes: utils.HexToBytes("31143012060A04007F00070202040204020102020101"),
			local:           true,
		},
		{
			// ECDH-GM-AES-256 with RFU domain parameters (id 3): chip non-conformance
			name:            "RFU domain parameters",
			cardAccessBytes: utils.HexToBytes("31143012060A04007F00070202040204020102020103"),
			local:           false,
		},
		{
			name:            "missing ParameterId",
			cardAccessBytes: utils.HexToBytes("3111300F060a04007f00070202040604020102"),
			local:           false,
		},
		{
			// ECDH-IM-AES-128 / brainpoolP256r1: PACE-IM is not implemented
			name:            "PACE-IM only",
			cardAccessBytes: utils.HexToBytes("31143012060A04007F0007020204040202010202010D"),
			local:           true,
		},
		{
			// ECDH-CAM-AES-256 / id 32 (proprietary) + ECDH-GM-AES-256 / id 1 (not implemented)
			name:            "several entries, all unsupported locally",
			cardAccessBytes: utils.HexToBytes("31283012060a04007f000702020406040201020201203012060a04007f00070202040204020102020101"),
			local:           true,
		},
		{
			// ECDH-CAM-AES-256 / id 32 (proprietary) + ECDH-GM-AES-256 / id 3 (RFU): the
			// non-conformant entry keeps the overall result failing closed
			name:            "several entries, one non-conformant",
			cardAccessBytes: utils.HexToBytes("31283012060a04007f000702020406040201020201203012060a04007f00070202040204020102020103"),
			local:           false,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			cardAccess, err := document.NewCardAccess(tc.cardAccessBytes)
			if err != nil {
				t.Fatalf("Unexpected NewCardAccess() error: %s", err)
			}

			_, _, err = selectPaceConfig(cardAccess)
			if err == nil {
				t.Fatal("Error expected")
			}
			if got := errors.Is(err, ErrPACEUnsupportedLocally); got != tc.local {
				t.Fatalf("errors.Is(err, ErrPACEUnsupportedLocally) = %v, want %v (err: %s)", got, tc.local, err)
			}
		})
	}
}

func TestDoPaceNoCardAccessFile(t *testing.T) {
	var err error
	var doc document.Document
	var transceiver *iso7816.MockTransceiver = new(iso7816.MockTransceiver)
	var nfc *iso7816.NfcSession = iso7816.NewNfcSession(transceiver)

	var pass *password.Password
	pass, err = password.NewPasswordMrzi("T22000129", "640812", "101031")
	if err != nil {
		t.Errorf("unexpected error: %s", err)
	}

	var pace *Pace = NewPace(nfc, &doc, pass)

	paceResult, paceCamResult, err := pace.DoPACE()
	if err != nil {
		t.Errorf("Unexpected error: %s", err)
	}

	// NB no PaceResult when CardAccess file is missing
	if paceResult != nil {
		t.Errorf("Unexpected PACE result")
	}
	if paceCamResult != nil {
		t.Errorf("Unexpected PACE-CAM result")
	}

	// verify that PACE was not performed (i.e. no secure-messaging)
	if nfc.SM() != nil {
		t.Errorf("Secure-messaging not expected")
	}
}

// PACE test for GM (ECDH) based on worked example in ICAO9303 p11 specs (Appendix G1)
func TestDoPace_GM_ECDH(t *testing.T) {
	logs := testlog.CaptureDebug(t)

	var nfc *iso7816.NfcSession

	{
		var transceiver *iso7816.MockTransceiver = new(iso7816.MockTransceiver)

		// add in expected request/response tuples
		transceiver.AddReqRsp("0022C1A412800A04007F0007020204020283010184010D", "9000")
		transceiver.AddReqRsp("10860000027C0000", "7C12801095A3A016522EE98D01E76CB6B98B42C39000")
		transceiver.AddReqRsp("10860000457C438141047ACF3EFC982EC45565A4B155129EFBC74650DCBFA6362D896FC70262E0C2CC5E544552DCB6725218799115B55C9BAA6D9F6BC3A9618E70C25AF71777A9C4922D00", "7C43824104824FBA91C9CBE26BEF53A0EBE7342A3BF178CEA9F45DE0B70AA601651FBA3F5730D8C879AAA9C9F73991E61B58F4D52EB87A0A0C709A49DC63719363CCD13C549000")
		transceiver.AddReqRsp("10860000457C438341042DB7A64C0355044EC9DF190514C625CBA2CEA48754887122F3A5EF0D5EDD301C3556F3B3B186DF10B857B58F6A7EB80F20BA5DC7BE1D43D9BF850149FBB3646200", "7C438441049E880F842905B8B3181F7AF7CAA9F0EFB743847F44A306D2D28C1D9EC65DF6DB7764B22277A2EDDC3C265A9F018F9CB852E111B768B326904B59A0193776F0949000")
		transceiver.AddReqRsp("008600000C7C0A8508C2B0BD78D94BA86600", "7C0A86083ABB9674BCE93C089000")

		nfc = iso7816.NewNfcSession(transceiver)
	}

	getTestKeyGenEc := func() func(ec *cryptoutils.Curve) (keypair cryptoutils.EcKeypair) {
		var idx int
		return func(ec *cryptoutils.Curve) (keypair cryptoutils.EcKeypair) {
			switch idx {
			case 0:
				keypair = cryptoutils.NewEcKeypair(
					utils.HexToBytes("7F4EF07B9EA82FD78AD689B38D0BC78CF21F249D953BC46F4C6E19259C010F99"),
					utils.HexToBytes("7ACF3EFC982EC45565A4B155129EFBC74650DCBFA6362D896FC70262E0C2CC5E"),
					utils.HexToBytes("544552DCB6725218799115B55C9BAA6D9F6BC3A9618E70C25AF71777A9C4922D"))
			case 1:
				// NB set public-key to dummy value as it should be manually calculated using the mapped generator (Gx/y)
				//    - this way we can test that Gxy is getting propagated from earlier step and flow is working correcvtly
				keypair = cryptoutils.NewEcKeypair(
					utils.HexToBytes("A73FB703AC1436A18E0CFA5ABB3F7BEC7A070E7A6788486BEE230C4A22762595"),
					[]byte{0},
					[]byte{0})
			default:
				t.Fatalf("Invalid key-gen index (idx:%1d)", idx)
			}
			idx++
			return keypair
		}
	}

	var err error
	var doc document.Document

	// PACEInfo: 3012060A 04007F00 07020204 02020201 0202010D
	//				** NB added 3114 to start
	doc.Mf.CardAccess, err = document.NewCardAccess(utils.HexToBytes("31143012060A04007F0007020204020202010202010D"))
	if err != nil {
		t.Errorf("Unexpected error: %s", err)
	}

	// password (MRZ)
	var pass *password.Password
	pass, err = password.NewPasswordMrzi("T22000129", "640812", "101031")
	if err != nil {
		t.Errorf("unexpected error: %s", err)
	}

	var pace *Pace = NewPace(nfc, &doc, pass)

	// override EC key-generator (to ensure predictable keys)
	pace.keyGeneratorEc = fixedKeys(getTestKeyGenEc())

	paceResult, paceCamResult, err := pace.DoPACE()
	if err != nil {
		t.Errorf("Unexpected error: %s", err)
	}
	testlog.AssertNoSecrets(t, logs.String(), map[string]string{
		"password":                           pass.Password,
		"terminal key-agreement private key": "7F4EF07B9EA82FD78AD689B38D0BC78CF21F249D953BC46F4C6E19259C010F99",
		"terminal mapping private key":       "A73FB703AC1436A18E0CFA5ABB3F7BEC7A070E7A6788486BEE230C4A22762595",
		"ksEnc":                              "F5F0E35C0D7161EE6724EE513A0D9A7F",
		"ksMac":                              "FE251C7858B356B24514B3BD5F4297D1",
	})

	// verify Result is as expected
	var expPaceResult *document.PaceResult = &document.PaceResult{Success: true, Oid: oid.OidPaceEcdhGmAesCbcCmac128, ParameterId: 13}
	if !reflect.DeepEqual(paceResult, expPaceResult) {
		t.Errorf("Result differs to expected [Act] %+v [Exp] %+v", paceResult, expPaceResult)
	}
	if paceCamResult != nil {
		t.Errorf("Unexpected PACE-CAM result for GM")
	}

	// verify Secure-Messaging was setup correctly
	{
		smExp, err := iso7816.NewSecureMessaging(cryptoutils.AES, utils.HexToBytes("F5F0E35C0D7161EE6724EE513A0D9A7F"), utils.HexToBytes("FE251C7858B356B24514B3BD5F4297D1"))
		if err != nil {
			t.Errorf("Unexpected error: %s", err)
		}

		var smAct *iso7816.SecureMessaging = nfc.SM().(*iso7816.SecureMessaging)

		// NB SSC should be 0's
		if !smExp.Equal(*smAct) {
			t.Errorf("SecureMessaging differs to expected")
		}
	}
}

// Error-case: modified to reference an invalid standardisedDomainParam (0x0D -> 0xFF )
// PACE test for GM (ECDH) based on worked example in ICAO9303 p11 specs (Appendix G1)
func TestDoPace_GM_ECDH_InvalidDomainParam(t *testing.T) {
	var nfc *iso7816.NfcSession = iso7816.NewNfcSession(&iso7816.StaticTransceiver{})

	var err error
	var doc document.Document

	// PACEInfo: 3012060A 04007F00 07020204 02020201 020201FF
	//				** NB added 3114 to start
	doc.Mf.CardAccess, err = document.NewCardAccess(utils.HexToBytes("31143012060A04007F000702020402020201020201FF"))
	if err != nil {
		t.Errorf("Unexpected error: %s", err)
	}

	// password (MRZ)
	var pass *password.Password
	pass, err = password.NewPasswordMrzi("T22000129", "640812", "101031")
	if err != nil {
		t.Errorf("unexpected error: %s", err)
	}

	var pace *Pace = NewPace(nfc, &doc, pass)

	wantErr := ErrPACEParamUnsupported

	_, _, err = pace.DoPACE()
	if err == nil {
		t.Fatalf("expected error (%v) but got nil", wantErr)
	}
	if !errors.Is(err, wantErr) {
		t.Fatalf("expected error (%v) but got (%v)", wantErr, err)
	}
}

// Error-case: modified to have an invalid password.type
// PACE test for GM (ECDH) based on worked example in ICAO9303 p11 specs (Appendix G1)
func TestDoPace_GM_ECDH_InvalidPasswordType(t *testing.T) {
	var nfc *iso7816.NfcSession = iso7816.NewNfcSession(&iso7816.StaticTransceiver{})

	var err error
	var doc document.Document

	// PACEInfo: 3012060A 04007F00 07020204 02020201 0202010D
	//				** NB added 3114 to start
	doc.Mf.CardAccess, err = document.NewCardAccess(utils.HexToBytes("31143012060A04007F0007020204020202010202010D"))
	if err != nil {
		t.Errorf("Unexpected error: %s", err)
	}

	// password (MRZ)
	var pass *password.Password
	pass, err = password.NewPasswordMrzi("T22000129", "640812", "101031")
	if err != nil {
		t.Errorf("unexpected error: %s", err)
	}
	// update password.type to *INVALID* value
	pass.PasswordType = 99

	var pace *Pace = NewPace(nfc, &doc, pass)

	wantErr := password.ErrPasswordTypeUnsupported

	_, _, err = pace.DoPACE()
	if err == nil {
		t.Fatalf("expected error (%v) but got nil", wantErr)
	}
	if !errors.Is(err, wantErr) {
		t.Fatalf("expected error (%v) but got (%v)", wantErr, err)
	}
}

// PACE test for GM (ECDH) using TDES/CBC (NZ)
func TestDoPace_GM_ECDH_TDES_CBC_NZ(t *testing.T) {
	var nfc *iso7816.NfcSession

	{
		var transceiver *iso7816.MockTransceiver = new(iso7816.MockTransceiver)

		// add in expected request/response tuples
		transceiver.AddReqRsp("0022C1A412800A04007F0007020204020183010184010D", "9000")
		transceiver.AddReqRsp("10860000027c0000", "7c128010b88382812290017af1cc906ff00e7f4d9000")
		transceiver.AddReqRsp("10860000457c438141047706b2b6246ab4612229b8a11212ddba7fea0568c9c0975dee22c0e3dd3a3f0321e8afee836e373b570d24000d56fb195104d486e63321ff8c819dd5ee018dcb00", "7c43824104780b4edec9b926f9f964fad826d9990a667608d96ba7b397ae8609b6533e0d036d148365ddf4e5ff6611c2b62aa17fc9899f327bc929db543e7abd0ee724e4be9000")
		transceiver.AddReqRsp("10860000457c43834104507a0156efae8fb8acc519036c0b2fe0393c878744c7f91878ee4e07a41412ba5c0753d68a44a91e9f57f3f992ab689e6c2065d3b2a27c3658a4fd632931ee3800", "7c438441042dbaf62e6fdfb31eb66f206493b9e7721586f0e5c93754d7bd5a884ca251ee4d720ab539a60561bc46812fa289b58ac69f0c6e32adbaf7241049a31211f80f5b9000")
		transceiver.AddReqRsp("008600000c7c0a85088d7c617d43efe09e00", "7c0a8608cb57047c809079f69000")

		nfc = iso7816.NewNfcSession(transceiver)
	}

	getTestKeyGenEc := func() func(ec *cryptoutils.Curve) (keypair cryptoutils.EcKeypair) {
		var idx int
		return func(ec *cryptoutils.Curve) (keypair cryptoutils.EcKeypair) {
			switch idx {
			case 0:
				keypair = cryptoutils.NewEcKeypair(
					utils.HexToBytes("2808272c0ec20e01a3450030ef32855e9feb5cb17719e985389b1cf47609e69f"),
					utils.HexToBytes("7706b2b6246ab4612229b8a11212ddba7fea0568c9c0975dee22c0e3dd3a3f03"),
					utils.HexToBytes("21e8afee836e373b570d24000d56fb195104d486e63321ff8c819dd5ee018dcb"))
			case 1:
				// NB set public-key to dummy value as it should be manually calculated using the mapped generator (Gx/y)
				//    - this way we can test that Gxy is getting propagated from earlier step and flow is working correcvtly
				keypair = cryptoutils.NewEcKeypair(
					utils.HexToBytes("8f89449052df6c7983750c7b042c3cea12b36819174424c7cd28153f7b70b402"),
					[]byte{0},
					[]byte{0})
			default:
				t.Fatalf("Invalid key-gen index (idx:%1d)", idx)
			}
			idx++
			return keypair
		}
	}

	var err error
	var doc document.Document

	doc.Mf.CardAccess, err = document.NewCardAccess(utils.HexToBytes("31143012060a04007f0007020204020102010202010d"))
	if err != nil {
		t.Errorf("Unexpected error: %s", err)
	}

	// password (MRZ)
	var pass *password.Password
	pass, err = password.NewPasswordMrzi("LM277954", "781214", "271115")
	if err != nil {
		t.Errorf("unexpected error: %s", err)
	}

	var pace *Pace = NewPace(nfc, &doc, pass)

	// override EC key-generator (to ensure predictable keys)
	pace.keyGeneratorEc = fixedKeys(getTestKeyGenEc())

	paceResult, paceCamResult, err := pace.DoPACE()
	if err != nil {
		t.Errorf("Unexpected error: %s", err)
	}

	// verify Result is as expected
	var expPaceResult *document.PaceResult = &document.PaceResult{Success: true, Oid: oid.OidPaceEcdhGm3DesCbcCbc, ParameterId: 13}
	if !reflect.DeepEqual(paceResult, expPaceResult) {
		t.Errorf("Result differs to expected [Act] %+v [Exp] %+v", paceResult, expPaceResult)
	}
	if paceCamResult != nil {
		t.Errorf("Unexpected PACE-CAM result for GM")
	}

	// verify Secure-Messaging was setup correctly
	{
		smExp, err := iso7816.NewSecureMessaging(cryptoutils.TDES, utils.HexToBytes("430e4c8c38dfefaed92067b919a897f8"), utils.HexToBytes("c1bc1f075797b970b5a45e64a764b0cb"))
		if err != nil {
			t.Errorf("Unexpected error: %s", err)
		}

		var smAct *iso7816.SecureMessaging = nfc.SM().(*iso7816.SecureMessaging)

		// NB SSC should be 0's
		if !smExp.Equal(*smAct) {
			t.Errorf("SecureMessaging differs to expected")
		}
	}
}

func TestDoPace_CAM_ECDH_DE(t *testing.T) {
	var nfc *iso7816.NfcSession

	{
		var transceiver *iso7816.MockTransceiver = new(iso7816.MockTransceiver)

		// add in expected request/response tuples
		transceiver.AddReqRsp("0022C1A412800A04007F0007020204060283010184010D", "9000")
		transceiver.AddReqRsp("10860000027c0000", "7c1280109bff93e6ed9f5f9764ec0d783d14fb039000")
		transceiver.AddReqRsp("10860000457c43814104303f340815eea501772393e299a4a6f6694600189c249c63a8513ff3fefa66e346d11970b5f76fb564c3b0e54b215528f647ec5a9ab209cdbe262e763d6119a100", "7c4382410476dc295c4fb14237d87318d70967e25ec45f74d6fd4aff588c90efb3d868f05b450ba6b64967227c2246dbe2905522c8086dac7f3bbe5cf3b192f0a0c2d97ee59000")
		transceiver.AddReqRsp("10860000457c438341048442b191ef5346a6b6dacb6cd5728c4a72f0ca7aecdf7afdfb3ef175e12a6f7c74f509af768b8dbe2cf42d16c1f00714691d78a19cdf1b493390d1173785f2b700", "7c438441042315ae8143f21de15b35f083cfa148c5fcbd9f2eb9dcdc4519bcf337443e79e55b28a5e218fb919c30880d263e469645ff114c46ed29918910be3453527d21649000")
		transceiver.AddReqRsp("008600000c7c0a8508fee088a4d7be1b7f00", "7c3c860819a2b9192e11512a8a30b3ae8830311b1d5605777f47cb4ed028346cd00105d32859de127da3d8398865358f26f08ebe410864eaf6e39f33f3f59000")
		transceiver.AddReqRsp("0ca4020c1d87110147ee2e3bd440fb596167f2bb6cd6395e8e08a105747484314bcf00", "990290008e085f570baddd1002d29000")
		transceiver.AddReqRsp("0cb000000d9701048e085d283ec183cbb99800", "871101d688d27a6d16f03619e76dcb59c1f1ec990290008e08b7df9a5982bb17299000")
		transceiver.AddReqRsp("0cb000040d9701008e08a893fca2cd1cb17d00", "8781e10191b363a7569f49734c418c91ace47aa27886ffd841802c1402793032b9a15568d16bddd290885c7bb6672c459be06fda2464b3ac216272142d6bdc10e60a8d977143e10b095c1066624a3cae65e422a5ad6faf4b2bbbdf3789e11632fda8317d15db2c6d5b1d77ee46e693afecf0bf6cc227d0106fda370f4a43fd70088362869acd7c55fe00a13c5eafa9f11c217d3a872075209d98709aec16b8a70bc1010497eb4eb2867044b8cb6fba76247b8240036aabf3a179c9adbdacf5cf83506effc723b51af2e2b4868f74e2f9aac7ecc29626ad19a75a1d1469f6123c69b9c223990290008e08ea0238ad4096f04d9000")
		transceiver.AddReqRsp("0cb000e30d9701008e085dcb938a53abd87400", "8781e1011c7177d401c84023ee49f0a6813e1af16b43052d4478a78b0af39b329e7a8f4fc101c9f558527c453e2cfa02b5088b4d64a5e8b8d752c9fc64ab419224f5d6f014e327e16c9adcb5e1bb48b41327b858ab4f3b9f281d5a4735529cc69456f1076ceabb7335f649535bdb25900aca7138f44fc47f96528590c5bc271d411c74750843e39fa282e2068c122534380da8c5617d45040854f773c6b47b5929b6272684a1e95bfddb54334380a63907e028710cb92030f83b49fd76fe5392057e52eef9fc6319c4ac400cf1761a45e34f7f3bb7860bcb1bc230ef00a2a011b8ad2c26990290008e08f18d62f004f604ca9000")
		transceiver.AddReqRsp("0cb001c20d9701008e0800aa6a8873a4a4c700", "8781e1019f74944baea5cb9a628b5320379ba84c9dbbbac678dd60e4d50774e7754ad147d9bd9061cbde486061543a924a5c75ebe1fdef7ecf2f470204d8a76c3f3f7868f53b068de3723f148aa36902252399111484ed660d83a8fbc354aa83f68697619e31b14e24860f43050fb0a4dcd9c04f51a388eb3867f6be33b9a2b3852ddf8b25d7fd93fb26531090cda34854c5761d5fea6bf16cd6b27c6c34a1d9f583a48cca4db08389404bb73bd99030afa1163227e70bce4d0325af1f5bdfa2f5f3e062fef1225c9ea8a7420749d765a9e56bc1a0d64d3cf5560f43daa6eb881a9a7cba990290008e08f128f595abf1b1ed9000")
		transceiver.AddReqRsp("0cb002a10d9701008e08f1b21360dd601aaf00", "8781e1012fabf9e0655d7e987fd28a8aeb19c9cadd990d49399799ed1fe465bcea56da9ba3024291d40d23d7f1e00485d71faddc6d8c1382e8028dd22efdcc72ed47663d56d20dd6c4b867956fe0507313083ae7fc54fb46133f184febbe13ad6fd3e2616a1f4a829e75ada1a0e443ca738288f6014be8a7745d8259b089e6bee35bcc4bf5b63db5fdd84244f67eca099213b70a861b4487225aa68af684278fceb4cb809de42be3ee95b0e0d72bcdb0ed47cb56efc264e04a9397a90e81ad1d81efa2d14b2ca8ec7bd997f4b1c1fd344d5dee8589c38b227ca4cb35810060a7cc76403e990290008e083eb47ef4fa82afc99000")
		transceiver.AddReqRsp("0cb003800d9701008e088fd094ae384388ab00", "8781e101cbb19c8fe8b58b15138915c9b8aff2171c3c2894196d91a338add75a221d1cb763910296468d0c7d8bf9058389e50b7ebc5603797d5ecf832fe25291b9ec414d57e5f75f3597523949c721420dd5a55b8b2738795c60a3b1436168d2188d89b47cc60951db4d558935f87b9c075c82e3e9630315a7a2a7f266ed24973c12207e51ef5c11a1e1e897c79366fae1999087d60b78c537b2b18f2219fb38d9a2b244eb58721def8a2532ce889e4c914eb6add938590fab7e5ef23ba576ad11cb6b6ebd5507dc7097c9c77b68f3cd3951bacac1501f18d838899a2f512eb7e914ff06990290008e086dca6ea612bea2fc9000")
		transceiver.AddReqRsp("0cb0045f0d9701008e087f2ab02f493166d400", "8781e1019f92735420bc040cf99cc0191a80cc02e3c5fc899d535ca2e7204a7855de80c1960a71e99c18a8404ac9dee12e85e9339b384d15718325ccb5e8c64e95c04f20e1e2c3786fceb577020599ccbe62c62ed20070007e8287a8a24ea12c6e7a1b08f5cc4ad822dce924c8f9b4926b889018e2b01c3c3c1cee5601cb40176281cdea3a07905b52289b2c0c2817634a3936fb43501dd67febb2a65cc6341340c0f614f14733cc5eb1a989879695cc0ae521c18a557d79e73459c32ff470e7e38e242e8bd36d9ad6f58d1b33e5df10de3d67edeb5d502aa6760d98744c5cb6300f5340990290008e08f04944fffbcf08499000")
		transceiver.AddReqRsp("0cb0053e0d9701008e080244dd4fff79cc5b00", "8781e1013dc2a051c66e2bbc888d65714ed2652039913671c4301483ac9380f803c262ee89de67e544e564a953ab86edac4ab54f77bbc49000784b3cc323b774ec4ebcb397729ca539baa584099b63ceb56a1334debcbefc4fdace029b4c7292c6519492fe31f422cd021fb7c990c1016b3dd1d550f3cd8a443e267fb0a70106d7933b905008042e7937205d6f13fda86a23f3112dc3ea566460797ca2f46e294a3a7f7afd1c8b723e10cc1c7de5b2e0b8008ebf4d086937a6a419e31719e5e33eec5bdb4dd49bc60648ebdad3cc272961311c54cb552fd40b2f3ad0e560616c89d3c61e990290008e08f84dade3511b07149000")
		transceiver.AddReqRsp("0cb0061d0d9701008e08d13c4e86a5c390bc00", "8781e101cfe5947ea65924c874ec477a1d4be1c587093d874482286e9eac15f241c416bbc1f26f93ec71b3212de17c19e071037831a3c6efa7374c66843965a2ceee6f2ffbc5f1c648fe751b978bdb26c94a418afde1eeceb28ce5124ce58c3c0ec96a62a1a383a1494820dd3db166e0a5e6d632a080f29413e733e44996c99f4a03702abd445df84d4bbeb7e4225fd3bc19d3e8517c474c0ad9c3b53f61d6a2569fb4713f097da18b7395697f7fd996a0771d59a2233536e4e8220fbcabea7add966748cbb61efa21f93ff8b11374a699e2acf8a061bb3c815f0648dbcc36d5a3a138f4990290008e08a6fd912653b4be5e9000")
		transceiver.AddReqRsp("0cb006fc0d97014a8e0834b735e4065d97c100", "8751017c668bedae4a7b51f4466d979d2026942ea1f4ae37bcb6e29f0c4b36f3572675ae58c8b9f52ebf35c65c3ae955dc060bebc79b407f7e86d587391d9535c593e5f790939babe21b1436035b2046560d09990290008e0820085b109fb48aad9000")

		nfc = iso7816.NewNfcSession(transceiver)
	}

	getTestKeyGenEc := func() func(ec *cryptoutils.Curve) (keypair cryptoutils.EcKeypair) {
		var idx int
		return func(ec *cryptoutils.Curve) (keypair cryptoutils.EcKeypair) {
			switch idx {
			case 0:
				keypair = cryptoutils.NewEcKeypair(
					utils.HexToBytes("01fd26013f5bc41fad8bb09811e435f16fbe2eb3c2e1d999b0f63da8c3d58bb5"),
					utils.HexToBytes("303f340815eea501772393e299a4a6f6694600189c249c63a8513ff3fefa66e3"),
					utils.HexToBytes("46d11970b5f76fb564c3b0e54b215528f647ec5a9ab209cdbe262e763d6119a1"))
			case 1:
				// NB set public-key to dummy value as it should be manually calculated using the mapped generator (Gx/y)
				//    - this way we can test that Gxy is getting propagated from earlier step and flow is working correcvtly
				keypair = cryptoutils.NewEcKeypair(
					utils.HexToBytes("1fcd3d8ac4fae3960a14fea2925d75add335f13b248eba192358dded93a89552"),
					[]byte{0},
					[]byte{0})
			default:
				t.Fatalf("Invalid key-gen index (idx:%1d)", idx)
			}
			idx++
			return keypair
		}
	}

	var err error
	var doc document.Document

	doc.Mf.CardAccess, err = document.NewCardAccess(utils.HexToBytes("31283012060A04007F0007020204020202010202010D3012060A04007F0007020204060202010202010D"))
	if err != nil {
		t.Errorf("Unexpected error: %s", err)
	}

	// password (MRZ)
	var pass *password.Password
	pass, err = password.NewPasswordMrzi("C4KHNY1PF", "780214", "330315")
	if err != nil {
		t.Errorf("unexpected error: %s", err)
	}

	var pace *Pace = NewPace(nfc, &doc, pass)

	// override EC key-generator (to ensure predictable keys)
	pace.keyGeneratorEc = fixedKeys(getTestKeyGenEc())

	paceResult, paceCamResult, err := pace.DoPACE()
	if err != nil {
		t.Errorf("Unexpected error: %s", err)
	}

	// verify core PACE result fields
	if !paceResult.Success {
		t.Errorf("Expected success")
	}
	if !paceResult.Oid.Equal(oid.OidPaceEcdhCamAesCbcCmac128) {
		t.Errorf("Unexpected OID: %s", paceResult.Oid)
	}
	if paceResult.ParameterId != 13 {
		t.Errorf("Unexpected ParameterId: %d", paceResult.ParameterId)
	}

	// verify PACE-CAM result
	if paceCamResult == nil {
		t.Fatalf("Expected PACE-CAM result")
	}
	if !paceCamResult.Success {
		t.Errorf("Expected PACE-CAM success")
	}

	// verify evidence is populated
	if paceCamResult.Evidence == nil {
		t.Fatalf("Expected evidence to be populated")
	}
	if len(paceCamResult.Evidence.Nonce) == 0 || len(paceCamResult.Evidence.TermMapPri) == 0 ||
		len(paceCamResult.Evidence.ChipMapPub) == 0 || len(paceCamResult.Evidence.TermKaPri) == 0 ||
		len(paceCamResult.Evidence.TermKaPub) == 0 || len(paceCamResult.Evidence.ChipKaPub) == 0 ||
		len(paceCamResult.Evidence.EcadIC) == 0 {
		t.Errorf("Evidence has empty field(s)")
	}
	if !bytes.Equal(paceCamResult.Evidence.TermMapPri, utils.HexToBytes("01fd26013f5bc41fad8bb09811e435f16fbe2eb3c2e1d999b0f63da8c3d58bb5")) {
		t.Errorf("Unexpected TermMapPri")
	}
	if !bytes.Equal(paceCamResult.Evidence.TermKaPri, utils.HexToBytes("1fcd3d8ac4fae3960a14fea2925d75add335f13b248eba192358dded93a89552")) {
		t.Errorf("Unexpected TermKaPri")
	}

	// verify Secure-Messaging state (inc final SSC) is correct
	{
		smExp, err := iso7816.NewSecureMessaging(cryptoutils.AES, utils.HexToBytes("a8e85e938514ec67ae33cda3d43d3c48"), utils.HexToBytes("27f1adeb705a049a305b0c619b14b9b3"))
		if err != nil {
			t.Errorf("Unexpected error: %s", err)
		}

		err = smExp.SetSSC(utils.HexToBytes("00000000000000000000000000000016"))
		if err != nil {
			t.Fatalf("Unexpected error: %s", err)
		}

		var smAct *iso7816.SecureMessaging = nfc.SM().(*iso7816.SecureMessaging)

		if !smExp.Equal(*smAct) {
			t.Errorf("SecureMessaging differs to expected")
		}
	}
}

func TestDecodeDynAuthDataError(t *testing.T) {
	var tag byte = 0x82

	// invalid TLV data
	{
		badTlvData := utils.HexToBytes("0104123456") // indicates len=4, but only has 3 bytes of data
		_, err := decodeDynAuthData(tag, badTlvData)
		if err == nil {
			t.Errorf("expected error for invalid TLV data")
		}
	}

	// missing tag 7C
	{
		noTag7C := utils.HexToBytes("0100") // valid TLV but no 7C tag
		_, err := decodeDynAuthData(tag, noTag7C)
		if err == nil {
			t.Errorf("expected error for missing tag 7C")
		}
	}

	// missing inner tag
	{
		no82 := utils.HexToBytes("7C028000") // 7C containing tag 80 (not 82)
		_, err := decodeDynAuthData(tag, no82)
		if err == nil {
			t.Errorf("expected error for missing inner tag")
		}
	}
}

func TestDoApduMseSetATApduErr(t *testing.T) {
	// NB we expect an error when an APDU error occurs

	var doc document.Document
	var pass password.Password = *password.NewPasswordCan("123456")
	var nfc *iso7816.NfcSession = iso7816.NewNfcSession(&iso7816.StaticTransceiver{}) // force APDU errors!
	var pace *Pace = NewPace(nfc, &doc, &pass)

	paceConfig, err := paceConfigGetByOID(oid.OidPaceEcdhGmAesCbcCmac256)
	if err != nil {
		t.Fatalf("paceConfigGetByOID error: %s", err)
	}

	var domainParams *DomainParams = mustStandardisedDomainParams(t, 13) // Brainpool P256r1

	err = pace.doApduMseSetAT(paceConfig, domainParams)
	// NB we expect an error as we'll get an APDU error
	if err == nil {
		t.Fatalf("error expected")
	}
}

func TestMapNonceGmEcDhApduErr(t *testing.T) {
	// NB we expect an error when an APDU error occurs

	var doc document.Document
	var pass password.Password = *password.NewPasswordCan("123456")
	var nfc *iso7816.NfcSession = iso7816.NewNfcSession(&iso7816.StaticTransceiver{}) // force APDU errors!
	var pace *Pace = NewPace(nfc, &doc, &pass)
	var domainParams *DomainParams = mustStandardisedDomainParams(t, 13) // 13: Brainpool P256r1
	var s []byte = []byte{1, 2, 3, 4}

	_, _, _, _, err := pace.mapNonceGmEcDh(domainParams, s)
	// NB we expect an error as we'll get an APDU error
	if err == nil {
		t.Fatalf("error expected")
	}
}

// A nonce of zero fails the mapping after the chip's mapping key is received, rather than giving
// a generator that doesn't depend on the password.
func TestMapNonceGmEcDhZeroNonce(t *testing.T) {
	domainParams := mustStandardisedDomainParams(t, 13) // 13: Brainpool P256r1
	chipMapPub := mustEncodePoint(t, domainParams.ec, mustBasePoint(t, domainParams.ec))
	rApdu := append(encodeDynAuthData(0x82, chipMapPub), 0x90, 0x00)

	var doc document.Document
	pass := password.NewPasswordCan("123456")
	pace := NewPace(iso7816.NewNfcSession(&iso7816.StaticTransceiver{RApdu: rApdu}), &doc, pass)

	_, _, _, _, err := pace.mapNonceGmEcDh(domainParams, make([]byte, 16))
	if err == nil || !strings.Contains(err.Error(), "nonce is zero") {
		t.Fatalf("expected a zero nonce error, got %v", err)
	}
}

func TestKeyAgreementGmEcDhApduErr(t *testing.T) {
	// NB we expect an error when an APDU error occurs

	var doc document.Document
	var pass password.Password = *password.NewPasswordCan("123456")
	var nfc *iso7816.NfcSession = iso7816.NewNfcSession(&iso7816.StaticTransceiver{}) // force APDU errors!
	var pace *Pace = NewPace(nfc, &doc, &pass)
	var domainParams *DomainParams = mustStandardisedDomainParams(t, 13) // 13: Brainpool P256r1
	var g *cryptoutils.EcPoint = mustDecodeX962EcPoint(t, domainParams.ec, utils.HexToBytes("043d671a984bf1767209f49d46007b1566e5371ceaa1d7e0533ba3b593248bdb1798c2e316163a1be04deefe1eb6362f5ec9d59fc3b7f4cd36029b510bb924ba19"))

	_, _, _, err := pace.keyAgreementGmEcDh(domainParams, g)
	// NB we expect an error as we'll get an APDU error
	if err == nil {
		t.Fatalf("error expected")
	}
}

func TestDoCamEcdhMappingNotCamErr(t *testing.T) {
	// NB we expect an error when the pace-config mapping != CAM

	var doc document.Document
	var pass password.Password = *password.NewPasswordCan("123456")
	var nfc *iso7816.NfcSession = iso7816.NewNfcSession(&iso7816.StaticTransceiver{}) // force APDU errors!
	var pace *Pace = NewPace(nfc, &doc, &pass)
	var domainParams *DomainParams = mustStandardisedDomainParams(t, 13) // 13: Brainpool P256r1
	var pubMapIC *cryptoutils.EcPoint = mustDecodeX962EcPoint(t, domainParams.ec, utils.HexToBytes("043d671a984bf1767209f49d46007b1566e5371ceaa1d7e0533ba3b593248bdb1798c2e316163a1be04deefe1eb6362f5ec9d59fc3b7f4cd36029b510bb924ba19"))
	var ecadIc []byte = []byte{1, 2, 3, 4, 5, 6, 7, 8, 9}

	paceConfig, err := paceConfigGetByOID(oid.OidPaceEcdhGmAesCbcCmac256)
	if err != nil {
		t.Fatalf("paceConfigGetByOID error: %s", err)
	}

	err = pace.doCamEcdh(paceConfig, domainParams, pubMapIC, ecadIc)
	// NB we expect an error
	if err == nil {
		t.Fatalf("error expected")
	}
}

func TestDoCamEcdhMappingNoEcadIcErr(t *testing.T) {
	// NB we expect an error when the ecad-IC is empty

	var doc document.Document
	var pass password.Password = *password.NewPasswordCan("123456")
	var nfc *iso7816.NfcSession = iso7816.NewNfcSession(&iso7816.StaticTransceiver{}) // force APDU errors!
	var pace *Pace = NewPace(nfc, &doc, &pass)
	var domainParams *DomainParams = mustStandardisedDomainParams(t, 13) // 13: Brainpool P256r1
	var pubMapIC *cryptoutils.EcPoint = mustDecodeX962EcPoint(t, domainParams.ec, utils.HexToBytes("043d671a984bf1767209f49d46007b1566e5371ceaa1d7e0533ba3b593248bdb1798c2e316163a1be04deefe1eb6362f5ec9d59fc3b7f4cd36029b510bb924ba19"))
	var ecadIc []byte = []byte{} // NB empty ecad-IC (will trigger error)

	paceConfig, err := paceConfigGetByOID(oid.OidPaceEcdhCamAesCbcCmac256)
	if err != nil {
		t.Fatalf("paceConfigGetByOID error: %s", err)
	}

	err = pace.doCamEcdh(paceConfig, domainParams, pubMapIC, ecadIc)
	// NB we expect an error
	if err == nil {
		t.Fatalf("error expected")
	}
}

// encryptCaIC encrypts caIC as a chip does in the PACE-CAM mutual authentication response.
func encryptCaIC(t *testing.T, cipherAlg cryptoutils.BlockCipherAlg, ksEnc, caIC []byte) []byte {
	t.Helper()
	block, err := cryptoutils.CipherForKey(cipherAlg, ksEnc)
	if err != nil {
		t.Fatal(err)
	}
	iv := make([]byte, block.BlockSize())
	block.Encrypt(iv, bytes.Repeat([]byte{0xff}, block.BlockSize()))
	ecadIC, err := cryptoutils.CryptCBC(block, iv, cryptoutils.ISO9797Method2Pad(caIC, block.BlockSize()), true)
	if err != nil {
		t.Fatal(err)
	}
	return ecadIC
}

// A CA_IC longer than the group order is rejected before it is used as a scalar.
func TestDoCamEcdhRejectsLongCaIC(t *testing.T) {
	var doc document.Document
	var pass password.Password = *password.NewPasswordCan("123456")
	nfc := iso7816.NewNfcSession(&iso7816.StaticTransceiver{})
	ksEnc := bytes.Repeat([]byte{0x11}, 32)
	sm, err := iso7816.NewSecureMessaging(cryptoutils.AES, ksEnc, bytes.Repeat([]byte{0x22}, 32))
	if err != nil {
		t.Fatal(err)
	}
	nfc.SetSecureMessaging(sm)
	pace := NewPace(nfc, &doc, &pass)
	domainParams := mustStandardisedDomainParams(t, 13) // 13: Brainpool P256r1
	pubMapIC := mustDecodeX962EcPoint(t, domainParams.ec, utils.HexToBytes("043d671a984bf1767209f49d46007b1566e5371ceaa1d7e0533ba3b593248bdb1798c2e316163a1be04deefe1eb6362f5ec9d59fc3b7f4cd36029b510bb924ba19"))

	paceConfig, err := paceConfigGetByOID(oid.OidPaceEcdhCamAesCbcCmac256)
	if err != nil {
		t.Fatalf("paceConfigGetByOID error: %s", err)
	}

	ecadIC := encryptCaIC(t, cryptoutils.AES, ksEnc, bytes.Repeat([]byte{0x01}, 33))
	err = pace.doCamEcdh(paceConfig, domainParams, pubMapIC, ecadIC)
	if err == nil || !strings.Contains(err.Error(), "CA_IC") {
		t.Fatalf("expected a CA_IC length error, got %v", err)
	}
}

func TestGetNonceApduErr(t *testing.T) {
	// NB we expect an error when an APDU error occurs

	var doc document.Document
	var pass password.Password = *password.NewPasswordCan("123456")
	var nfc *iso7816.NfcSession = iso7816.NewNfcSession(&iso7816.StaticTransceiver{}) // force APDU errors!
	var pace *Pace = NewPace(nfc, &doc, &pass)

	paceConfig, err := paceConfigGetByOID(oid.OidPaceEcdhGmAesCbcCmac256)
	if err != nil {
		t.Fatalf("paceConfigGetByOID error: %s", err)
	}

	var kKdf []byte = make([]byte, 10)

	_, err = pace.getNonce(paceConfig, kKdf)
	if err == nil {
		t.Errorf("Expected error")
	}
}

// deCamRecording is a full recorded PACE-CAM session with a DE ID card (C-APDU, R-APDU hex): MSE:Set AT,
// the four GENERAL AUTHENTICATE steps, then reading EF.CardSecurity under the new secure messaging.
var deCamRecording = [][2]string{
	{"0022C1A412800A04007F0007020204060283010184010D", "9000"},
	{"10860000027c0000", "7c1280109bff93e6ed9f5f9764ec0d783d14fb039000"},
	{"10860000457c43814104303f340815eea501772393e299a4a6f6694600189c249c63a8513ff3fefa66e346d11970b5f76fb564c3b0e54b215528f647ec5a9ab209cdbe262e763d6119a100", "7c4382410476dc295c4fb14237d87318d70967e25ec45f74d6fd4aff588c90efb3d868f05b450ba6b64967227c2246dbe2905522c8086dac7f3bbe5cf3b192f0a0c2d97ee59000"},
	{"10860000457c438341048442b191ef5346a6b6dacb6cd5728c4a72f0ca7aecdf7afdfb3ef175e12a6f7c74f509af768b8dbe2cf42d16c1f00714691d78a19cdf1b493390d1173785f2b700", "7c438441042315ae8143f21de15b35f083cfa148c5fcbd9f2eb9dcdc4519bcf337443e79e55b28a5e218fb919c30880d263e469645ff114c46ed29918910be3453527d21649000"},
	{"008600000c7c0a8508fee088a4d7be1b7f00", "7c3c860819a2b9192e11512a8a30b3ae8830311b1d5605777f47cb4ed028346cd00105d32859de127da3d8398865358f26f08ebe410864eaf6e39f33f3f59000"},
	{"0ca4020c1d87110147ee2e3bd440fb596167f2bb6cd6395e8e08a105747484314bcf00", "990290008e085f570baddd1002d29000"},
	{"0cb000000d9701048e085d283ec183cbb99800", "871101d688d27a6d16f03619e76dcb59c1f1ec990290008e08b7df9a5982bb17299000"},
	{"0cb000040d9701008e08a893fca2cd1cb17d00", "8781e10191b363a7569f49734c418c91ace47aa27886ffd841802c1402793032b9a15568d16bddd290885c7bb6672c459be06fda2464b3ac216272142d6bdc10e60a8d977143e10b095c1066624a3cae65e422a5ad6faf4b2bbbdf3789e11632fda8317d15db2c6d5b1d77ee46e693afecf0bf6cc227d0106fda370f4a43fd70088362869acd7c55fe00a13c5eafa9f11c217d3a872075209d98709aec16b8a70bc1010497eb4eb2867044b8cb6fba76247b8240036aabf3a179c9adbdacf5cf83506effc723b51af2e2b4868f74e2f9aac7ecc29626ad19a75a1d1469f6123c69b9c223990290008e08ea0238ad4096f04d9000"},
	{"0cb000e30d9701008e085dcb938a53abd87400", "8781e1011c7177d401c84023ee49f0a6813e1af16b43052d4478a78b0af39b329e7a8f4fc101c9f558527c453e2cfa02b5088b4d64a5e8b8d752c9fc64ab419224f5d6f014e327e16c9adcb5e1bb48b41327b858ab4f3b9f281d5a4735529cc69456f1076ceabb7335f649535bdb25900aca7138f44fc47f96528590c5bc271d411c74750843e39fa282e2068c122534380da8c5617d45040854f773c6b47b5929b6272684a1e95bfddb54334380a63907e028710cb92030f83b49fd76fe5392057e52eef9fc6319c4ac400cf1761a45e34f7f3bb7860bcb1bc230ef00a2a011b8ad2c26990290008e08f18d62f004f604ca9000"},
	{"0cb001c20d9701008e0800aa6a8873a4a4c700", "8781e1019f74944baea5cb9a628b5320379ba84c9dbbbac678dd60e4d50774e7754ad147d9bd9061cbde486061543a924a5c75ebe1fdef7ecf2f470204d8a76c3f3f7868f53b068de3723f148aa36902252399111484ed660d83a8fbc354aa83f68697619e31b14e24860f43050fb0a4dcd9c04f51a388eb3867f6be33b9a2b3852ddf8b25d7fd93fb26531090cda34854c5761d5fea6bf16cd6b27c6c34a1d9f583a48cca4db08389404bb73bd99030afa1163227e70bce4d0325af1f5bdfa2f5f3e062fef1225c9ea8a7420749d765a9e56bc1a0d64d3cf5560f43daa6eb881a9a7cba990290008e08f128f595abf1b1ed9000"},
	{"0cb002a10d9701008e08f1b21360dd601aaf00", "8781e1012fabf9e0655d7e987fd28a8aeb19c9cadd990d49399799ed1fe465bcea56da9ba3024291d40d23d7f1e00485d71faddc6d8c1382e8028dd22efdcc72ed47663d56d20dd6c4b867956fe0507313083ae7fc54fb46133f184febbe13ad6fd3e2616a1f4a829e75ada1a0e443ca738288f6014be8a7745d8259b089e6bee35bcc4bf5b63db5fdd84244f67eca099213b70a861b4487225aa68af684278fceb4cb809de42be3ee95b0e0d72bcdb0ed47cb56efc264e04a9397a90e81ad1d81efa2d14b2ca8ec7bd997f4b1c1fd344d5dee8589c38b227ca4cb35810060a7cc76403e990290008e083eb47ef4fa82afc99000"},
	{"0cb003800d9701008e088fd094ae384388ab00", "8781e101cbb19c8fe8b58b15138915c9b8aff2171c3c2894196d91a338add75a221d1cb763910296468d0c7d8bf9058389e50b7ebc5603797d5ecf832fe25291b9ec414d57e5f75f3597523949c721420dd5a55b8b2738795c60a3b1436168d2188d89b47cc60951db4d558935f87b9c075c82e3e9630315a7a2a7f266ed24973c12207e51ef5c11a1e1e897c79366fae1999087d60b78c537b2b18f2219fb38d9a2b244eb58721def8a2532ce889e4c914eb6add938590fab7e5ef23ba576ad11cb6b6ebd5507dc7097c9c77b68f3cd3951bacac1501f18d838899a2f512eb7e914ff06990290008e086dca6ea612bea2fc9000"},
	{"0cb0045f0d9701008e087f2ab02f493166d400", "8781e1019f92735420bc040cf99cc0191a80cc02e3c5fc899d535ca2e7204a7855de80c1960a71e99c18a8404ac9dee12e85e9339b384d15718325ccb5e8c64e95c04f20e1e2c3786fceb577020599ccbe62c62ed20070007e8287a8a24ea12c6e7a1b08f5cc4ad822dce924c8f9b4926b889018e2b01c3c3c1cee5601cb40176281cdea3a07905b52289b2c0c2817634a3936fb43501dd67febb2a65cc6341340c0f614f14733cc5eb1a989879695cc0ae521c18a557d79e73459c32ff470e7e38e242e8bd36d9ad6f58d1b33e5df10de3d67edeb5d502aa6760d98744c5cb6300f5340990290008e08f04944fffbcf08499000"},
	{"0cb0053e0d9701008e080244dd4fff79cc5b00", "8781e1013dc2a051c66e2bbc888d65714ed2652039913671c4301483ac9380f803c262ee89de67e544e564a953ab86edac4ab54f77bbc49000784b3cc323b774ec4ebcb397729ca539baa584099b63ceb56a1334debcbefc4fdace029b4c7292c6519492fe31f422cd021fb7c990c1016b3dd1d550f3cd8a443e267fb0a70106d7933b905008042e7937205d6f13fda86a23f3112dc3ea566460797ca2f46e294a3a7f7afd1c8b723e10cc1c7de5b2e0b8008ebf4d086937a6a419e31719e5e33eec5bdb4dd49bc60648ebdad3cc272961311c54cb552fd40b2f3ad0e560616c89d3c61e990290008e08f84dade3511b07149000"},
	{"0cb0061d0d9701008e08d13c4e86a5c390bc00", "8781e101cfe5947ea65924c874ec477a1d4be1c587093d874482286e9eac15f241c416bbc1f26f93ec71b3212de17c19e071037831a3c6efa7374c66843965a2ceee6f2ffbc5f1c648fe751b978bdb26c94a418afde1eeceb28ce5124ce58c3c0ec96a62a1a383a1494820dd3db166e0a5e6d632a080f29413e733e44996c99f4a03702abd445df84d4bbeb7e4225fd3bc19d3e8517c474c0ad9c3b53f61d6a2569fb4713f097da18b7395697f7fd996a0771d59a2233536e4e8220fbcabea7add966748cbb61efa21f93ff8b11374a699e2acf8a061bb3c815f0648dbcc36d5a3a138f4990290008e08a6fd912653b4be5e9000"},
	{"0cb006fc0d97014a8e0834b735e4065d97c100", "8751017c668bedae4a7b51f4466d979d2026942ea1f4ae37bcb6e29f0c4b36f3572675ae58c8b9f52ebf35c65c3ae955dc060bebc79b407f7e86d587391d9535c593e5f790939babe21b1436035b2046560d09990290008e0820085b109fb48aad9000"},
}

var deCamCardAccessBytes = utils.HexToBytes("31283012060A04007F0007020204020202010202010D3012060A04007F0007020204060202010202010D")

// terminal ephemeral private keys from the recorded session: mapping, then key agreement
var (
	deCamTermMapPri = utils.HexToBytes("01fd26013f5bc41fad8bb09811e435f16fbe2eb3c2e1d999b0f63da8c3d58bb5")
	deCamTermKaPri  = utils.HexToBytes("1fcd3d8ac4fae3960a14fea2925d75add335f13b248eba192358dded93a89552")
)

func deCamTransceiver() *iso7816.MockTransceiver {
	var transceiver iso7816.MockTransceiver
	for _, reqRsp := range deCamRecording {
		transceiver.AddReqRsp(reqRsp[0], reqRsp[1])
	}
	return &transceiver
}

// newDeCamPace sets up PACE for the recorded DE session over transceiver, with the terminal's
// ephemeral keys fixed to the recorded ones.
func newDeCamPace(tb testing.TB, transceiver iso7816.Transceiver, cardAccess *document.CardAccess) (*Pace, *document.Document) {
	tb.Helper()

	var doc document.Document
	doc.Mf.CardAccess = cardAccess

	pass, err := password.NewPasswordMrzi("C4KHNY1PF", "780214", "330315")
	if err != nil {
		tb.Fatalf("unexpected error: %s", err)
	}

	var idx int
	keyGenEc := func(ec *cryptoutils.Curve) (keypair cryptoutils.EcKeypair) {
		if idx == 0 {
			// the public key is derived on the requested curve, as the real generator does, so a
			// fuzzed CardAccess selecting other domain parameters still gets a valid point
			keypair = cryptoutils.EcKeypair{Pri: deCamTermMapPri, Pub: mustScalarBaseMult(tb, ec, deCamTermMapPri)}
		} else {
			// NB public key is a dummy as PACE derives it from the mapped generator
			keypair = cryptoutils.NewEcKeypair(deCamTermKaPri, []byte{0}, []byte{0})
		}
		idx++
		return keypair
	}

	pace := NewPace(iso7816.NewNfcSession(transceiver), &doc, pass)
	pace.keyGeneratorEc = fixedKeys(keyGenEc)

	return pace, &doc
}

func TestDoPaceRejectsEqualKeyAgreementPublicKeys(t *testing.T) {
	cardAccess, err := document.NewCardAccess(deCamCardAccessBytes)
	if err != nil {
		t.Fatal(err)
	}
	var chip iso7816.MockTransceiver
	for _, pair := range deCamRecording[:3] {
		chip.AddReqRsp(pair[0], pair[1])
	}
	// Return the recorded terminal key (tag 83) as the chip key (tag 84).
	request := deCamRecording[3][0]
	cApdu := utils.HexToBytes(request) // short APDU: CLA INS P1 P2 Lc data Le
	nodes, err := tlv.Decode(cApdu[5 : 5+int(cApdu[4])])
	if err != nil {
		t.Fatal(err)
	}
	key := nodes.NodeByTag(0x7C).NodeByTag(0x83).Value()
	if len(key) == 0 {
		t.Fatal("recorded key-agreement request has no terminal key (tag 83)")
	}
	rsp := tlv.NewTlvConstructedNode(0x7C).AddChild(tlv.NewTlvSimpleNode(0x84, key)).Encode()
	chip.AddReqRsp(request, utils.BytesToHex(rsp)+"9000")
	p, _ := newDeCamPace(t, &chip, cardAccess)
	result, cam, err := p.DoPACE()
	if err == nil || !strings.Contains(err.Error(), "[keyAgreementGmEcDh] terminal and chip public-keys must not be the same") {
		t.Fatalf("expected equal key-agreement keys to be rejected, got %v", err)
	}
	if result == nil || result.Success || cam != nil || p.nfcSession.SM() != nil {
		t.Fatal("failed key agreement established PACE, CAM evidence, or secure messaging")
	}
}

func TestDoPaceRejectsFailedHandshakeExchange(t *testing.T) {
	for _, tc := range []struct {
		name            string
		step            int
		response, cause string
	}{
		{"invalid nonce ciphertext length", 1, "7C038001009000", "[getNonce] decryptNonce error"},
		{"invalid key agreement point", 3, "7C038401049000", "unable to decode X9.62 EC point"},
		{"chip rejects final token exchange", 4, "6300", "[GeneralAuthenticate] DoAPDU bad rApdu status: 6300"},
		{"missing chip token", 4, "7C009000", "missing tag 86 within 7C"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			access, err := document.NewCardAccess(deCamCardAccessBytes)
			if err != nil {
				t.Fatal(err)
			}
			var chip iso7816.MockTransceiver
			for _, exchange := range deCamRecording[:tc.step] {
				chip.AddReqRsp(exchange[0], exchange[1])
			}
			chip.AddReqRsp(deCamRecording[tc.step][0], tc.response)
			p, _ := newDeCamPace(t, &chip, access)
			result, cam, err := p.DoPACE()
			if err == nil || !strings.Contains(err.Error(), tc.cause) {
				t.Fatalf("expected %q, got %v", tc.cause, err)
			}
			if result == nil || result.Success || cam != nil || p.nfcSession.SM() != nil {
				t.Fatal("failed handshake produced success, CAM evidence, or secure messaging")
			}
			if got := len(p.nfcSession.ApduLog().Entries); got != tc.step+1 {
				t.Fatalf("sent %d APDUs, want %d through the failed exchange", got, tc.step+1)
			}
		})
	}
}

func TestDoPaceCamMissingEncryptedChipData(t *testing.T) {
	cardAccess, err := document.NewCardAccess(deCamCardAccessBytes)
	if err != nil {
		t.Fatal(err)
	}
	var chip iso7816.MockTransceiver
	for _, pair := range deCamRecording[:4] {
		chip.AddReqRsp(pair[0], pair[1])
	}
	// The recorded chip token is valid, but the response omits the CAM data.
	chip.AddReqRsp(deCamRecording[4][0], "7c0a860819a2b9192e11512a9000")
	p, _ := newDeCamPace(t, &chip, cardAccess)
	result, cam, err := p.DoPACE()
	if err == nil || !strings.Contains(err.Error(), "Tag:8A") {
		t.Fatalf("expected missing CAM data error, got %v", err)
	}
	if result == nil || result.Success || cam != nil || p.nfcSession.SM() != nil {
		t.Fatal("missing CAM data established PACE, CAM evidence, or secure messaging")
	}
}

func TestDoPaceCamRejectsInvalidChipData(t *testing.T) {
	for _, tc := range []struct {
		name           string
		tokenResponse  string
		badStaticPoint bool
		wantErr        string
	}{
		{"invalid static public point", deCamRecording[4][1], true, "unable to decode X9.62 EC point"},
		// Keep the recorded authentication token and shorten tag 8A to one ciphertext byte.
		{"incomplete ciphertext block", "7c0d860819a2b9192e11512a8a01019000", false, "[decryptEcadIC] CryptCBC error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			recorded, _ := setupDeCamEvidence(t)
			if tc.badStaticPoint {
				keys := deCaPubKeyInfos(t, recorded)[:1]
				keys[0].ChipAuthenticationPublicKey.SubjectPublicKey = asn1.BitString{Bytes: []byte{0x04}, BitLength: 8}
				recorded.Mf.CardSecurity.SecurityInfos.ChipAuthPubKeyInfos = keys
			}
			var chip iso7816.MockTransceiver
			for _, exchange := range deCamRecording[:4] {
				chip.AddReqRsp(exchange[0], exchange[1])
			}
			chip.AddReqRsp(deCamRecording[4][0], tc.tokenResponse)
			p, doc := newDeCamPace(t, &chip, recorded.Mf.CardAccess)
			doc.Mf.CardSecurity = recorded.Mf.CardSecurity
			result, cam, err := p.DoPACE()
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("DoPACE error = %v, want %q", err, tc.wantErr)
			}
			if result == nil || result.Success || cam != nil {
				t.Fatalf("expected unsuccessful PACE without CAM evidence, got result %v, CAM %v", result, cam)
			}
			if p.nfcSession.SM() != nil {
				t.Fatal("keys from the failed PACE left installed")
			}
		})
	}
}

func TestDoPaceCamRejectsMappingKeyMismatch(t *testing.T) {
	recorded, _ := setupDeCamEvidence(t)
	keys := deCaPubKeyInfos(t, recorded)
	// The generic CA key uses the same curve but cannot confirm the recorded CAM mapping.
	recorded.Mf.CardSecurity.SecurityInfos.ChipAuthPubKeyInfos = keys[1:]
	p, doc := newDeCamPace(t, deCamTransceiver(), recorded.Mf.CardAccess)
	doc.Mf.CardSecurity = recorded.Mf.CardSecurity
	result, cam, err := p.DoPACE()
	if err == nil || !strings.Contains(err.Error(), "PACE CAM verification failed") {
		t.Fatalf("expected CAM mapping-key mismatch, got %v", err)
	}
	if result == nil || result.Success || cam != nil || p.nfcSession.SM() != nil {
		t.Fatal("mapping-key mismatch produced successful PACE, CAM evidence, or secure messaging")
	}
}

func TestDoPaceIncorrectChipToken(t *testing.T) {
	logs := testlog.CaptureDebug(t)
	cardAccess, err := document.NewCardAccess(deCamCardAccessBytes)
	if err != nil {
		t.Fatal(err)
	}
	var transceiver iso7816.MockTransceiver
	for _, pair := range deCamRecording[:4] {
		transceiver.AddReqRsp(pair[0], pair[1])
	}
	const receivedToken = "0102030405060708"
	transceiver.AddReqRsp(deCamRecording[4][0], "7c0a8608"+receivedToken+"9000")
	p, _ := newDeCamPace(t, &transceiver, cardAccess)
	_, _, err = p.DoPACE()
	if err == nil || !strings.Contains(err.Error(), "Incorrect TIC") {
		t.Fatal("expected chip token verification to fail")
	}
	testlog.AssertNoSecrets(t, logs.String()+"\n"+err.Error(), map[string]string{
		"expected chip token": "19a2b9192e11512a",
		"received chip token": receivedToken,
	})
}

func setupDeCamEvidence(t testing.TB) (*document.Document, *document.PaceCamEvidence) {
	t.Helper()

	cardAccess, err := document.NewCardAccess(deCamCardAccessBytes)
	if err != nil {
		t.Fatalf("Unexpected error: %s", err)
	}

	pace, doc := newDeCamPace(t, deCamTransceiver(), cardAccess)

	_, paceCamResult, err := pace.DoPACE()
	if err != nil {
		t.Fatalf("Unexpected error: %s", err)
	}
	if paceCamResult == nil || paceCamResult.Evidence == nil {
		t.Fatalf("Evidence is nil")
	}

	return doc, paceCamResult.Evidence
}

func TestVerifyEvidence(t *testing.T) {
	doc, evidence := setupDeCamEvidence(t)

	result, err := VerifyEvidence(doc, evidence)
	if err != nil {
		t.Fatalf("Unexpected error: %s", err)
	}

	if !result.Success {
		t.Errorf("Expected success")
	}
	if result.Evidence != evidence {
		t.Errorf("Expected evidence to be passed through")
	}
}

// PACE-CAM must verify against the same document when EF.CardSecurity presents the generic
// Chip Authentication key before the CAM key, which the domain parameters cannot distinguish
func TestVerifyEvidenceGenericCaKeyFirst(t *testing.T) {
	doc, evidence := setupDeCamEvidence(t)

	caPubKeyInfos := deCaPubKeyInfos(t, doc)
	caPubKeyInfos[0], caPubKeyInfos[1] = caPubKeyInfos[1], caPubKeyInfos[0]

	result, err := VerifyEvidence(doc, evidence)
	if err != nil {
		t.Fatalf("Unexpected error: %s", err)
	}

	if !result.Success {
		t.Errorf("Expected success")
	}
}

func TestVerifyEvidenceFiltersUnrelatedCAMKeys(t *testing.T) {
	doc, evidence := setupDeCamEvidence(t)
	infos := doc.Mf.CardSecurity.SecurityInfos
	keys := deCaPubKeyInfos(t, doc)
	cam := keys[0]
	// Use the generic key's different point so selecting either distractor fails verification.
	otherType, otherCurve := keys[1], keys[1]
	otherType.ChipAuthenticationPublicKey.Algorithm.Algorithm = oid.OidRsaEncryption
	otherCurve.ChipAuthenticationPublicKey.Algorithm.Parameters.Bytes = []byte{12}
	otherType.KeyId, otherCurve.KeyId = cam.KeyId, cam.KeyId

	infos.ChipAuthPubKeyInfos = []document.ChipAuthenticationPublicKeyInfo{otherType, otherCurve, cam}
	result, err := VerifyEvidence(doc, evidence)
	if err != nil || result == nil || !result.Success {
		t.Fatalf("CAM key after unrelated keys failed: %v", err)
	}
	infos.ChipAuthPubKeyInfos = infos.ChipAuthPubKeyInfos[:2]
	result, err = VerifyEvidence(doc, evidence)
	if result != nil || err == nil || !strings.Contains(err.Error(), "Unable to get Public-Key for CAM") {
		t.Fatalf("expected missing CAM key, got result %v, error %v", result, err)
	}
}

func TestVerifyEvidenceNilEvidence(t *testing.T) {
	doc, _ := setupDeCamEvidence(t)

	_, err := VerifyEvidence(doc, nil)
	if err == nil {
		t.Fatalf("Expected error")
	}
}

func TestVerifyEvidenceEmptyField(t *testing.T) {
	doc, evidence := setupDeCamEvidence(t)

	tampered := *evidence
	tampered.Nonce = nil
	_, err := VerifyEvidence(doc, &tampered)
	if err == nil {
		t.Fatalf("Expected error for empty Nonce")
	}
}

func TestVerifyEvidenceOversizedField(t *testing.T) {
	doc, evidence := setupDeCamEvidence(t)

	oversized := make([]byte, maxEvidenceFieldLen+1)
	for _, tc := range []struct {
		name         string
		setOversized func(*document.PaceCamEvidence)
	}{
		{"Nonce", func(e *document.PaceCamEvidence) { e.Nonce = oversized }},
		{"TermMapPri", func(e *document.PaceCamEvidence) { e.TermMapPri = oversized }},
		{"TermMapPub", func(e *document.PaceCamEvidence) { e.TermMapPub = oversized }},
		{"ChipMapPub", func(e *document.PaceCamEvidence) { e.ChipMapPub = oversized }},
		{"TermKaPri", func(e *document.PaceCamEvidence) { e.TermKaPri = oversized }},
		{"TermKaPub", func(e *document.PaceCamEvidence) { e.TermKaPub = oversized }},
		{"ChipKaPub", func(e *document.PaceCamEvidence) { e.ChipKaPub = oversized }},
		{"EcadIC", func(e *document.PaceCamEvidence) { e.EcadIC = oversized }},
	} {
		t.Run("oversized "+tc.name, func(t *testing.T) {
			input := *evidence
			tc.setOversized(&input)
			result, err := VerifyEvidence(doc, &input)
			if result != nil || err == nil || !strings.Contains(err.Error(), "evidence field exceeds maximum length") {
				t.Fatalf("expected field size error and nil result, got result %v, err %v", result, err)
			}
		})
	}
}

// Scalars longer than any genuine capture are rejected before the curve code uses them.
func TestVerifyEvidenceRejectsLongScalars(t *testing.T) {
	doc, evidence := setupDeCamEvidence(t)

	paceConfig, err := paceConfigGetByOID(evidence.PaceOid)
	if err != nil {
		t.Fatal(err)
	}
	domainParams := mustStandardisedDomainParams(t, evidence.ParameterId)
	orderLen := (domainParams.ec.OrderBits() + 7) / 8

	// EcadIC re-encrypted to hold a CA_IC one byte longer than the group order.
	chipKaPub := mustDecodeX962EcPoint(t, domainParams.ec, evidence.ChipKaPub)
	sharedSecret, err := domainParams.ec.SharedSecret(evidence.TermKaPri, chipKaPub)
	if err != nil {
		t.Fatal(err)
	}
	ksEnc := cryptoutils.KDF(sharedSecret, cryptoutils.KDF_COUNTER_KSENC, paceConfig.cipher, paceConfig.keyLengthBits)
	longCaIC := encryptCaIC(t, paceConfig.cipher, ksEnc, bytes.Repeat([]byte{0x01}, orderLen+1))

	for _, tc := range []struct {
		name   string
		modify func(*document.PaceCamEvidence)
	}{
		{"Nonce", func(e *document.PaceCamEvidence) { e.Nonce = make([]byte, (maxNonceBlocks+1)*16) }},
		{"TermMapPri", func(e *document.PaceCamEvidence) { e.TermMapPri = append([]byte{0x00}, e.TermMapPri...) }},
		{"TermKaPri", func(e *document.PaceCamEvidence) { e.TermKaPri = append([]byte{0x00}, e.TermKaPri...) }},
		{"CA_IC", func(e *document.PaceCamEvidence) { e.EcadIC = longCaIC }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := *evidence
			tc.modify(&input)
			result, err := VerifyEvidence(doc, &input)
			if result != nil || err == nil || !strings.Contains(err.Error(), tc.name+":") {
				t.Fatalf("expected a %s length error and nil result, got result %v, err %v", tc.name, result, err)
			}
		})
	}
}

func TestVerifyEvidenceRejectsZeroNonce(t *testing.T) {
	doc, evidence := setupDeCamEvidence(t)

	input := *evidence
	input.Nonce = make([]byte, len(evidence.Nonce))
	result, err := VerifyEvidence(doc, &input)
	if result != nil || err == nil || !strings.Contains(err.Error(), "nonce is zero") {
		t.Fatalf("expected a zero nonce error and nil result, got result %v, err %v", result, err)
	}
}

// A nonce of zero modulo the group order would make the mapped generator independent of the
// password.
func TestDoGenericMappingECRejectsZeroNonce(t *testing.T) {
	domainParams := mustStandardisedDomainParams(t, 13)
	H := mustBasePoint(t, domainParams.ec)

	for _, s := range [][]byte{make([]byte, 16), domainParams.ec.Order().Bytes()} {
		if _, err := doGenericMappingEC(s, H, domainParams.ec); err == nil {
			t.Errorf("expected an error for nonce %x", s)
		}
	}
}

func TestVerifyEvidenceNilCardSecurity(t *testing.T) {
	_, evidence := setupDeCamEvidence(t)

	var doc document.Document
	_, err := VerifyEvidence(&doc, evidence)
	if err == nil {
		t.Fatalf("Expected error for nil CardSecurity")
	}
}

func TestVerifyEvidenceNonCamOid(t *testing.T) {
	doc, evidence := setupDeCamEvidence(t)

	tampered := *evidence
	tampered.PaceOid = oid.OidPaceEcdhGmAesCbcCmac128
	_, err := VerifyEvidence(doc, &tampered)
	if err == nil {
		t.Fatalf("Expected error for non-CAM OID")
	}
}

func TestVerifyEvidenceInvalidParameterId(t *testing.T) {
	doc, evidence := setupDeCamEvidence(t)

	tampered := *evidence
	tampered.ParameterId = 999
	_, err := VerifyEvidence(doc, &tampered)
	if err == nil {
		t.Fatalf("Expected error for invalid ParameterId")
	}
}

func TestVerifyEvidenceTamperedTermKaPri(t *testing.T) {
	doc, evidence := setupDeCamEvidence(t)

	tampered := *evidence
	tampered.TermKaPri = bytes.Clone(evidence.TermKaPri)
	tampered.TermKaPri[0] ^= 0x01
	_, err := VerifyEvidence(doc, &tampered)
	if err == nil {
		t.Fatalf("Expected error for tampered TermKaPri")
	}
}

func TestVerifyEvidenceTamperedChipKaPub(t *testing.T) {
	doc, evidence := setupDeCamEvidence(t)

	tampered := *evidence
	tampered.ChipKaPub = bytes.Clone(evidence.ChipKaPub)
	tampered.ChipKaPub[1] ^= 0x01
	_, err := VerifyEvidence(doc, &tampered)
	if err == nil {
		t.Fatalf("Expected error for tampered ChipKaPub")
	}
}

func TestVerifyEvidenceTamperedEcadIC(t *testing.T) {
	doc, evidence := setupDeCamEvidence(t)

	tampered := *evidence
	tampered.EcadIC = bytes.Clone(evidence.EcadIC)
	tampered.EcadIC[0] ^= 0x01
	_, err := VerifyEvidence(doc, &tampered)
	if err == nil {
		t.Fatalf("Expected error for tampered EcadIC")
	}
}

func TestVerifyEvidenceTamperedChipMapPub(t *testing.T) {
	doc, evidence := setupDeCamEvidence(t)

	tampered := *evidence
	tampered.ChipMapPub = bytes.Clone(evidence.ChipMapPub)
	tampered.ChipMapPub[1] ^= 0x01
	_, err := VerifyEvidence(doc, &tampered)
	if err == nil {
		t.Fatalf("Expected error for tampered ChipMapPub")
	}
}

func TestVerifyEvidenceTamperedTermMapPub(t *testing.T) {
	doc, evidence := setupDeCamEvidence(t)

	tampered := *evidence
	tampered.TermMapPub = bytes.Clone(evidence.TermMapPub)
	tampered.TermMapPub[1] ^= 0x01
	_, err := VerifyEvidence(doc, &tampered)
	if err == nil {
		t.Fatalf("Expected error for tampered TermMapPub")
	}
}

func TestVerifyEvidenceTamperedTermKaPub(t *testing.T) {
	doc, evidence := setupDeCamEvidence(t)

	tampered := *evidence
	tampered.TermKaPub = bytes.Clone(evidence.TermKaPub)
	tampered.TermKaPub[1] ^= 0x01
	_, err := VerifyEvidence(doc, &tampered)
	if err == nil {
		t.Fatalf("Expected error for tampered TermKaPub")
	}
}

func TestVerifyEvidenceTamperedNonce(t *testing.T) {
	doc, evidence := setupDeCamEvidence(t)

	tampered := *evidence
	tampered.Nonce = bytes.Clone(evidence.Nonce)
	tampered.Nonce[0] ^= 0x01
	_, err := VerifyEvidence(doc, &tampered)
	if err == nil {
		t.Fatalf("Expected error for tampered Nonce")
	}
}

func TestVerifyEvidenceSameTermMapAndChipMapPub(t *testing.T) {
	doc, evidence := setupDeCamEvidence(t)

	tampered := *evidence
	tampered.ChipMapPub = bytes.Clone(evidence.TermMapPub)
	_, err := VerifyEvidence(doc, &tampered)
	if err == nil {
		t.Fatalf("Expected error when TermMapPub == ChipMapPub")
	}
}

func TestLoadCardSecurityFileMissing(t *testing.T) {
	nfc := iso7816.NewNfcSession(&iso7816.StaticTransceiver{RApdu: utils.HexToBytes("6A82")})
	p := NewPace(nfc, &document.Document{}, password.NewPasswordCan("123456"))
	if err := p.loadCardSecurityFile(); err == nil || !strings.Contains(err.Error(), "EF.CardSecurity") {
		t.Fatalf("expected a missing EF.CardSecurity error, got %v", err)
	}
}

func TestDoPaceCamMissingSecurityInfos(t *testing.T) {
	cardAccess, err := document.NewCardAccess(deCamCardAccessBytes)
	if err != nil {
		t.Fatal(err)
	}
	p, doc := newDeCamPace(t, deCamTransceiver(), cardAccess)
	doc.Mf.CardSecurity = &document.CardSecurity{}

	result, camResult, err := p.DoPACE()
	if err == nil || !strings.Contains(err.Error(), "EF.CardSecurity") {
		t.Fatalf("expected an EF.CardSecurity error, got %v", err)
	}
	if result == nil || result.Success || camResult != nil || p.nfcSession.SM() != nil {
		t.Fatalf("unexpected authentication results: PACE %v, CAM %v, SM present %t", result, camResult, p.nfcSession.SM() != nil)
	}
}

func TestCardSecurityFileApduErr(t *testing.T) {
	// NB we expect an error when an APDU error occurs

	var doc document.Document
	var pass password.Password = *password.NewPasswordCan("123456")
	var nfc *iso7816.NfcSession = iso7816.NewNfcSession(&iso7816.StaticTransceiver{}) // force APDU errors!
	var pace *Pace = NewPace(nfc, &doc, &pass)

	err := pace.loadCardSecurityFile()
	// NB we expect an error as we'll get an APDU error
	if err == nil {
		t.Fatalf("error expected")
	}
}

// ---- decryptNonce ----

func TestDecryptNonceNonBlockAligned(t *testing.T) {
	cfg, err := paceConfigGetByOID(oid.OidPaceEcdhGmAesCbcCmac128)
	if err != nil {
		t.Fatalf("paceConfigGetByOID error: %s", err)
	}
	// 15 bytes — not block-aligned for AES (16-byte blocks)
	_, err = cfg.decryptNonce(utils.HexToBytes("89DED1B26624EC1E634C1989302849DD"), make([]byte, 15))
	if err == nil {
		t.Fatalf("Expected error for non-block-aligned nonce")
	}
}

// ---- doApduMseSetAT ----

func TestDoApduMseSetATInvalidPasswordType(t *testing.T) {
	var doc document.Document
	var pass password.Password
	pass.PasswordType = 99 // invalid — password.Type() returns ErrPasswordTypeUnsupported

	p := NewPace(iso7816.NewNfcSession(&iso7816.StaticTransceiver{}), &doc, &pass)

	cfg, err := paceConfigGetByOID(oid.OidPaceEcdhGmAesCbcCmac256)
	if err != nil {
		t.Fatalf("paceConfigGetByOID error: %s", err)
	}

	err = p.doApduMseSetAT(cfg, mustStandardisedDomainParams(t, 13))
	if err == nil {
		t.Fatalf("Expected error for invalid password type")
	}
	if !errors.Is(err, password.ErrPasswordTypeUnsupported) {
		t.Fatalf("Expected ErrPasswordTypeUnsupported, got: %v", err)
	}
}

// ---- decryptEcadIC ----

func TestDecryptEcadICBadKeyLen(t *testing.T) {
	// 7-byte key is invalid for AES or TDES
	_, err := decryptEcadIC(cryptoutils.AES, make([]byte, 7), make([]byte, 16))
	if err == nil {
		t.Fatalf("Expected error for invalid key length")
	}
}

func TestDecryptEcadICNonBlockAligned(t *testing.T) {
	// 1-byte ciphertext is not block-aligned
	_, err := decryptEcadIC(cryptoutils.AES, make([]byte, 16), make([]byte, 1))
	if err == nil {
		t.Fatalf("Expected error for non-block-aligned ciphertext")
	}
}

func TestDecryptEcadICPadding(t *testing.T) {
	key := make([]byte, 16)
	block, err := cryptoutils.CipherForKey(cryptoutils.AES, key)
	if err != nil {
		t.Fatal(err)
	}
	iv := make([]byte, block.BlockSize())
	block.Encrypt(iv, bytes.Repeat([]byte{0xff}, block.BlockSize()))

	data := bytes.Repeat([]byte{0x42}, block.BlockSize())
	padded := append(bytes.Clone(data), 0x80)
	padded = append(padded, make([]byte, block.BlockSize()-1)...)
	for _, tc := range []struct {
		name      string
		plaintext []byte
		want      []byte
	}{
		{"full padding block", padded, data},
		{"marker in preceding block", append(bytes.Clone(padded), make([]byte, block.BlockSize())...), nil},
		{"missing marker", make([]byte, block.BlockSize()), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ecadIC, err := cryptoutils.CryptCBC(block, iv, tc.plaintext, true)
			if err != nil {
				t.Fatal(err)
			}
			got, err := decryptEcadIC(cryptoutils.AES, key, ecadIC)
			if tc.want == nil {
				if err == nil || got != nil {
					t.Fatal("expected a padding error and no chip authentication data")
				}
				return
			}
			if err != nil || !bytes.Equal(got, tc.want) {
				t.Fatalf("decrypted chip authentication data = %x, err = %v", got, err)
			}
		})
	}
}

// ---- icPubKeyECForCAM ----

/*
 * X coordinates of the two Chip Authentication public keys in the EF.CardSecurity of the
 * German ePassport used by setupDeCamEvidence. Both are on Brainpool P256r1 (paramId 13),
 * so the domain parameters alone cannot tell them apart.
 *
 *	KeyId 13 - PACE-CAM key   - referenced by PACEInfo.parameterId
 *	KeyId 72 - generic CA key - referenced by ChipAuthenticationInfo.keyId
 */
const (
	deCamPubKeyXHex = "614cd88b00821a887869d0060b44a9d18789353e8cf7dfbc3f29f79327de30b9"
	deGmPubKeyXHex  = "8488a2dc34b6b36d6c01a8dfbd70a874610c53b32893a1de3b1c4bbf477eef37"
)

func TestIcPubKeyECForCAMNotECDH(t *testing.T) {
	dp := &DomainParams{isECDH: false}
	cardSec := &document.CardSecurity{SecurityInfos: &document.SecurityInfos{}}
	_, err := icPubKeyECForCAM(dp, cardSec)
	if err == nil {
		t.Fatalf("Expected error for non-ECDH domain params")
	}
}

func TestIcPubKeyECForCAMNoKeys(t *testing.T) {
	cardSec := &document.CardSecurity{SecurityInfos: &document.SecurityInfos{}}
	_, err := icPubKeyECForCAM(mustStandardisedDomainParams(t, 13), cardSec)
	if err == nil {
		t.Fatalf("Expected error for CardSecurity without Chip Authentication public keys")
	}
}

// the CAM key must be selected on its KeyId, whichever order EF.CardSecurity presents the
// two keys in. EF.CardSecurity holds the SecurityInfos in a SET, whose DER order follows the
// encoding of its members, so which key comes first depends on the key bytes themselves.
func TestIcPubKeyECForCAMSelectsKeyByKeyId(t *testing.T) {
	testCases := []struct {
		name    string
		reorder bool
	}{
		{name: "CAM key first", reorder: false},
		{name: "generic CA key first", reorder: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			doc, _ := setupDeCamEvidence(t)

			caPubKeyInfos := deCaPubKeyInfos(t, doc)
			if tc.reorder {
				caPubKeyInfos[0], caPubKeyInfos[1] = caPubKeyInfos[1], caPubKeyInfos[0]
			}

			pubKey, err := icPubKeyECForCAM(mustStandardisedDomainParams(t, 13), doc.Mf.CardSecurity)
			if err != nil {
				t.Fatalf("icPubKeyECForCAM error: %s", err)
			}

			if actX := pubKey.X.Text(16); actX != deCamPubKeyXHex {
				t.Fatalf("Wrong public-key selected for CAM (Exp:%s, Act:%s)", deCamPubKeyXHex, actX)
			}
		})
	}
}

// a document carrying a single Chip Authentication key has no KeyId to prefer, so that key
// is used even though its KeyId does not match the PACE parameterId
func TestIcPubKeyECForCAMSingleKey(t *testing.T) {
	doc, _ := setupDeCamEvidence(t)

	caPubKeyInfos := deCaPubKeyInfos(t, doc)
	doc.Mf.CardSecurity.SecurityInfos.ChipAuthPubKeyInfos = caPubKeyInfos[1:]

	pubKey, err := icPubKeyECForCAM(mustStandardisedDomainParams(t, 13), doc.Mf.CardSecurity)
	if err != nil {
		t.Fatalf("icPubKeyECForCAM error: %s", err)
	}

	if actX := pubKey.X.Text(16); actX != deGmPubKeyXHex {
		t.Fatalf("Wrong public-key selected for CAM (Exp:%s, Act:%s)", deGmPubKeyXHex, actX)
	}
}

// returns the document's Chip Authentication public keys, asserting that it holds the two
// keys (KeyId 13 then KeyId 72) the key-selection tests rely on
func deCaPubKeyInfos(t *testing.T, doc *document.Document) []document.ChipAuthenticationPublicKeyInfo {
	t.Helper()

	caPubKeyInfos := doc.Mf.CardSecurity.SecurityInfos.ChipAuthPubKeyInfos

	if len(caPubKeyInfos) != 2 {
		t.Fatalf("Expected 2 Chip Authentication public keys (Act:%d)", len(caPubKeyInfos))
	}

	for i, expKeyId := range []int64{13, 72} {
		keyId := caPubKeyInfos[i].KeyId
		if keyId == nil || keyId.Int64() != expKeyId {
			t.Fatalf("Unexpected KeyId at index %1d (Exp:%d, Act:%s)", i, expKeyId, keyId)
		}
	}

	return caPubKeyInfos
}

// ---- doGenericMappingGmCam ----

func TestDoGenericMappingDhNotImplemented(t *testing.T) {
	var doc document.Document
	var pass password.Password = *password.NewPasswordCan("123456")
	p := NewPace(iso7816.NewNfcSession(&iso7816.StaticTransceiver{}), &doc, &pass)

	cfg, err := paceConfigGetByOID(oid.OidPaceDhGmAesCbcCmac256)
	if err != nil {
		t.Fatalf("paceConfigGetByOID error: %s", err)
	}

	_, err = p.doGenericMappingGmCam(cfg, &DomainParams{id: 0, isECDH: false}, make([]byte, 16))
	if err == nil {
		t.Fatalf("Expected error for DH (not implemented)")
	}
}

// ---- computeAuthTokens ----

func TestComputeAuthTokensError(t *testing.T) {
	// PaceConfig with an unsupported authToken type triggers computeAuthToken error
	badConfig := PaceConfig{
		oid:       oid.OidPaceEcdhGmAesCbcCmac128,
		cipher:    cryptoutils.AES,
		authToken: PACEAuthToken(99),
	}

	domainParams := mustStandardisedDomainParams(t, 13)
	termPub := mustDecodeX962EcPoint(t, domainParams.ec, utils.HexToBytes("04303f340815eea501772393e299a4a6f6694600189c249c63a8513ff3fefa66e346d11970b5f76fb564c3b0e54b215528f647ec5a9ab209cdbe262e763d6119a1"))
	chipPub := mustDecodeX962EcPoint(t, domainParams.ec, utils.HexToBytes("0476dc295c4fb14237d87318d70967e25ec45f74d6fd4aff588c90efb3d868f05b450ba6b64967227c2246dbe2905522c8086dac7f3bbe5cf3b192f0a0c2d97ee5"))

	_, _, err := badConfig.computeAuthTokens(make([]byte, 16), domainParams.ec, termPub, chipPub)
	if err == nil {
		t.Fatalf("Expected error for unsupported authToken type")
	}
}

// ---- getNonce ----

func TestGetNonceMalformedResponse(t *testing.T) {
	// Chip returns 7C with wrong inner tag (83 instead of 80) → decodeDynAuthData fails
	var transceiver *iso7816.MockTransceiver = new(iso7816.MockTransceiver)
	transceiver.AddReqRsp("10860000027C0000", "7C0283009000")

	var doc document.Document
	var pass password.Password = *password.NewPasswordCan("123456")
	p := NewPace(iso7816.NewNfcSession(transceiver), &doc, &pass)

	cfg, err := paceConfigGetByOID(oid.OidPaceEcdhGmAesCbcCmac256)
	if err != nil {
		t.Fatalf("paceConfigGetByOID error: %s", err)
	}

	_, err = p.getNonce(cfg, make([]byte, 32))
	if err == nil {
		t.Fatalf("Expected error for malformed nonce response")
	}
}

// ---- mapNonceGmEcDh ----

// termMapPri/PubXY from TestDoPace_CAM_ECDH_DE (idx=0) on Brainpool P256r1 (paramId=13)
const (
	testTermMapPriHex  = "01fd26013f5bc41fad8bb09811e435f16fbe2eb3c2e1d999b0f63da8c3d58bb5"
	testTermMapPubXHex = "303f340815eea501772393e299a4a6f6694600189c249c63a8513ff3fefa66e3"
	testTermMapPubYHex = "46d11970b5f76fb564c3b0e54b215528f647ec5a9ab209cdbe262e763d6119a1"
)

func testTermMapKeyGen(ec *cryptoutils.Curve) cryptoutils.EcKeypair {
	return cryptoutils.NewEcKeypair(
		utils.HexToBytes(testTermMapPriHex),
		utils.HexToBytes(testTermMapPubXHex),
		utils.HexToBytes(testTermMapPubYHex),
	)
}

// mapNonceGmEcDh request hex for the fixed keypair above on paramId=13
const testMapNonceReqHex = "10860000457c43814104" + testTermMapPubXHex + testTermMapPubYHex + "00"

func TestMapNonceGmEcDhBadInnerTag(t *testing.T) {
	var transceiver *iso7816.MockTransceiver = new(iso7816.MockTransceiver)
	// Wrong inner tag (83 instead of 82)
	transceiver.AddReqRsp(testMapNonceReqHex, "7C0283009000")

	var doc document.Document
	var pass password.Password = *password.NewPasswordCan("123456")
	p := NewPace(iso7816.NewNfcSession(transceiver), &doc, &pass)
	p.keyGeneratorEc = fixedKeys(testTermMapKeyGen)

	_, _, _, _, err := p.mapNonceGmEcDh(mustStandardisedDomainParams(t, 13), make([]byte, 16))
	if err == nil {
		t.Fatalf("Expected error for wrong inner tag in mapping response")
	}
}

func TestMapNonceGmEcDhBadEcPoint(t *testing.T) {
	var transceiver *iso7816.MockTransceiver = new(iso7816.MockTransceiver)
	// Correct tag 82 but only 2 bytes of data — not a valid X9.62 EC point
	transceiver.AddReqRsp(testMapNonceReqHex, "7C04820200009000")

	var doc document.Document
	var pass password.Password = *password.NewPasswordCan("123456")
	p := NewPace(iso7816.NewNfcSession(transceiver), &doc, &pass)
	p.keyGeneratorEc = fixedKeys(testTermMapKeyGen)

	_, _, _, _, err := p.mapNonceGmEcDh(mustStandardisedDomainParams(t, 13), make([]byte, 16))
	if err == nil {
		t.Fatalf("Expected error for invalid EC point in mapping response")
	}
}

func TestMapNonceGmEcDhSamePublicKeys(t *testing.T) {
	var transceiver *iso7816.MockTransceiver = new(iso7816.MockTransceiver)
	// Chip echoes back the terminal's own mapping public key → must-differ check fires
	transceiver.AddReqRsp(
		testMapNonceReqHex,
		"7c43824104"+testTermMapPubXHex+testTermMapPubYHex+"9000",
	)

	var doc document.Document
	var pass password.Password = *password.NewPasswordCan("123456")
	p := NewPace(iso7816.NewNfcSession(transceiver), &doc, &pass)
	p.keyGeneratorEc = fixedKeys(testTermMapKeyGen)

	_, _, _, _, err := p.mapNonceGmEcDh(mustStandardisedDomainParams(t, 13), make([]byte, 16))
	if err == nil {
		t.Fatalf("Expected error when terminal and chip mapping public keys are the same")
	}
}

// ---- DoPACE ----

// TestDoPace_IM verifies that a PACE-IM-only chip is rejected at selection as unsupported
// locally, before any PACE command is sent.
func TestDoPace_IM(t *testing.T) {
	var doc document.Document
	var err error
	doc.Mf.CardAccess, err = document.NewCardAccess(utils.HexToBytes("31143012060A04007F0007020204040202010202010D"))
	if err != nil {
		t.Fatalf("NewCardAccess error: %s", err)
	}

	// no request/response pairs: any APDU sent would fail with an error not wrapping ErrPACEUnsupportedLocally
	nfc := iso7816.NewNfcSession(new(iso7816.MockTransceiver))

	_, _, err = NewPace(nfc, &doc, password.NewPasswordCan("123456")).DoPACE()
	if !errors.Is(err, ErrPACEUnsupportedLocally) {
		t.Fatalf("expected ErrPACEUnsupportedLocally, got %v", err)
	}
}

// TestDoPace_GM_MappingError verifies that a failure in the mapping step (after MSE:Set AT and
// GetNonce succeed) is returned as a DoPACE error rather than a successful result.
func TestDoPace_GM_MappingError(t *testing.T) {
	pass := password.NewPasswordCan("123456")

	gmConfig, err := paceConfigGetByOID(oid.OidPaceEcdhGmAesCbcCmac128)
	if err != nil {
		t.Fatalf("paceConfigGetByOID error: %s", err)
	}

	// derive kKdf so we can construct a valid encrypted nonce for the mock
	canKey, err := pass.Key()
	if err != nil {
		t.Fatalf("pass.Key error: %s", err)
	}
	kKdf := cryptoutils.KDF(canKey, cryptoutils.KDF_COUNTER_PACE, gmConfig.cipher, gmConfig.keyLengthBits)

	bcipher, err := cryptoutils.CipherForKey(gmConfig.cipher, kKdf)
	if err != nil {
		t.Fatalf("CipherForKey error: %s", err)
	}
	encryptedNonce, err := cryptoutils.CryptCBC(bcipher, make([]byte, bcipher.BlockSize()), make([]byte, 16), true)
	if err != nil {
		t.Fatalf("CryptCBC error: %s", err)
	}

	// MSE:Set AT and GetNonce succeed; the mapping APDU has no response, so mapping fails
	var transceiver *iso7816.MockTransceiver = new(iso7816.MockTransceiver)
	transceiver.AddReqRsp("0022C1A412800A04007F0007020204020283010284010D", "9000")
	transceiver.AddReqRsp("10860000027C0000", "7C128010"+utils.BytesToHex(encryptedNonce)+"9000")

	var doc document.Document
	doc.Mf.CardAccess, err = document.NewCardAccess(utils.HexToBytes("31143012060A04007F0007020204020202010202010D"))
	if err != nil {
		t.Fatalf("NewCardAccess error: %s", err)
	}

	result, _, err := NewPace(iso7816.NewNfcSession(transceiver), &doc, pass).DoPACE()
	if err == nil {
		t.Fatalf("expected mapping error")
	}
	if !strings.Contains(err.Error(), "doMapping error") {
		t.Fatalf("expected doMapping error, got %v", err)
	}
	if result == nil || result.Success {
		t.Fatalf("expected unsuccessful PaceResult, got %+v", result)
	}
}

func TestDoMappingUnsupportedMapping(t *testing.T) {
	imConfig, err := paceConfigGetByOID(oid.OidPaceEcdhImAesCbcCmac128)
	if err != nil {
		t.Fatalf("paceConfigGetByOID error: %s", err)
	}

	// no request/response pairs: the mapping must be rejected before any APDU is sent
	pace := NewPace(iso7816.NewNfcSession(new(iso7816.MockTransceiver)), &document.Document{}, password.NewPasswordCan("123456"))

	if _, err = pace.doMapping(imConfig, nil, nil); err == nil {
		t.Fatalf("expected error for unsupported PACE mapping (IM)")
	}
}

// ---- VerifyEvidence ----

func TestVerifyEvidenceUnknownOID(t *testing.T) {
	doc, evidence := setupDeCamEvidence(t)

	tampered := *evidence
	tampered.PaceOid = oid.OidBsiDe // not in the paceConfig map
	_, err := VerifyEvidence(doc, &tampered)
	if err == nil {
		t.Fatalf("Expected error for OID not in paceConfig map")
	}
}

func TestVerifyEvidenceTermMapPubMismatch(t *testing.T) {
	doc, evidence := setupDeCamEvidence(t)

	tampered := *evidence
	// Substitute a valid EC point that won't match the TermMapPub re-derived from TermMapPri
	tampered.TermMapPub = bytes.Clone(evidence.ChipMapPub)
	_, err := VerifyEvidence(doc, &tampered)
	if err == nil {
		t.Fatalf("Expected error when stored TermMapPub is inconsistent with TermMapPri")
	}
}

func TestVerifyEvidenceSameKAPublicKeys(t *testing.T) {
	doc, evidence := setupDeCamEvidence(t)

	tampered := *evidence
	tampered.ChipKaPub = bytes.Clone(evidence.TermKaPub)
	_, err := VerifyEvidence(doc, &tampered)
	if err == nil {
		t.Fatalf("Expected error when TermKaPub == ChipKaPub")
	}
}

func TestVerifyEvidenceDecryptEcadICError(t *testing.T) {
	doc, evidence := setupDeCamEvidence(t)

	tampered := *evidence
	tampered.EcadIC = []byte{0x01} // 1 byte — not block-aligned → decryptEcadIC fails
	_, err := VerifyEvidence(doc, &tampered)
	if err == nil {
		t.Fatalf("Expected error for non-block-aligned EcadIC")
	}
}

// abortingOnExtendedLeTransceiver models a chip (e.g. a French ID card) that rejects an extended
// Le on GENERAL AUTHENTICATE with 6700 and aborts PACE when doing so: GENERAL AUTHENTICATE then
// fails with 6985 until PACE is restarted with MSE:Set AT.
type abortingOnExtendedLeTransceiver struct {
	iso7816.MockTransceiver
	aborted bool
}

func (t *abortingOnExtendedLeTransceiver) Transceive(cla, ins, p1, p2 int, data []byte, le int, encoded []byte) []byte {
	switch {
	case ins == int(iso7816.INS_MANAGE_SE):
		t.aborted = false
	case ins == int(iso7816.INS_GENERAL_AUTHENTICATE) && le > 256:
		t.aborted = true
		return utils.HexToBytes("6700")
	case ins == int(iso7816.INS_GENERAL_AUTHENTICATE) && t.aborted:
		return utils.HexToBytes("6985")
	}
	return t.MockTransceiver.Transceive(cla, ins, p1, p2, data, le, encoded)
}

// PACE must restart from MSE:Set AT (not just resend GENERAL AUTHENTICATE) when the chip rejects
// an extended Le, then complete with a short Le. Same worked example as TestDoPace_GM_ECDH.
func TestDoPace_GM_ECDH_RestartsAfterExtendedLeRejected(t *testing.T) {
	transceiver := new(abortingOnExtendedLeTransceiver)
	transceiver.AddReqRsp("0022C1A412800A04007F0007020204020283010184010D", "9000")
	transceiver.AddReqRsp("10860000027C0000", "7C12801095A3A016522EE98D01E76CB6B98B42C39000")
	transceiver.AddReqRsp("10860000457C438141047ACF3EFC982EC45565A4B155129EFBC74650DCBFA6362D896FC70262E0C2CC5E544552DCB6725218799115B55C9BAA6D9F6BC3A9618E70C25AF71777A9C4922D00", "7C43824104824FBA91C9CBE26BEF53A0EBE7342A3BF178CEA9F45DE0B70AA601651FBA3F5730D8C879AAA9C9F73991E61B58F4D52EB87A0A0C709A49DC63719363CCD13C549000")
	transceiver.AddReqRsp("10860000457C438341042DB7A64C0355044EC9DF190514C625CBA2CEA48754887122F3A5EF0D5EDD301C3556F3B3B186DF10B857B58F6A7EB80F20BA5DC7BE1D43D9BF850149FBB3646200", "7C438441049E880F842905B8B3181F7AF7CAA9F0EFB743847F44A306D2D28C1D9EC65DF6DB7764B22277A2EDDC3C265A9F018F9CB852E111B768B326904B59A0193776F0949000")
	transceiver.AddReqRsp("008600000C7C0A8508C2B0BD78D94BA86600", "7C0A86083ABB9674BCE93C089000")

	nfc := iso7816.NewNfcSession(transceiver)
	nfc.SetMaxLe(65536)

	doc := document.Document{}
	var err error
	doc.Mf.CardAccess, err = document.NewCardAccess(utils.HexToBytes("31143012060A04007F0007020204020202010202010D"))
	if err != nil {
		t.Fatalf("Unexpected error: %s", err)
	}
	pass, err := password.NewPasswordMrzi("T22000129", "640812", "101031")
	if err != nil {
		t.Fatalf("Unexpected error: %s", err)
	}

	pace := NewPace(nfc, &doc, pass)
	var idx int
	pace.keyGeneratorEc = fixedKeys(func(ec *cryptoutils.Curve) cryptoutils.EcKeypair {
		idx++
		switch idx {
		case 1:
			return cryptoutils.NewEcKeypair(
				utils.HexToBytes("7F4EF07B9EA82FD78AD689B38D0BC78CF21F249D953BC46F4C6E19259C010F99"),
				utils.HexToBytes("7ACF3EFC982EC45565A4B155129EFBC74650DCBFA6362D896FC70262E0C2CC5E"),
				utils.HexToBytes("544552DCB6725218799115B55C9BAA6D9F6BC3A9618E70C25AF71777A9C4922D"))
		case 2:
			return cryptoutils.NewEcKeypair(utils.HexToBytes("A73FB703AC1436A18E0CFA5ABB3F7BEC7A070E7A6788486BEE230C4A22762595"), []byte{0}, []byte{0})
		}
		t.Fatalf("Invalid key-gen index (idx:%1d)", idx)
		return cryptoutils.EcKeypair{}
	})

	paceResult, _, err := pace.DoPACE()
	if err != nil {
		t.Fatalf("Unexpected error: %s", err)
	}
	if !paceResult.Success {
		t.Errorf("expected PACE success")
	}

	// MSE:Set AT, GA (extended Le) -> 6700, then restart: MSE:Set AT + 4x GA (short Le)
	var ins []byte
	for _, entry := range nfc.ApduLog().Entries {
		ins = append(ins, entry.Tx[1])
	}
	expIns := []byte{0x22, 0x86, 0x22, 0x86, 0x86, 0x86, 0x86}
	if !bytes.Equal(ins, expIns) {
		t.Errorf("APDU sequence (INS) = %x, want %x", ins, expIns)
	}
}

func TestDoPaceCamStopsAfterShortRetryRejected(t *testing.T) {
	access, err := document.NewCardAccess(deCamCardAccessBytes)
	if err != nil {
		t.Fatal(err)
	}
	mse, shortGA := deCamRecording[0][0], deCamRecording[1][0]
	// The recorded first GENERAL AUTHENTICATE (10 86 00 00 | Lc 02 | 7C00 | Le 00) in
	// extended-length form, as sent while the session allows Le 65536: Lc 00 0002, Le 0000.
	extendedGA := "108600000000027C000000"
	var chip iso7816.MockTransceiver
	chip.AddReqRsp(mse, "9000")
	chip.AddReqRsp(extendedGA, "6700")
	chip.AddReqRsp(shortGA, "6982")
	p, _ := newDeCamPace(t, &chip, access)
	p.nfcSession.SetMaxLe(65536)

	result, cam, err := p.DoPACE()
	if err == nil || !strings.Contains(err.Error(), "6982") {
		t.Fatalf("expected the restarted handshake's status 6982, got %v", err)
	}
	if result == nil || result.Success || cam != nil || p.nfcSession.SM() != nil {
		t.Fatal("expected unsuccessful PACE, no CAM evidence and no secure messaging")
	}
	want := []string{mse, extendedGA, mse, shortGA}
	entries := p.nfcSession.ApduLog().Entries
	if len(entries) != len(want) {
		t.Fatalf("sent %d commands, want %d", len(entries), len(want))
	}
	for i, command := range want {
		if !bytes.Equal(entries[i].Tx, utils.HexToBytes(command)) {
			t.Errorf("command %d = %x, want %s", i, entries[i].Tx, command)
		}
	}
}

// A chip rejecting MSE:Set AT fails PACE with that error (no restart).
func TestDoPace_MseSetATRejected(t *testing.T) {
	nfc := iso7816.NewNfcSession(&iso7816.StaticTransceiver{RApdu: utils.HexToBytes("6A80")})

	doc := document.Document{}
	var err error
	doc.Mf.CardAccess, err = document.NewCardAccess(utils.HexToBytes("31143012060A04007F0007020204020202010202010D"))
	if err != nil {
		t.Fatalf("Unexpected error: %s", err)
	}
	pass, err := password.NewPasswordMrzi("T22000129", "640812", "101031")
	if err != nil {
		t.Fatalf("Unexpected error: %s", err)
	}

	_, _, err = NewPace(nfc, &doc, pass).DoPACE()
	if err == nil || !strings.Contains(err.Error(), "doApduMseSetAT") {
		t.Errorf("expected doApduMseSetAT error, got: %v", err)
	}
	if n := len(nfc.ApduLog().Entries); n != 1 {
		t.Errorf("expected 1 APDU (no restart), got %d", n)
	}
}

func TestDoPaceCamInvalidCardSecurityFile(t *testing.T) {
	access, err := document.NewCardAccess(deCamCardAccessBytes)
	if err != nil {
		t.Fatal(err)
	}
	var chip iso7816.MockTransceiver
	for _, exchange := range deCamRecording[:6] {
		chip.AddReqRsp(exchange[0], exchange[1])
	}
	// The protected READ BINARY returns 30020500, a complete four-byte file
	// containing ASN.1 NULL where CMS expects a content type. DE session SSC = 4.
	chip.AddReqRsp(deCamRecording[6][0], "871101383bf65f717a82a5c6b83237ccd4f700990290008e08f1230c008454fe8d9000")
	p, doc := newDeCamPace(t, &chip, access)
	result, cam, err := p.DoPACE()
	if err == nil || !strings.Contains(err.Error(), "[loadCardSecurityFile] NewCardSecurity error") {
		t.Fatalf("expected EF.CardSecurity parse error, got %v", err)
	}
	if result == nil || result.Success || cam != nil || doc.Mf.CardSecurity != nil || p.nfcSession.SM() != nil {
		t.Fatal("invalid EF.CardSecurity produced successful PACE, CAM evidence, a parsed file, or secure messaging")
	}
}

func TestStandardizedDomainParameterID(t *testing.T) {
	integer := func(content ...byte) asn1.RawValue {
		return asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagInteger, Bytes: content}
	}
	for _, tc := range []struct {
		name   string
		params asn1.RawValue
		wantID int
		wantOK bool
	}{
		{"one-byte ID", integer(13), 13, true},
		{"zero", integer(0), 0, true},
		{"leading zero byte", integer(0x00, 0x0D), 0, false},
		{"wraps to 13 in an int", integer(0x01, 0, 0, 0, 0, 0, 0, 0, 0x0D), 0, false},
		{"negative", integer(0xFF), 0, false},
		{"empty", integer(), 0, false},
		{"not an INTEGER", asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagOctetString, Bytes: []byte{13}}, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if id, ok := standardizedDomainParameterID(tc.params); id != tc.wantID || ok != tc.wantOK {
				t.Errorf("got (%d, %t), want (%d, %t)", id, ok, tc.wantID, tc.wantOK)
			}
		})
	}
}

// A CAM key whose parameter ID only matches after integer overflow must not be selected.
func TestVerifyEvidenceIgnoresOverlongParameterID(t *testing.T) {
	doc, evidence := setupDeCamEvidence(t)
	cam := deCaPubKeyInfos(t, doc)[0]
	cam.ChipAuthenticationPublicKey.Algorithm.Parameters.Bytes = []byte{0x01, 0, 0, 0, 0, 0, 0, 0, 0x0D}
	doc.Mf.CardSecurity.SecurityInfos.ChipAuthPubKeyInfos = []document.ChipAuthenticationPublicKeyInfo{cam}
	result, err := VerifyEvidence(doc, evidence)
	if result != nil || err == nil || !strings.Contains(err.Error(), "Unable to get Public-Key for CAM") {
		t.Fatalf("expected no usable CAM key, got result %v, err %v", result, err)
	}
}

// These tests cover the points and scalars that the curve refuses: each must end PACE with an
// error, where the arithmetic used before would have panicked or carried on with (0, 0).

var errTestKeyGen = errors.New("no key")

// badKeyGenerators are key generators whose key cannot be used.
func badKeyGenerators(t *testing.T, ec *cryptoutils.Curve) map[string]func(*cryptoutils.Curve) (cryptoutils.EcKeypair, error) {
	t.Helper()

	base := mustBasePoint(t, ec)
	fixed := func(pri []byte, pub *cryptoutils.EcPoint) func(*cryptoutils.Curve) (cryptoutils.EcKeypair, error) {
		return func(*cryptoutils.Curve) (cryptoutils.EcKeypair, error) {
			return cryptoutils.EcKeypair{Pri: pri, Pub: pub}, nil
		}
	}

	return map[string]func(*cryptoutils.Curve) (cryptoutils.EcKeypair, error){
		"generator fails": func(*cryptoutils.Curve) (cryptoutils.EcKeypair, error) {
			return cryptoutils.EcKeypair{}, errTestKeyGen
		},
		"public key not on the curve": fixed([]byte{0x02}, &cryptoutils.EcPoint{X: big.NewInt(1), Y: big.NewInt(1)}),
		"private key of zero":         fixed(make([]byte, 32), base),
	}
}

func negated(ec *cryptoutils.Curve, point *cryptoutils.EcPoint) *cryptoutils.EcPoint {
	return &cryptoutils.EcPoint{X: point.X, Y: new(big.Int).Sub(ec.Prime(), point.Y)}
}

func TestMapNonceGmEcDhRejectsUnusableKey(t *testing.T) {
	domainParams := mustStandardisedDomainParams(t, 13) // 13: Brainpool P256r1
	chipMapPub := mustEncodePoint(t, domainParams.ec, mustScalarBaseMult(t, domainParams.ec, []byte{0x07}))
	rApdu := append(encodeDynAuthData(0x82, chipMapPub), 0x90, 0x00)
	nonce := utils.HexToBytes("3F00C4D39D153F2B2A214A078D899B22")

	for name, keyGen := range badKeyGenerators(t, domainParams.ec) {
		var doc document.Document
		pace := NewPace(iso7816.NewNfcSession(&iso7816.StaticTransceiver{RApdu: rApdu}), &doc, password.NewPasswordCan("123456"))
		pace.keyGeneratorEc = keyGen

		mapped, pubMapIC, _, _, err := pace.mapNonceGmEcDh(domainParams, nonce)
		if err == nil || mapped != nil || pubMapIC != nil {
			t.Errorf("%s: mapNonceGmEcDh = %v, %v, %v, want an error", name, mapped, pubMapIC, err)
		}
	}
}

func TestKeyAgreementGmEcDhRejectsUnusableKey(t *testing.T) {
	domainParams := mustStandardisedDomainParams(t, 13) // 13: Brainpool P256r1
	mappedG := mustScalarBaseMult(t, domainParams.ec, []byte{0x05})
	chipPub := mustEncodePoint(t, domainParams.ec, mustScalarBaseMult(t, domainParams.ec, []byte{0x07}))
	rApdu := append(encodeDynAuthData(0x84, chipPub), 0x90, 0x00)

	keyGens := badKeyGenerators(t, domainParams.ec)
	// the key agreement derives its public key from the mapped generator and ignores the one
	// that the generator returns
	delete(keyGens, "public key not on the curve")

	for name, keyGen := range keyGens {
		var doc document.Document
		transceiver := &iso7816.StaticTransceiver{RApdu: rApdu}
		pace := NewPace(iso7816.NewNfcSession(transceiver), &doc, password.NewPasswordCan("123456"))
		pace.keyGeneratorEc = keyGen

		secret, keypair, _, err := pace.keyAgreementGmEcDh(domainParams, mappedG)
		if err == nil || secret != nil || keypair != nil {
			t.Errorf("%s: keyAgreementGmEcDh = %x, %v, %v, want an error", name, secret, keypair, err)
		}
	}

	// a mapped generator that is not on the curve is refused before anything is sent
	var doc document.Document
	pace := NewPace(iso7816.NewNfcSession(&iso7816.StaticTransceiver{RApdu: rApdu}), &doc, password.NewPasswordCan("123456"))
	notOnCurve := &cryptoutils.EcPoint{X: big.NewInt(1), Y: big.NewInt(1)}
	if secret, _, _, err := pace.keyAgreementGmEcDh(domainParams, notOnCurve); err == nil || secret != nil {
		t.Errorf("keyAgreementGmEcDh with a generator off the curve = %x, %v, want an error", secret, err)
	}
	if entries := pace.nfcSession.ApduLog().Entries; len(entries) != 0 {
		t.Errorf("%d APDUs sent for a generator off the curve, want none", len(entries))
	}
}

func TestDoGenericMappingECRejectsUnusablePoints(t *testing.T) {
	ec := mustStandardisedDomainParams(t, 13).ec
	s := utils.HexToBytes("3F00C4D39D153F2B2A214A078D899B22")
	sG := mustScalarBaseMult(t, ec, s)

	testCases := []struct {
		name string
		H    *cryptoutils.EcPoint
	}{
		// the mapped generator s*G + H would be the point at infinity
		{"H is -s*G", negated(ec, sG)},
		{"H not on the curve", &cryptoutils.EcPoint{X: big.NewInt(1), Y: big.NewInt(1)}},
		{"H at infinity", &cryptoutils.EcPoint{X: new(big.Int), Y: new(big.Int)}},
		{"H missing", nil},
	}
	for _, tc := range testCases {
		if mapped, err := doGenericMappingEC(s, tc.H, ec); mapped != nil || err == nil {
			t.Errorf("%s: doGenericMappingEC = %v, %v, want an error", tc.name, mapped, err)
		}
	}

	// H = s*G is not a special case: the mapped generator is 2*s*G
	want, err := ec.ScalarMult(sG, []byte{2})
	if err != nil {
		t.Fatal(err)
	}
	if mapped, err := doGenericMappingEC(s, sG, ec); err != nil || !mapped.Equal(*want) {
		t.Errorf("doGenericMappingEC with H = s*G: %v, %v, want %v", mapped, err, want)
	}
}

func TestPaceCamEvidenceWithKeys(t *testing.T) {
	ec := mustStandardisedDomainParams(t, 13).ec
	valid := mustBasePoint(t, ec)
	other := mustScalarBaseMult(t, ec, []byte{0x02})
	invalid := &cryptoutils.EcPoint{X: big.NewInt(1), Y: big.NewInt(1)}

	evidence, err := (&paceCamEvidence{nonce: []byte{0x01}}).withKeys(ec, valid, other, valid)
	if err != nil {
		t.Fatalf("withKeys: %s", err)
	}
	if !bytes.Equal(evidence.chipMapPub, mustEncodePoint(t, ec, valid)) || !bytes.Equal(evidence.termKaPub, mustEncodePoint(t, ec, other)) ||
		!bytes.Equal(evidence.chipKaPub, mustEncodePoint(t, ec, valid)) || !bytes.Equal(evidence.nonce, []byte{0x01}) {
		t.Errorf("withKeys returned %+v", evidence)
	}

	testCases := []struct {
		name                             string
		chipMapPub, termKaPub, chipKaPub *cryptoutils.EcPoint
		want                             string
	}{
		{"chip mapping key", invalid, valid, valid, "chip mapping public-key"},
		{"terminal key", valid, invalid, valid, "terminal public-key"},
		{"chip key", valid, valid, invalid, "chip public-key"},
	}
	for _, tc := range testCases {
		evidence, err := (&paceCamEvidence{}).withKeys(ec, tc.chipMapPub, tc.termKaPub, tc.chipKaPub)
		if evidence != nil || err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: withKeys = %v, %v, want an error naming the %s", tc.name, evidence, err, tc.want)
		}
	}
}

// A CA_IC of zero has no public key to compare with the chip's mapping key.
func TestDoCamEcdhRejectsZeroCaIC(t *testing.T) {
	var doc document.Document
	nfc := iso7816.NewNfcSession(&iso7816.StaticTransceiver{})
	ksEnc := bytes.Repeat([]byte{0x11}, 32)
	sm, err := iso7816.NewSecureMessaging(cryptoutils.AES, ksEnc, bytes.Repeat([]byte{0x22}, 32))
	if err != nil {
		t.Fatal(err)
	}
	nfc.SetSecureMessaging(sm)
	pace := NewPace(nfc, &doc, password.NewPasswordCan("123456"))

	doc2, evidence := setupDeCamEvidence(t)
	doc.Mf.CardSecurity = doc2.Mf.CardSecurity
	domainParams := mustStandardisedDomainParams(t, evidence.ParameterId)
	pubMapIC := mustDecodeX962EcPoint(t, domainParams.ec, evidence.ChipMapPub)

	paceConfig, err := paceConfigGetByOID(oid.OidPaceEcdhCamAesCbcCmac256)
	if err != nil {
		t.Fatal(err)
	}

	ecadIC := encryptCaIC(t, cryptoutils.AES, ksEnc, make([]byte, (domainParams.ec.OrderBits()+7)/8))
	err = pace.doCamEcdh(paceConfig, domainParams, pubMapIC, ecadIC)
	if err == nil || !strings.Contains(err.Error(), "PACE CAM verification failed") {
		t.Fatalf("expected the CAM verification to fail, got %v", err)
	}
}

// Private keys of zero in an evidence file have no public keys: nothing can be re-derived.
func TestVerifyEvidenceRejectsZeroScalars(t *testing.T) {
	doc, evidence := setupDeCamEvidence(t)

	paceConfig, err := paceConfigGetByOID(evidence.PaceOid)
	if err != nil {
		t.Fatal(err)
	}
	ec := mustStandardisedDomainParams(t, evidence.ParameterId).ec
	order := ec.Order().Bytes()

	sharedSecret, err := ec.SharedSecret(evidence.TermKaPri, mustDecodeX962EcPoint(t, ec, evidence.ChipKaPub))
	if err != nil {
		t.Fatal(err)
	}
	ksEnc := cryptoutils.KDF(sharedSecret, cryptoutils.KDF_COUNTER_KSENC, paceConfig.cipher, paceConfig.keyLengthBits)

	for _, tc := range []struct {
		name   string
		want   string
		modify func(*document.PaceCamEvidence)
	}{
		{"TermMapPri of zero", "TermMapPri:", func(e *document.PaceCamEvidence) { e.TermMapPri = make([]byte, len(e.TermMapPri)) }},
		{"TermMapPri at the group order", "TermMapPri:", func(e *document.PaceCamEvidence) { e.TermMapPri = order }},
		{"TermKaPri of zero", "TermKaPri:", func(e *document.PaceCamEvidence) { e.TermKaPri = make([]byte, len(e.TermKaPri)) }},
		{"TermKaPri at the group order", "TermKaPri:", func(e *document.PaceCamEvidence) { e.TermKaPri = order }},
		{"CA_IC of zero", "PACE CAM verification failed", func(e *document.PaceCamEvidence) {
			e.EcadIC = encryptCaIC(t, paceConfig.cipher, ksEnc, make([]byte, len(order)))
		}},
		{"CA_IC at the group order", "PACE CAM verification failed", func(e *document.PaceCamEvidence) {
			e.EcadIC = encryptCaIC(t, paceConfig.cipher, ksEnc, order)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := *evidence
			tc.modify(&input)
			result, err := VerifyEvidence(doc, &input)
			if result != nil || err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected an error with %q and nil result, got result %v, err %v", tc.want, result, err)
			}
		})
	}
}
