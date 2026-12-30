package pace

import (
	"encoding/asn1"
	"errors"
	"math/big"
	"reflect"
	"strings"
	"testing"

	"github.com/gmrtd/gmrtd/cryptoutils"
	"github.com/gmrtd/gmrtd/document"
	"github.com/gmrtd/gmrtd/internal/testlog"
	"github.com/gmrtd/gmrtd/iso7816"
	"github.com/gmrtd/gmrtd/oid"
	"github.com/gmrtd/gmrtd/password"
	"github.com/gmrtd/gmrtd/utils"
)

// Worked example of ICAO 9303-11 Appendix H.1: PACE-ECDH-IM with AES-128 on brainpoolP256r1.
var (
	icaoImCardAccessBytes = utils.HexToBytes("31143012060A04007F0007020204040202010202010D")
	icaoImNonceS          = utils.HexToBytes("2923BE84E16CD6AE529049F1F1BBE9EB")
	icaoImNonceT          = utils.HexToBytes("5DD4CBFC96F5453B130D890A1CDBAE32")
	icaoImRp              = utils.HexToBytes("A2F8FF2DF50E52C6599F386ADCB595D229F6A167ADE2BE5F2C3296ADD5B7430E")
	icaoImMappedG         = cryptoutils.NewEcPoint(
		utils.HexToBytes("8E82D31559ED0FDE92A4D0498ADD3C23BABA94FB77691E31E90AEA77FB17D427"),
		utils.HexToBytes("4C1AE14BD0C3DBAC0C871B7F3608169364437CA30AC243A089D3F266C1E60FAD"))
	icaoImTermPri = utils.HexToBytes("A73FB703AC1436A18E0CFA5ABB3F7BEC7A070E7A6788486BEE230C4A22762595")
	icaoImChipPub = utils.HexToBytes("0467F78E5F7F7686082B293E8D087E056916D0F74BC01A5F8957D0DE45691E51E8932B69A962B52A0985AD2C0A271EE6A13A8ADDDCD1A3A994B9DED257F4D22753")
	icaoImSecret  = utils.HexToBytes("4F150FDE1D4F0E38E95017B891BAE17133A0DF45B0D3E18B60BA7BEAFDC2C713")
)

const (
	icaoImKsEnc = "0D3FEB33251A6370893D62AE8DAAF51B"
	icaoImKsMac = "B01E89E3D9E8719E586B50B4A7506E0B"
)

// icaoImSession is the worked example as an APDU exchange. Appendix H.1 does not name the MRZ
// that its password key comes from, so the nonce is encrypted here with the key of the MRZ in
// Appendix G; every other value is that of H.1. The example's own key and encrypted nonce are
// checked in TestIntegratedMappingWorkedExample.
var icaoImSession = [][2]string{
	{"0022C1A412800A04007F0007020204040283010184010D", "9000"},
	{"10860000027C0000", "7C12801058934977E13BB15341E1822ABB1A8E959000"},
	{"10860000147C1281105DD4CBFC96F5453B130D890A1CDBAE3200", "7C0282009000"},
	{"10860000457C4383410489CBA23FFE96AA18D824627C3E934E54A9FD0B87A95D1471DC1C0ABFDCD640D46755DE9B7B778280B6BEBD57439ADFEB0E21FD4ED6DF42578C13418A59B34C3700",
		"7C4384410467F78E5F7F7686082B293E8D087E056916D0F74BC01A5F8957D0DE45691E51E8932B69A962B52A0985AD2C0A271EE6A13A8ADDDCD1A3A994B9DED257F4D227539000"},
	{"008600000C7C0A8508450F02B86F6A090900", "7C0A860875D4D96E8D5B03089000"},
}

// imSession is a PACE-IM session with the terminal's nonce and private key fixed.
type imSession struct {
	cardAccess   []byte
	pass         func() (*password.Password, error)
	nonceT       []byte
	termPri      []byte
	exchanges    [][2]string
	expOid       asn1.ObjectIdentifier
	ksEnc, ksMac string
}

var icaoIm = imSession{
	cardAccess: icaoImCardAccessBytes,
	pass:       func() (*password.Password, error) { return password.NewPasswordMrzi("T22000129", "640812", "101031") },
	nonceT:     icaoImNonceT,
	termPri:    icaoImTermPri,
	exchanges:  icaoImSession,
	expOid:     oid.OidPaceEcdhImAesCbcCmac128,
	ksEnc:      icaoImKsEnc,
	ksMac:      icaoImKsMac,
}

// jmrtdIm was recorded against an emulated chip whose mapping, key derivation and tokens are
// computed by JMRTD 0.8.11 and Bouncy Castle: PACE-ECDH-IM with AES-256 on brainpoolP256r1.
var jmrtdIm = imSession{
	cardAccess: utils.HexToBytes("31143012060A04007F0007020204040402010202010D"),
	pass:       func() (*password.Password, error) { return password.NewPasswordCan("123456"), nil },
	nonceT:     utils.HexToBytes("E464F0CA21106368E174E6889DB796755B34D5EC50F6200384FA050F29FCA4EA"),
	termPri:    utils.HexToBytes("0F136358CFC184BDBBC6C0463EDB6668ECABF520B5727E862C26BEA794F97C53"),
	exchanges: [][2]string{
		{"0022C1A412800A04007F0007020204040483010284010D", "9000"},
		{"10860000027C0000", "7C22802078A38B9462D5737C427AA43186E097B9D20C4C198C95E3396814A807622519179000"},
		{"10860000247C228120E464F0CA21106368E174E6889DB796755B34D5EC50F6200384FA050F29FCA4EA00", "7C0282009000"},
		{"10860000457C43834104871234BFCAE324BBDB86A64B82ACF3EBF6945634EECDF8A059DA36AFF7773B348B374EC47447EF2FD037170AE52E2872177B3277B073BC172F4E815F9CA6D35B00", "7C4384410440519F089951717ADBD2A8429588D7CAFCE2E01987974CB85FDF7F2C81AC25C4077543C5074DED8EBEE9B713305FB7D0CB24CFEDFB55C9395B5E553DC8EC43C89000"},
		{"008600000C7C0A850878ADAF2339771C7A00", "7C0A860881203E76D7BBB7219000"},
	},
	expOid: oid.OidPaceEcdhImAesCbcCmac256,
	ksEnc:  "816B093FEBBB3670A815202769210DE58F0FD0D72B9614A17884CA9793E8A9FE",
	ksMac:  "50E223E1E12D74B5C96455B91A6C10222AA01B843A01BF44F3D81D47945CF76B",
}

// newPace sets up PACE for the session over transceiver.
func (session *imSession) newPace(t *testing.T, transceiver iso7816.Transceiver) *Pace {
	t.Helper()

	var doc document.Document
	var err error
	if doc.Mf.CardAccess, err = document.NewCardAccess(session.cardAccess); err != nil {
		t.Fatalf("NewCardAccess error: %s", err)
	}
	pass, err := session.pass()
	if err != nil {
		t.Fatalf("password error: %s", err)
	}

	pace := NewPace(iso7816.NewNfcSession(transceiver), &doc, pass)
	pace.randomBytes = func(int) []byte { return session.nonceT }
	pace.keyGeneratorEc = fixedKeys(func(*cryptoutils.Curve) cryptoutils.EcKeypair {
		// NB public key is a dummy as PACE derives it from the mapped generator
		return cryptoutils.NewEcKeypair(session.termPri, []byte{0}, []byte{0})
	})
	return pace
}

func mustPaceConfig(t *testing.T, paceOid string) *PaceConfig {
	t.Helper()
	config, ok := paceConfig[paceOid]
	if !ok {
		t.Fatalf("unknown PACE OID %s", paceOid)
	}
	return &config
}

func TestIntegratedMappingWorkedExample(t *testing.T) {
	config := mustPaceConfig(t, oid.OidPaceEcdhImAesCbcCmac128.String())
	ec := cryptoutils.BrainpoolP256r1()

	nonce, err := config.decryptNonce(utils.HexToBytes("591468CDA83D65219CCCB8560233600F"), utils.HexToBytes("143DC40C08C8E891FBED7DEDB92B64AD"))
	if err != nil {
		t.Fatalf("decryptNonce error: %s", err)
	}
	if !reflect.DeepEqual(nonce, icaoImNonceS) {
		t.Fatalf("nonce differs to expected [Act] %X [Exp] %X", nonce, icaoImNonceS)
	}

	element, err := config.integratedMappingRandom(nonce, icaoImNonceT, ec.Prime())
	if err != nil {
		t.Fatalf("integratedMappingRandom error: %s", err)
	}
	if exp := new(big.Int).SetBytes(icaoImRp); element.Cmp(exp) != 0 {
		t.Fatalf("Rp(s,t) differs to expected [Act] %X [Exp] %X", element, exp)
	}

	mappedG, err := integratedMappingPoint(element, ec)
	if err != nil {
		t.Fatalf("integratedMappingPoint error: %s", err)
	}
	if !mappedG.Equal(*icaoImMappedG) {
		t.Fatalf("mapped generator differs to expected [Act] %s [Exp] %s", mappedG, icaoImMappedG)
	}

	secret, err := ec.SharedSecret(icaoImTermPri, mustDecodeX962EcPoint(t, ec, icaoImChipPub))
	if err != nil {
		t.Fatalf("SharedSecret error: %s", err)
	}
	for name, values := range map[string][2][]byte{
		"shared secret": {secret, icaoImSecret},
		"KSenc":         {cryptoutils.KDF(secret, cryptoutils.KDF_COUNTER_KSENC, config.cipher, config.keyLengthBits), utils.HexToBytes(icaoImKsEnc)},
		"KSmac":         {cryptoutils.KDF(secret, cryptoutils.KDF_COUNTER_KSMAC, config.cipher, config.keyLengthBits), utils.HexToBytes(icaoImKsMac)},
	} {
		if !reflect.DeepEqual(values[0], values[1]) {
			t.Errorf("%s differs to expected [Act] %X [Exp] %X", name, values[0], values[1])
		}
	}
}

func TestDoPace_IM(t *testing.T) {
	for name, session := range map[string]*imSession{"ICAO 9303-11 H.1": &icaoIm, "JMRTD": &jmrtdIm} {
		t.Run(name, func(t *testing.T) {
			logs := testlog.CaptureDebug(t)

			var chip iso7816.MockTransceiver
			for _, exchange := range session.exchanges {
				chip.AddReqRsp(exchange[0], exchange[1])
			}
			pace := session.newPace(t, &chip)

			result, camResult, err := pace.DoPACE()
			if err != nil {
				t.Fatalf("DoPACE error: %s", err)
			}
			testlog.AssertNoSecrets(t, logs.String(), map[string]string{
				"password":                           pace.password.Password,
				"terminal key-agreement private key": utils.BytesToHex(session.termPri),
				"ksEnc":                              session.ksEnc,
				"ksMac":                              session.ksMac,
			})

			expResult := &document.PaceResult{Success: true, Oid: session.expOid, ParameterId: 13}
			if !reflect.DeepEqual(result, expResult) {
				t.Errorf("Result differs to expected [Act] %+v [Exp] %+v", result, expResult)
			}
			if camResult != nil {
				t.Errorf("Unexpected PACE-CAM result for IM")
			}

			smExp, err := iso7816.NewSecureMessaging(cryptoutils.AES, utils.HexToBytes(session.ksEnc), utils.HexToBytes(session.ksMac))
			if err != nil {
				t.Fatalf("NewSecureMessaging error: %s", err)
			}
			smAct, ok := pace.nfcSession.SM().(*iso7816.SecureMessaging)
			if !ok || !smExp.Equal(*smAct) {
				t.Errorf("SecureMessaging differs to expected")
			}
		})
	}
}

func TestDoPaceImRejectsFailedExchange(t *testing.T) {
	for _, tc := range []struct {
		name            string
		step            int
		response, cause string
	}{
		{"nonce longer than the cipher allows", 1, "7C228020" + strings.Repeat("00", 32) + "9000", "invalid nonce length"},
		{"chip rejects terminal nonce", 2, "6A80", "bad rApdu status: 6a80"},
		{"missing mapping data", 2, "7C009000", "missing tag 82 within 7C"},
		{"mapping data not empty", 2, "7C038201009000", "unexpected mapping data"},
		{"malformed mapping data", 2, "7C05829000", "TLV decode error"},
		{"invalid key agreement point", 3, "7C038401049000", "unable to decode X9.62 EC point"},
		{"wrong chip token", 4, "7C0A860875D4D96E8D5B03099000", "Incorrect TIC"},
		{"chip rejects final token exchange", 4, "6300", "bad rApdu status: 6300"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var chip iso7816.MockTransceiver
			for _, exchange := range icaoImSession[:tc.step] {
				chip.AddReqRsp(exchange[0], exchange[1])
			}
			chip.AddReqRsp(icaoImSession[tc.step][0], tc.response)
			if tc.step == 1 {
				chip.AddReqRsp(icaoImSession[2][0], icaoImSession[2][1])
			}
			pace := icaoIm.newPace(t, &chip)

			result, camResult, err := pace.DoPACE()
			if err == nil || !strings.Contains(err.Error(), tc.cause) {
				t.Fatalf("expected %q, got %v", tc.cause, err)
			}
			if result == nil || result.Success || camResult != nil || pace.nfcSession.SM() != nil {
				t.Fatal("failed handshake produced success, CAM evidence, or secure messaging")
			}
		})
	}
}

// TestIntegratedMappingJmrtd compares the mapping with values computed by JMRTD 0.8.11, for
// every curve that the Integrated Mapping can be used with and for every cipher.
func TestIntegratedMappingJmrtd(t *testing.T) {
	for _, tc := range []struct {
		paramID        int
		paceOid        asn1.ObjectIdentifier
		s, t, rp, x, y string
	}{
		{8, oid.OidPaceEcdhIm3DesCbcCbc,
			"9594BFBD24263A64A00858DF8CA2424D", "10FD905E22EE349FDD62BCA950CA7A64",
			"DB5854B1EF2B7AEFEE7DDE406E86E9F4EE482ED6BEBB92DB",
			"59D266C15CF91AB7956D46973F9985B51D4C39A0B82B8DFB",
			"5CB0830CD5DE678C2729B4B4108F3E6765F7ED90BC9695C1"},
		{9, oid.OidPaceEcdhImAesCbcCmac128,
			"471F5BB4C98ED15FDC7D31862451B13E", "B51282DA51C35B904F5795FD8F945C7D",
			"4E1C85D8BE6E5E11C1A6B229CCE4A59EF0E7A15DECAB1266",
			"07CF43A6C198BF5CE2D184B87E2FEB0426A592AB6779CBDF",
			"7DC8308D13259E4E35A9BEE88746C854EC5D790FE7B356AC"},
		{11, oid.OidPaceEcdhImAesCbcCmac192,
			"D0A8C3BE533ACAB9DFFD4A8FE9AB3D8E7BB112F0DE4BF84A33470BE3D109AC5F", "67F2912112AE928B4358A11DC3306AE8E645C2F3C763D81B",
			"C33CA28CED4D47DD311624311362DBD150E28804B342D77BBF0F6AE2",
			"25A5C08609A62739BF5B274DC1BE670747761AE48BC51FC4E694D745",
			"A900C114B44C08A45E83C4E3784D716765BE910D9173C3FFABA79897"},
		{12, oid.OidPaceEcdhImAesCbcCmac256,
			"662D98C2F218E2DCB63BFD2D51492C60B3C4D6EF6830F9A80D577FA2FFD2CDFB", "66A01B1A814EF9FCD8CE99F2D094DBEFA9EC78191E9CE56F9B73E8BCAE116740",
			"61ABAC9F14E562E026104A7C814D3C7589BFEB6F9E6BA62BA567033CA4C3C6FE",
			"B3FF949209253F4AE822DFCD29069E3AC540A4F56EAA2F639E7A9DB5AA7CEDDD",
			"20DBD5DAC2DF5C3E11BEB769C9F5D2B6025FEC2436097AE90B55E044D1F8FDB8"},
		{13, oid.OidPaceEcdhIm3DesCbcCbc,
			"F2720C181A847A9EBB748FEE2555B32A", "6A436A418F19E0261D022F2AFC4300DE",
			"69C6440C962DAA98F74B69C9BB59ADFEC376B21D21BA61D48AF186EF1C8164B4",
			"5D9AF2A2A9A31794A5607C195DCE450A4F8D1309A27C53B2A9E2103BEEA465B0",
			"63089FB5E1946AB4FCFB1D7A8BE8F92329779A0E76F6861EA6222AA029728595"},
		{13, oid.OidPaceEcdhImAesCbcCmac128,
			"493C54182F170EFB747DE8D7D56B2A63", "94F75A67C605E1E8264A206332B5C8B3",
			"4E651A575D2030EA336C9266C939FE2BF5F9BC9B475CF0B1D00DB21A3FC2DCF4",
			"3B204AA43514064738364BC2B4008FDD7B523DCBA59970231BF423E513CF9524",
			"1CAF7FF3BEEFA6536B109E2F3B36302F97403F4D4217ADA3305C486263D6D63D"},
		{13, oid.OidPaceEcdhImAesCbcCmac192,
			"134DAEC6B9612CD4ECC507B1F9794EF01BFE50375F85399B984853A244FAB7A9", "B4FB40AF397895A07033C14F8990D10A77EA5B173459CE42",
			"9FEB9E7336AE050739CDF9A8D0C07DD1ED57569EE5B79804FDE2E486C9D08092",
			"1FA207A4207780D72ACA9F2CF14FC9E614E2E9AD579E1BBC0BF21989BB3B172F",
			"4AEDC4C6ED139A1BD56FBA453B1019184224020DE3DC0A1514167305CB13AD78"},
		{13, oid.OidPaceEcdhImAesCbcCmac256,
			"1F3D969C1AE8243C714DC605CC3B10DE6AF3ACF58EE0941CFC9220C7AFB9E936", "5A58DD819DA9DF03D0F0E96768EFFE387A88BED255C1FEFED9F034CFD0BA3EC8",
			"9A91175D4498916F2E9418A7B0DD22DB65BADB2334E92192F765E707AD331EDB",
			"72646B4E6DD9AA750CD57305A09BEBE00F6D1DFDE8700932E4A13007ADCB2AE5",
			"013C97AE5C99D2D794040FE9FD5276EDF75E4907A54033D6DF4C87BB420F5742"},
		{14, oid.OidPaceEcdhImAesCbcCmac128,
			"493645DB84F5837E9D8BA3F220908ED1", "2CC782FCF65504F637630F7C40C3328A",
			"0F604E544AC626FEDF691BC01A86AF3A70CDA6898E8E1796DB44A4AF1C8196F287AB237CA8950621",
			"C4540D3EF2808B7AD2BC3FF69EEABCA4AC63A9D98EAA82F9850C85D2FDAB3618CFFE894B9FEC8432",
			"640EFAFF01E43EDD82F064DDC0F0AB92330349CF0B4C948A246C5A14F0D3D6464B96364F5D21571E"},
		{15, oid.OidPaceEcdhImAesCbcCmac192,
			"1968177B1BEAC89A1C16B8C9004C39D10DD5A440675C72F9562A9F6AA0452C0A", "AA4C10992CDCB6E02C5F691C8B8E80FDE41E132286444F77",
			"52ABC8D1C3A7915B2CC194CD5494DD36A24F122343722098EB9A22D6A83E1F6044ADCC7DC6B140ABC4674F19576931AA",
			"D72865EA22BF9BCCE2D2FF4E010C0C43BD0FA099F8FF2EBDBABC6550A1832FEE20DBC9031B965E836BBE21FFE7E52604",
			"72638B1A9333C4F2F4F5B280DB774E1CD59245BC1F7337DD254C3153D6237A5E8C8E679B7F47CC3C5788017B4DEC0F5E"},
		{16, oid.OidPaceEcdhImAesCbcCmac256,
			"A6E183D702D072F75FC7A28CAF39DF86F2D4BD22A435235183E23E95CFD35BDC", "DBC829C364C546D1E545E0B13701ACD14AD345C163E7696C3C858A7D033527C2",
			"2923E0608BF6FA93588D5D7D32225AD6BCFAA78197A2472941029325BCEBEB3A499531B640C4B5D19E461CAF45074CD9",
			"197A8E49E9D2861ADD8AEEEFBFF41A5AE4C6158B416D9044A19725A54CF2F9BE24AF368735FABC1C4948B89CA175E1F1",
			"493DB99FDBCB7DE7517D5C7913E7108D9EFB2561B6F34CCA06D920899B855F343E21BFC06D68604595AAE22B55E71DC2"},
		{17, oid.OidPaceEcdhIm3DesCbcCbc,
			"6E63F01D6A8D02877BF40961F90FE65C", "6BBA128859C8D980552188C091C28780",
			"9EF27052D07416B9B41E2992A1B2FF73AE38D268522D91AE63A8B95561233EE01BD7970D83A409BA686FB00CF8ED4DE9687C7418B794A19227694C98897A1CF8",
			"8036187BD37D69B97E9244295F099B949A554689A511513D25CF67B7E479E4A9A0996325011CFA15AF28E413F39D675391F7982EC7680941868E40EEEA05D2FE",
			"47992DC3B7600B4EB29C4BB6EE9ABDFC3F767538D52E6B4794B8B38C26680EC3CC2EF01BB9115BE530E3F9387F7B14BCAE71BB0861BD17F66E64D6BAFB9B5E93"},
		{18, oid.OidPaceEcdhImAesCbcCmac192,
			"3E85B6562DE2867B24A01F4FE7D80396F546EA60D8F42466CE12D59E3E2865B1", "724434B728BA0F63335750ED29A68EF1DC29F2949AB835E0",
			"018250EA52AEC44BE52C947E44C7045059E44126A49199D37B08D03027B834662B0D40A1FAA51C255275F271A42C7C7AFD7B62D8BB0547A4176E0E73350D3D49BF0F",
			"0030369E3C628BF265D1C2F15BD48510EE8F0E6A385A15F2160AA4954EBABD40ED103A0BD109E6E67B7631F7F22824DCB90046C91BFBD5C865ECD4C3BDB09E6764B4",
			"009138679CC6DCF88E62F725BBEA85C60DA5FD0558338666BE0EF00BDF4351424F7D90DC60939250223E38061B399B887F74C71BE495274695808771018EB50202B7"},
	} {
		ec := mustStandardisedDomainParams(t, tc.paramID).ec
		config := mustPaceConfig(t, tc.paceOid.String())
		t.Run(ec.Name()+"/"+oid.OidDesc(tc.paceOid), func(t *testing.T) {
			element, err := config.integratedMappingRandom(utils.HexToBytes(tc.s), utils.HexToBytes(tc.t), ec.Prime())
			if err != nil {
				t.Fatalf("integratedMappingRandom error: %s", err)
			}
			if exp := new(big.Int).SetBytes(utils.HexToBytes(tc.rp)); element.Cmp(exp) != 0 {
				t.Fatalf("Rp(s,t) differs to expected [Act] %X [Exp] %X", element, exp)
			}

			mappedG, err := integratedMappingPoint(element, ec)
			if err != nil {
				t.Fatalf("integratedMappingPoint error: %s", err)
			}
			if exp := cryptoutils.NewEcPoint(utils.HexToBytes(tc.x), utils.HexToBytes(tc.y)); !mappedG.Equal(*exp) {
				t.Fatalf("mapped generator differs to expected [Act] %s [Exp] %s", mappedG, exp)
			}
		})
	}
}

func TestIntegratedMappingErrors(t *testing.T) {
	config := mustPaceConfig(t, oid.OidPaceEcdhImAesCbcCmac192.String())
	ec := cryptoutils.P256()

	for name, nonces := range map[string][2]int{
		"short chip nonce":     {16, 24},
		"long chip nonce":      {48, 24},
		"empty chip nonce":     {0, 24},
		"short terminal nonce": {32, 16},
		"long terminal nonce":  {32, 32},
	} {
		if _, err := config.integratedMappingRandom(make([]byte, nonces[0]), make([]byte, nonces[1]), ec.Prime()); err == nil {
			t.Errorf("%s: error expected", name)
		}
	}

	unknownCipher := &PaceConfig{mapping: IM, cipher: -1, keyLengthBits: 128}
	if _, err := unknownCipher.integratedMappingRandom(icaoImNonceS, icaoImNonceT, ec.Prime()); err == nil {
		t.Error("error expected for an unknown cipher")
	}

	// t = 0, 1 and -1 have no point encoding
	for _, element := range []*big.Int{new(big.Int), big.NewInt(1), new(big.Int).Sub(ec.Prime(), big.NewInt(1))} {
		if _, err := integratedMappingPoint(element, ec); err == nil {
			t.Errorf("error expected for field element %X", element)
		}
	}

	if _, err := integratedMappingPoint(big.NewInt(2), cryptoutils.P224()); err == nil {
		t.Error("error expected for P-224")
	}
}

// TestMapNonceImEcDhRejectsCurve covers a curve without a point encoding, which selectPaceConfig
// never selects for the Integrated Mapping.
func TestMapNonceImEcDhRejectsCurve(t *testing.T) {
	var chip iso7816.MockTransceiver
	chip.AddReqRsp(icaoImSession[2][0], icaoImSession[2][1])
	pace := icaoIm.newPace(t, &chip)
	config := mustPaceConfig(t, oid.OidPaceEcdhImAesCbcCmac128.String())

	_, err := pace.mapNonceImEcDh(config, mustStandardisedDomainParams(t, 10), icaoImNonceS)
	if err == nil || !strings.Contains(err.Error(), "P-224 cannot be used with the Integrated Mapping") {
		t.Fatalf("expected P-224 to be rejected, got %v", err)
	}
}

func TestSelectPaceConfigIntegratedMapping(t *testing.T) {
	for _, tc := range []struct {
		name            string
		cardAccessBytes []byte
		expOid          string // empty if an error is expected
		local           bool
	}{
		{"ECDH-IM", icaoImCardAccessBytes, oid.OidPaceEcdhImAesCbcCmac128.String(), false},
		{"ECDH-GM preferred to ECDH-IM", utils.HexToBytes("31283012060A04007F0007020204040402010202010D3012060A04007F0007020204020202010202010D"), oid.OidPaceEcdhGmAesCbcCmac128.String(), false},
		{"DH-IM", utils.HexToBytes("31143012060A04007F00070202040302020102020100"), "", true},
		{"DH-IM with an elliptic curve", utils.HexToBytes("31143012060A04007F0007020204030202010202010D"), "", true},
		{"ECDH-IM with P-224", utils.HexToBytes("31143012060A04007F0007020204040202010202010A"), "", false},
		{"ECDH-IM without ParameterId", utils.HexToBytes("3111300F060A04007F00070202040402020102"), "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cardAccess, err := document.NewCardAccess(tc.cardAccessBytes)
			if err != nil {
				t.Fatalf("NewCardAccess error: %s", err)
			}

			config, _, err := selectPaceConfig(cardAccess)
			if tc.expOid != "" {
				if err != nil || config.oid.String() != tc.expOid {
					t.Fatalf("expected %s, got %v (err: %v)", tc.expOid, config, err)
				}
				return
			}
			if err == nil {
				t.Fatal("error expected")
			}
			if got := errors.Is(err, ErrPACEUnsupportedLocally); got != tc.local {
				t.Fatalf("errors.Is(err, ErrPACEUnsupportedLocally) = %v, want %v (err: %s)", got, tc.local, err)
			}
		})
	}
}

func TestDoIntegratedMappingDhNotImplemented(t *testing.T) {
	config := mustPaceConfig(t, oid.OidPaceDhImAesCbcCmac128.String())
	pace := NewPace(iso7816.NewNfcSession(new(iso7816.MockTransceiver)), &document.Document{}, password.NewPasswordCan("123456"))

	if err := pace.doIntegratedMapping(config, &DomainParams{id: 0, isECDH: false}, make([]byte, 16)); err == nil {
		t.Fatal("expected error for DH (not implemented)")
	}
}
