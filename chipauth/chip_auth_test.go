package chipauth

import (
	"bytes"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"github.com/gmrtd/gmrtd/internal/testlog"
	"log"
	"math/big"
	"reflect"
	"strings"
	"testing"

	"github.com/gmrtd/gmrtd/cryptoutils"
	"github.com/gmrtd/gmrtd/document"
	"github.com/gmrtd/gmrtd/iso7816"
	"github.com/gmrtd/gmrtd/oid"
	"github.com/gmrtd/gmrtd/utils"
)

func TestChipEmptyDoc(t *testing.T) {
	// for an empty document, we expect Chip-Auth to silently ignore without any error
	// - this includes cases where there is insufficient data to perform CA (e.g. missing DG14)
	var doc document.Document

	nfc := iso7816.NewNfcSession(&iso7816.StaticTransceiver{})

	ca := NewChipAuth(nfc, &doc)

	result, err := ca.DoChipAuth()

	if err != nil {
		t.Errorf("unexpected error: %s", err)
	}

	if result != nil {
		t.Errorf("unexpected result")
	}
}

func TestCaAdvertised(t *testing.T) {
	testCases := []struct {
		document  document.Document
		expResult bool
	}{
		{
			// false: missing DG14
			document:  document.Document{},
			expResult: false,
		},
		{
			// false: DG14, but missing CA Info/PubKey
			document: func() document.Document {
				doc := document.Document{}
				err := doc.NewDG(14, utils.HexToBytes("6E1631143012060A04007F0007020204020402010202010D"))
				if err != nil {
					log.Panicf("Unexpected error: %s", err)
				}
				return doc
			}(),
			expResult: false,
		},
		{
			// true: nominal case
			document: func() document.Document {
				doc := document.Document{}
				err := doc.NewDG(14, utils.HexToBytes("6E82017E3182017A300D060804007F0007020202020101300F060A04007F000702020302020201013012060A04007F0007020204020202010202010D30820142060904007F000702020102308201333081EC06072A8648CE3D02013081E0020101302C06072A8648CE3D0101022100A9FB57DBA1EEA9BC3E660A909D838D726E3BF623D52620282013481D1F6E5377304404207D5A0975FC2C3057EEF67530417AFFE7FB8055C126DC5C6CE94A4B44F330B5D9042026DC5C6CE94A4B44F330B5D9BBD77CBF958416295CF7E1CE6BCCDC18FF8C07B60441048BD2AEB9CB7E57CB2C4B482FFC81B7AFB9DE27E1E3BD23C23A4453BD9ACE3262547EF835C3DAC4FD97F8461A14611DC9C27745132DED8E545C1D54C72F046997022100A9FB57DBA1EEA9BC3E660A909D838D718C397AA3B561A6F7901E0E82974856A7020101034200041983917269AC877C0B61544C2C022000D2A5ABA723E2D80141E648B40911DC3459761F27480E4B57181A53D8FE1190EA86C939AC14363178CAFFC621F0F905C3"))
				if err != nil {
					log.Panicf("Unexpected error: %s", err)
				}
				return doc
			}(),
			expResult: true,
		},
		{
			// true: missing CAInfo, but PubKey present (e.g. infer use-case for some old passports)
			document: func() document.Document {
				doc := document.Document{}
				err := doc.NewDG(14, utils.HexToBytes(frDG14Hex))
				if err != nil {
					log.Panicf("Unexpected error: %s", err)
				}
				return doc
			}(),
			expResult: true,
		},
	}
	for i, tc := range testCases {
		t.Run(fmt.Sprintf("case_%d", i), func(t *testing.T) {

			result := caAdvertised(&tc.document)

			if result != tc.expResult {
				t.Errorf("Result differs to expected (act:%t, exp:%t)", result, tc.expResult)
			}
		})
	}
}

func TestResolveCAInfo(t *testing.T) {
	testCases := []struct {
		secInfos       *document.SecurityInfos
		expError       bool
		expCaInfo      *document.ChipAuthenticationInfo
		expCaAlgInfo   *CaAlgorithmInfo
		expAlgInferred bool
	}{
		{
			// error: empty security-infos, so nothing to resolve
			secInfos:       &document.SecurityInfos{},
			expError:       true,
			expCaInfo:      nil,
			expCaAlgInfo:   nil,
			expAlgInferred: false,
		},
		{
			// success: CAInfo - without KeyId
			secInfos: func() *document.SecurityInfos {
				secInfos, err := document.DecodeSecurityInfos(utils.HexToBytes("3111300F060A04007F00070202030202020101"))
				if err != nil {
					log.Panicf("Unexpected error: %s", err)
				}
				return secInfos
			}(),
			expError:       false,
			expCaInfo:      &document.ChipAuthenticationInfo{Raw: utils.HexToBytes("300F060A04007F00070202030202020101"), Protocol: asn1.ObjectIdentifier{0, 4, 0, 127, 0, 7, 2, 2, 3, 2, 2}, Version: 1},
			expCaAlgInfo:   &CaAlgorithmInfo{targetOid: oid.OidPkEcdh, cipherAlg: 2, keySizeBits: 128, weighting: 2128},
			expAlgInferred: false,
		},
		{
			// error: CAInfo - without KeyId - but with INVALID Protocol
			secInfos: func() *document.SecurityInfos {
				var secInfos document.SecurityInfos

				secInfos.ChipAuthInfos = append(secInfos.ChipAuthInfos,
					document.ChipAuthenticationInfo{Raw: utils.HexToBytes("300F060A04007F00070202030202000101"), Protocol: asn1.ObjectIdentifier{0, 4, 0, 127, 0, 7, 2, 2, 3, 2, 0}, Version: 1})

				return &secInfos
			}(),
			expError:       true,
			expCaInfo:      nil,
			expCaAlgInfo:   nil,
			expAlgInferred: false,
		},
		{
			// success: CAInfo - with KeyId
			secInfos: func() *document.SecurityInfos {
				secInfos, err := document.DecodeSecurityInfos(utils.HexToBytes("31153013060A04007F00070202030202020101020200C3"))
				if err != nil {
					log.Panicf("Unexpected error: %s", err)
				}
				return secInfos
			}(),
			expError:       false,
			expCaInfo:      &document.ChipAuthenticationInfo{Raw: utils.HexToBytes("3013060A04007F00070202030202020101020200C3"), Protocol: asn1.ObjectIdentifier{0, 4, 0, 127, 0, 7, 2, 2, 3, 2, 2}, Version: 1, KeyId: big.NewInt(195)},
			expCaAlgInfo:   &CaAlgorithmInfo{targetOid: oid.OidPkEcdh, cipherAlg: 2, keySizeBits: 128, weighting: 2128},
			expAlgInferred: false,
		},
		{
			// success: infer CA from key
			secInfos: func() *document.SecurityInfos {
				secInfos, err := document.DecodeSecurityInfos(utils.HexToBytes("3182015A30820142060904007F000702020102308201333081EC06072A8648CE3D02013081E0020101302C06072A8648CE3D0101022100FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF30440420FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC04205AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B0441046B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C2964FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5022100FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551020101034200048367FC170D90AD53A28C6526A9C7EC4F5C59C4F7F5D992583F951A1654B4D1D6332163A33D82CBF245154887A8812ED9A55C15AD9D5C5C463851875BBA9AEABD3012060A04007F0007020204020402010202010C"))
				if err != nil {
					log.Panicf("Unexpected error: %s", err)
				}
				return secInfos
			}(),
			expError:       false,
			expCaInfo:      &document.ChipAuthenticationInfo{Protocol: oid.OidCaEcdh3DesCbcCbc, Version: 1},
			expCaAlgInfo:   &CaAlgorithmInfo{targetOid: oid.OidPkEcdh, cipherAlg: 1, keySizeBits: 112, weighting: 2112},
			expAlgInferred: true,
		},
		{
			// error: infer CA from key - but with INVALID key protocol
			secInfos: func() *document.SecurityInfos {
				secInfos, err := document.DecodeSecurityInfos(utils.HexToBytes("3182015A30820142060904007F000702020102308201333081EC06072A8648CE3D02013081E0020101302C06072A8648CE3D0101022100FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF30440420FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC04205AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B0441046B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C2964FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5022100FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551020101034200048367FC170D90AD53A28C6526A9C7EC4F5C59C4F7F5D992583F951A1654B4D1D6332163A33D82CBF245154887A8812ED9A55C15AD9D5C5C463851875BBA9AEABD3012060A04007F0007020204020402010202010C"))
				if err != nil {
					log.Panicf("Unexpected error: %s", err)
				}
				// corrupt the protocol
				secInfos.ChipAuthPubKeyInfos[0].Protocol = oid.OidIcao
				return secInfos
			}(),
			expError:       true,
			expCaInfo:      nil,
			expCaAlgInfo:   nil,
			expAlgInferred: false,
		},
	}
	for i, tc := range testCases {
		t.Run(fmt.Sprintf("case_%d", i), func(t *testing.T) {
			caInfo, caAlgInfo, algInferred, err := resolveCAInfo(tc.secInfos)

			if !tc.expError {
				// error NOT expected
				if err != nil {
					t.Errorf("unexpected error: %s", err)
				}
			} else {
				// error expected
				if err == nil {
					t.Errorf("expected error")
				}
			}

			if !reflect.DeepEqual(caInfo, tc.expCaInfo) {
				t.Errorf("caInfo differs to expected (act:%+v, exp:%+v)", caInfo, tc.expCaInfo)
			}

			if !reflect.DeepEqual(caAlgInfo, tc.expCaAlgInfo) {
				t.Errorf("caAlgInfo differs to expected (act:%+v, exp:%+v)", caAlgInfo, tc.expCaAlgInfo)
			}

			if algInferred != tc.expAlgInferred {
				t.Errorf("algInferred differs to expected (act:%t, exp:%t)", algInferred, tc.expAlgInferred)
			}
		})
	}
}

const (
	atProtectedSelectDG14 = "0CA4020C1D8711011B2EE500E84960DF7F37AFE7ADFF53838E084500F3B43E192A5700"
	atSelectDG14Response  = "990290008E0803C4B125B4218CEF9000"
)

func TestChipAuthAT(t *testing.T) {
	logs := testlog.CaptureDebug(t)

	// CA test extracted from actual session with AT passport
	// 		DG14 CA entry         : 0.4.0.127.0.7.2.2.3.2.2 (id-CA-ECDH-AES-CBC-CMAC-128)
	//		DG14 Public Key params: Specified curve for 'brainpoolP256r1'
	//
	// NB no key-id is specified

	dg14bytes := utils.HexToBytes("6E82017E3182017A300D060804007F0007020202020101300F060A04007F000702020302020201013012060A04007F0007020204020202010202010D30820142060904007F000702020102308201333081EC06072A8648CE3D02013081E0020101302C06072A8648CE3D0101022100A9FB57DBA1EEA9BC3E660A909D838D726E3BF623D52620282013481D1F6E5377304404207D5A0975FC2C3057EEF67530417AFFE7FB8055C126DC5C6CE94A4B44F330B5D9042026DC5C6CE94A4B44F330B5D9BBD77CBF958416295CF7E1CE6BCCDC18FF8C07B60441048BD2AEB9CB7E57CB2C4B482FFC81B7AFB9DE27E1E3BD23C23A4453BD9ACE3262547EF835C3DAC4FD97F8461A14611DC9C27745132DED8E545C1D54C72F046997022100A9FB57DBA1EEA9BC3E660A909D838D718C397AA3B561A6F7901E0E82974856A7020101034200041983917269AC877C0B61544C2C022000D2A5ABA723E2D80141E648B40911DC3459761F27480E4B57181A53D8FE1190EA86C939AC14363178CAFFC621F0F905C3")

	var err error
	var doc *document.Document = &document.Document{}

	err = doc.NewDG(14, dg14bytes)
	if err != nil {
		t.Errorf("Unexpected error: %s", err)
	}

	var nfc *iso7816.NfcSession
	{
		var transceiver *iso7816.MockTransceiver = new(iso7816.MockTransceiver)

		// MSE:Set AT
		transceiver.AddReqRsp("0C2241A41D8711015D8F69B1EA365CCE4304970DB12421F38E085340D338128085E700", "990290008E083F5136E82A6C34779000")
		// General Authenticate
		transceiver.AddReqRsp("0C860000608751019E18F1BA79D805379752BB560EB70AAC3CE3BC5AFE2FDD4AEB325CA8B578B4A93B9F66A5DF40005F8E878535251D33DD974AAF77FB858773E5799FA9DC1034E89B1150EC7F0BB3DB4BF37A1B9EA4458A9701008E089D204D950C0B95DB00", "8711010B0A5DFFC7432DE4DEB604291377A05B990290008E08B3384A1F5D1579739000")
		// Select EF (DG14)
		transceiver.AddReqRsp(atProtectedSelectDG14, atSelectDG14Response)

		nfc = iso7816.NewNfcSession(transceiver)
	}

	// setup SM (and SSC)
	sm, err := iso7816.NewSecureMessaging(cryptoutils.AES, utils.HexToBytes("524170DE3419B7AF2F23E45AD6EF9595"), utils.HexToBytes("97893F5FDC29A5C13A924FE7D8ED44FD"))
	if err != nil {
		t.Errorf("Unexpected error: %s", err)
	}

	err = sm.SetSSC(utils.HexToBytes("000000000000000000000000000000F0"))
	if err != nil {
		t.Fatalf("Unexpected error: %s", err)
	}

	nfc.SetSecureMessaging(sm)

	// setup static EC keys for test
	getTestKeyGenEc := func() func(ec *cryptoutils.Curve) (keypair cryptoutils.EcKeypair) {
		var idx int
		return func(ec *cryptoutils.Curve) (keypair cryptoutils.EcKeypair) {
			switch idx {
			case 0:
				keypair = cryptoutils.NewEcKeypair(
					utils.HexToBytes("80EBAFC8A51BECD4D90BB640EE38C9FD5C12748D28AAA37096B98C4533C4F5F5"),
					utils.HexToBytes("4827C781BE1AC7A00B351214FD783AC76D99E831A6316C8FD6DE7BD96CFA31DA"),
					utils.HexToBytes("06B6B57BA380789729F4A028212A768C49BF5F97D98B1DB12BEEC1A1CD324FB2"))
			default:
				t.Fatalf("Invalid key-gen index (idx:%1d)", idx)
			}
			idx++
			return keypair
		}
	}

	chipAuth := NewChipAuth(nfc, doc)

	chipAuth.keyGeneratorEc = fixedKeys(getTestKeyGenEc())

	var result *document.ChipAuthResult

	result, err = chipAuth.DoChipAuth()
	testlog.AssertNoSecrets(t, logs.String(), map[string]string{
		"terminal private key": "80EBAFC8A51BECD4D90BB640EE38C9FD5C12748D28AAA37096B98C4533C4F5F5",
		"previous ksEnc":       "524170DE3419B7AF2F23E45AD6EF9595",
		"previous ksMac":       "97893F5FDC29A5C13A924FE7D8ED44FD",
		"ksEnc":                "C8E27260EFD3F318D18C080CBF11C7E6",
		"ksMac":                "A942190365204A21409EB28B52BF9160",
	})
	if err != nil {
		t.Errorf("Unexpected error: %s", err)
	}

	var expResult *document.ChipAuthResult = &document.ChipAuthResult{
		Success: true,
		Evidence: &document.ChipAuthEvidence{
			TermPri:    utils.HexToBytes("80EBAFC8A51BECD4D90BB640EE38C9FD5C12748D28AAA37096B98C4533C4F5F5"),
			TermPubKey: utils.HexToBytes("044827C781BE1AC7A00B351214FD783AC76D99E831A6316C8FD6DE7BD96CFA31DA06B6B57BA380789729F4A028212A768C49BF5F97D98B1DB12BEEC1A1CD324FB2"),
			SmRapdu:    utils.HexToBytes("990290008E0803C4B125B4218CEF9000"),
			SmSsc:      utils.HexToBytes("00000000000000000000000000000002"),
		},
	}

	if !reflect.DeepEqual(result, expResult) {
		t.Fatalf("Result differs to expected")
	}

	// verify that evidence can be independently verified
	verifyResult, err := VerifyEvidence(doc, result.Evidence)
	if err != nil {
		t.Errorf("VerifyEvidence unexpected error: %s", err)
	}
	if verifyResult == nil || !verifyResult.Success {
		t.Errorf("VerifyEvidence expected success")
	}

	var smExp *iso7816.SecureMessaging
	{
		smExp, err = iso7816.NewSecureMessaging(cryptoutils.AES, utils.HexToBytes("C8E27260EFD3F318D18C080CBF11C7E6"), utils.HexToBytes("A942190365204A21409EB28B52BF9160"))
		if err != nil {
			t.Errorf("Unable to setup smExp")
		}

		err = smExp.SetSSC(utils.HexToBytes("00000000000000000000000000000002"))
		if err != nil {
			t.Fatalf("Unexpected error: %s", err)
		}
	}

	// verify the post Secure-Messaging state (as this truly indicates whether it worked)
	var smAct *iso7816.SecureMessaging = nfc.SM().(*iso7816.SecureMessaging)
	if !smExp.Equal(*smAct) {
		t.Errorf("SM (Post) state differs to expected")
	}
}

func TestChipAuthDE(t *testing.T) {
	// CA test extracted from actual session with AT passport
	// 		DG14 CA entry         : 0.4.0.127.0.7.2.2.3.2.2 (id-CA-ECDH-AES-CBC-CMAC-128)
	//		DG14 Public Key params: Specified curve for 'brainpoolP256r1'
	//
	// NB key-id is specified - so public-key needs to be matching also using key-id

	dg14bytes := utils.HexToBytes("6E82019A31820196300D060804007F00070202020201013012060A04007F0007020204020202010202010D3012060A04007F0007020204060202010202010D3013060A04007F00070202030202020101020200C330820146060904007F000702020102308201333081EC06072A8648CE3D02013081E0020101302C06072A8648CE3D0101022100A9FB57DBA1EEA9BC3E660A909D838D726E3BF623D52620282013481D1F6E5377304404207D5A0975FC2C3057EEF67530417AFFE7FB8055C126DC5C6CE94A4B44F330B5D9042026DC5C6CE94A4B44F330B5D9BBD77CBF958416295CF7E1CE6BCCDC18FF8C07B60441048BD2AEB9CB7E57CB2C4B482FFC81B7AFB9DE27E1E3BD23C23A4453BD9ACE3262547EF835C3DAC4FD97F8461A14611DC9C27745132DED8E545C1D54C72F046997022100A9FB57DBA1EEA9BC3E660A909D838D718C397AA3B561A6F7901E0E82974856A7020101034200047036BC5D0BCF31913B59103BB6F2C0C98C99EF4C19B9517340B76BFE4EE2194C76C3F3314E021D4B092DB5A32AB7D6E297F2FBEAE45AA28DEFC4DA750FEAD54E020200C3")

	var err error
	var doc *document.Document = &document.Document{}

	err = doc.NewDG(14, dg14bytes)
	if err != nil {
		t.Errorf("Unexpected error: %s", err)
	}

	var nfc *iso7816.NfcSession
	{
		var transceiver *iso7816.MockTransceiver = new(iso7816.MockTransceiver)

		// MSE:Set AT
		transceiver.AddReqRsp("0C2241A41D871101980953D37F67558690045D78A853B18A8E08929767A2CEF172E200", "990290008E08FC873EBB62219C8A9000")
		// General Authenticate
		transceiver.AddReqRsp("0C8600006087510161912C367A6322D24AA1D4522DC47A7345369257672DF1D1163D506EB6489395D8083FAD393A394297CE8703C42F22C864C1F4C8E70EE1CF9B497ACF6579190D90F36CF9E16FE2149FF57247285D9E1E9701008E08A1D7A16EFBFD932C00", "87110123E7159AC9B0EF92CE1F6755B89697E3990290008E088972F1595E1508C29000")
		// Select EF (DG14)
		transceiver.AddReqRsp("0CA4020C1D871101FAD37EADBCDE7E6A0833035A9FFF5B708E0836560BBCE1FECD5F00", "990290008E0829D0E1EBBB61BE7A9000")

		nfc = iso7816.NewNfcSession(transceiver)
	}

	// setup SM (and SSC)
	sm, err := iso7816.NewSecureMessaging(cryptoutils.AES, utils.HexToBytes("CC86415F2ED7E8FD663B754265695AE1"), utils.HexToBytes("581E84B8EE06C4D3EEE30461498D7FB3"))
	if err != nil {
		t.Errorf("Unexpected error: %s", err)
	}

	err = sm.SetSSC(utils.HexToBytes("000000000000000000000000000000BA"))
	if err != nil {
		t.Fatalf("Unexpected error: %s", err)
	}

	nfc.SetSecureMessaging(sm)

	// setup static EC keys for test
	getTestKeyGenEc := func() func(ec *cryptoutils.Curve) (keypair cryptoutils.EcKeypair) {
		var idx int
		return func(ec *cryptoutils.Curve) (keypair cryptoutils.EcKeypair) {
			switch idx {
			case 0:
				keypair = cryptoutils.NewEcKeypair(
					utils.HexToBytes("84A5145885678EE9307C28C52736896267511203B7B8009C5FE27ABCBAECDCAA"),
					utils.HexToBytes("897FA47C895D35949A8DB8F776A62D775BDF764A1AA1BDC2D8FC96CD5C2E80E3"),
					utils.HexToBytes("9F631C67E84364DCF85F5C9F8CE79A752071896819A0D510CF9701652486817C"))
			default:
				t.Fatalf("Invalid key-gen index (idx:%1d)", idx)
			}
			idx++
			return keypair
		}
	}

	chipAuth := NewChipAuth(nfc, doc)

	chipAuth.keyGeneratorEc = fixedKeys(getTestKeyGenEc())

	var result *document.ChipAuthResult

	result, err = chipAuth.DoChipAuth()
	if err != nil {
		t.Errorf("Unexpected error: %s", err)
	}

	var expResult *document.ChipAuthResult = &document.ChipAuthResult{
		Success: true,
		Evidence: &document.ChipAuthEvidence{
			TermPri:    utils.HexToBytes("84a5145885678ee9307c28c52736896267511203b7b8009c5fe27abcbaecdcaa"),
			TermPubKey: utils.HexToBytes("04897fa47c895d35949a8db8f776a62d775bdf764a1aa1bdc2d8fc96cd5c2e80e39f631c67e84364dcf85f5c9f8ce79a752071896819a0d510cf9701652486817c"),
			SmRapdu:    utils.HexToBytes("990290008e0829d0e1ebbb61be7a9000"),
			SmSsc:      utils.HexToBytes("00000000000000000000000000000002"),
		},
	}

	if !reflect.DeepEqual(result, expResult) {
		t.Fatalf("Result differs to expected")
	}

	// verify that evidence can be independently verified
	verifyResult, err := VerifyEvidence(doc, result.Evidence)
	if err != nil {
		t.Errorf("VerifyEvidence unexpected error: %s", err)
	}
	if verifyResult == nil || !verifyResult.Success {
		t.Errorf("VerifyEvidence expected success")
	}

	var smExp *iso7816.SecureMessaging
	{
		smExp, err = iso7816.NewSecureMessaging(cryptoutils.AES, utils.HexToBytes("AF0EEDB52E87B945FC5503B1C6875C1C"), utils.HexToBytes("CEB85BEDCECFF1DD1E25DFB672C4A5BF"))
		if err != nil {
			t.Errorf("Unable to setup smExp")
		}

		err = smExp.SetSSC(utils.HexToBytes("00000000000000000000000000000002"))
		if err != nil {
			t.Fatalf("Unexpected error: %s", err)
		}
	}

	// verify the post Secure-Messaging state (as this truly indicates whether it worked)
	var smAct *iso7816.SecureMessaging = nfc.SM().(*iso7816.SecureMessaging)
	if !smExp.Equal(*smAct) {
		t.Errorf("SM (Post) state differs to expected")
	}
}

// myDG14Hex is the DG14 of the MY passport session recorded in TestChipAuthMY:
// id-CA-ECDH-3DES-CBC-CBC version 1, an ECDH key with explicit brainpoolP256r1
// parameters, and no key ID.
const myDG14Hex = "6E82016A3182016630820142060904007F000702020102308201333081EC06072A8648CE3D02013081E0020101302C06072A8648CE3D0101022100A9FB57DBA1EEA9BC3E660A909D838D726E3BF623D52620282013481D1F6E5377304404207D5A0975FC2C3057EEF67530417AFFE7FB8055C126DC5C6CE94A4B44F330B5D9042026DC5C6CE94A4B44F330B5D9BBD77CBF958416295CF7E1CE6BCCDC18FF8C07B60441048BD2AEB9CB7E57CB2C4B482FFC81B7AFB9DE27E1E3BD23C23A4453BD9ACE3262547EF835C3DAC4FD97F8461A14611DC9C27745132DED8E545C1D54C72F046997022100A9FB57DBA1EEA9BC3E660A909D838D718C397AA3B561A6F7901E0E82974856A702010103420004A04F85AFDFC316FB5E9F33F94CA45837D20D9D91AD5002307C3F124B6EF5B92565D018A6B7F69DB73976BFBB4278757405C64E96104D161649E8A94078EAEFCE300F060A04007F00070202030201020101300D060804007F0007020202020101"

// The BAC session and terminal key pair of the MY passport session recorded in TestChipAuthMY.
const (
	myBACKsEnc = "896de34a942c7076fec207207acb79c2"
	myBACKsMac = "d6c47ff4677ac8ae91cb49f4ce673432"
	myBACSSC   = "9646c154bfb7be79"
	myTermPri  = "3a31f4e18418312fcb40f3efbe719182c046a9719e1ed8c376197aa9e8ed7465"
	myTermPubX = "3da6d3b923689b96aa65d744f1bd1537fcf1f8a5dd9bc6b01d7b30fc1812645b"
	myTermPubY = "510cb66bed899c67a802a7881313e4bca87055cde3cf615efdbadbb64bc32462"
)

func TestChipAuthMY(t *testing.T) {
	// CA test extracted from actual session with MY passport
	// 		DG14 CA entry         : 0.4.0.127.0.7.2.2.3.2.1 (id-CA-ECDH-3DES-CBC-CBC)
	//		DG14 Public Key params: Specified curve for 'brainpoolP256r1'
	//
	// NB no key-id is specified

	transceiver := new(iso7816.MockTransceiver)

	// MSE:Set AT
	transceiver.AddReqRsp("0C2241A41D8711019D1E70C6F5EE06A7CA1E98FBF5C945C98E087AC379DC78702E6300", "990290008E08643C2C3AC66585E49000")
	// General Authenticate
	transceiver.AddReqRsp("0C86000058874901A9C6BF370C62AA43CA1EC9B97071727654822361DEB8BA4E5719AA05D8E86AA36164DFA5E506DBF60DC7418858179FD25DAC5E9E49393DDE37E29652444941B562142AB5F19AEA919701008E085083316637060C4D00", "87090108166157B375BC1E990290008E08FF8A254C50179F519000")
	// Select EF (DG14)
	transceiver.AddReqRsp("0CA4020C1587090106904D37288D69488E08A13B74E87B87E44600", "990290008E08C2BF01FDDD1D599D9000")

	chipAuth, nfc, _, doc := newMyChipAuth(t, transceiver)

	result, err := chipAuth.DoChipAuth()
	if err != nil {
		t.Errorf("Unexpected error: %s", err)
	}

	var expResult *document.ChipAuthResult = &document.ChipAuthResult{
		Success: true,
		Evidence: &document.ChipAuthEvidence{
			TermPri:    utils.HexToBytes(myTermPri),
			TermPubKey: utils.HexToBytes("04" + myTermPubX + myTermPubY),
			SmRapdu:    utils.HexToBytes("990290008e08c2bf01fddd1d599d9000"),
			SmSsc:      utils.HexToBytes("0000000000000002"),
		},
	}

	if !reflect.DeepEqual(result, expResult) {
		t.Fatalf("Result differs to expected")
	}

	// verify that evidence can be independently verified
	verifyResult, err := VerifyEvidence(doc, result.Evidence)
	if err != nil {
		t.Errorf("VerifyEvidence unexpected error: %s", err)
	}
	if verifyResult == nil || !verifyResult.Success {
		t.Errorf("VerifyEvidence expected success")
	}

	var smExp *iso7816.SecureMessaging
	{
		smExp, err = iso7816.NewSecureMessaging(cryptoutils.TDES, utils.HexToBytes("75b95468910849cdf1a1a2ae5452ce9b"), utils.HexToBytes("cd0bef85d5a82a7ae0fbc12368a41fef"))
		if err != nil {
			t.Errorf("Unable to setup smExp")
		}

		err = smExp.SetSSC(utils.HexToBytes("0000000000000002"))
		if err != nil {
			t.Fatalf("Unexpected error: %s", err)
		}
	}

	// verify the post Secure-Messaging state (as this truly indicates whether it worked)
	var smAct *iso7816.SecureMessaging = nfc.SM().(*iso7816.SecureMessaging)
	if !smExp.Equal(*smAct) {
		t.Errorf("SM (Post) state differs to expected")
	}
}

const frDG14Hex = "6E82015E3182015A30820142060904007F000702020102308201333081EC06072A8648CE3D02013081E0020101302C06072A8648CE3D0101022100FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF30440420FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC04205AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B0441046B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C2964FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5022100FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551020101034200048367FC170D90AD53A28C6526A9C7EC4F5C59C4F7F5D992583F951A1654B4D1D6332163A33D82CBF245154887A8812ED9A55C15AD9D5C5C463851875BBA9AEABD3012060A04007F0007020204020402010202010C"

func TestChipAuthFR(t *testing.T) {
	// CA test extracted from actual session with FR passport
	// 		DG14 CA entry         : *missing* (need to infer)
	//		DG14 Public Key params: Specified curve for 'nist-P256'
	//
	// NB no key-id is specified

	dg14bytes := utils.HexToBytes(frDG14Hex)

	var err error
	var doc document.Document

	err = doc.NewDG(14, dg14bytes)
	if err != nil {
		t.Errorf("Unexpected error: %s", err)
	}

	var nfc *iso7816.NfcSession
	{
		var transceiver *iso7816.MockTransceiver = new(iso7816.MockTransceiver)

		// MSE:Set KAT
		transceiver.AddReqRsp("0c2241a65d8751013ae386873df68bd7e9f8d7ab2e696ced29eeb8da78d502645b5e97d566361341e2eaa56318f6d84bf0bc44f7808afaf14798d16048aab03545f017f557d2cce9dee724f099e3d643abd0fb03e567d9b18e08f2d238dede5abbf100", "990290008e089666ac14d11e8c2c9000")
		// Select EF (DG14)
		transceiver.AddReqRsp("0ca4020c15870901db66e918fe3525f98e08d870008cea2ba80000", "990290008e08420dea0a913418ae9000")

		nfc = iso7816.NewNfcSession(transceiver)
	}

	nfc.SetSecureMessaging(recordedFRSecureMessaging(t))

	// setup static EC keys for test
	getTestKeyGenEc := func() func(ec *cryptoutils.Curve) (keypair cryptoutils.EcKeypair) {
		var idx int
		return func(ec *cryptoutils.Curve) (keypair cryptoutils.EcKeypair) {
			switch idx {
			case 0:
				keypair = cryptoutils.NewEcKeypair(
					utils.HexToBytes("d9c3b06a4dcb735351429403fcb56db520dc882512d775971f724d6112f96586"),
					utils.HexToBytes("334f809c8842a4c9316c19e52a0d6ea0285996c40ff6db303cef72099198c8ad"),
					utils.HexToBytes("5d6b46e93482de899533d06eac54c289df5aa1436a846fb9154100c5322439ea"))
			default:
				t.Fatalf("Invalid key-gen index (idx:%1d)", idx)
			}
			idx++
			return keypair
		}
	}

	chipAuth := NewChipAuth(nfc, &doc)

	chipAuth.keyGeneratorEc = fixedKeys(getTestKeyGenEc())

	var result *document.ChipAuthResult

	result, err = chipAuth.DoChipAuth()
	if err != nil {
		t.Errorf("Unexpected error: %s", err)
	}

	var expResult *document.ChipAuthResult = &document.ChipAuthResult{
		Success: true,
		Evidence: &document.ChipAuthEvidence{
			TermPri:    utils.HexToBytes("d9c3b06a4dcb735351429403fcb56db520dc882512d775971f724d6112f96586"),
			TermPubKey: utils.HexToBytes("04334f809c8842a4c9316c19e52a0d6ea0285996c40ff6db303cef72099198c8ad5d6b46e93482de899533d06eac54c289df5aa1436a846fb9154100c5322439ea"),
			SmRapdu:    utils.HexToBytes("990290008e08420dea0a913418ae9000"),
			SmSsc:      utils.HexToBytes("0000000000000002"),
		},
	}

	if !reflect.DeepEqual(result, expResult) {
		t.Fatalf("Result differs to expected")
	}

	// verify that evidence can be independently verified
	verifyResult, err := VerifyEvidence(&doc, result.Evidence)
	if err != nil {
		t.Errorf("VerifyEvidence unexpected error: %s", err)
	}
	if verifyResult == nil || !verifyResult.Success {
		t.Errorf("VerifyEvidence expected success")
	}

	var smExp *iso7816.SecureMessaging
	{
		smExp, err = iso7816.NewSecureMessaging(cryptoutils.TDES, utils.HexToBytes("8ae910a12991fbfe5e37c2c726a2df29"), utils.HexToBytes("1adac8970843d9bf8570737a04a8d50d"))
		if err != nil {
			t.Errorf("Unable to setup smExp")
		}

		err = smExp.SetSSC(utils.HexToBytes("0000000000000002"))
		if err != nil {
			t.Fatalf("Unexpected error: %s", err)
		}
	}

	// verify the post Secure-Messaging state (as this truly indicates whether it worked)
	var smAct *iso7816.SecureMessaging = nfc.SM().(*iso7816.SecureMessaging)
	if !smExp.Equal(*smAct) {
		t.Errorf("SM (Post) state differs to expected")
	}
}

func TestInferCAInfoFromKey(t *testing.T) {
	testCases := []struct {
		dg14bytes    []byte
		expError     bool
		expCAInfo    *document.ChipAuthenticationInfo
		expCAAlgInfo *CaAlgorithmInfo
	}{
		{
			// NB infer not required, but need to ensure we check for the inferred OID (0.4.0.127.0.7.2.2.3.2.1)
			dg14bytes:    utils.HexToBytes("6E82017E3182017A300D060804007F0007020202020101300F060A04007F000702020302040201013012060A04007F0007020204020402010202010D30820142060904007F000702020102308201333081EC06072A8648CE3D02013081E0020101302C06072A8648CE3D0101022100A9FB57DBA1EEA9BC3E660A909D838D726E3BF623D52620282013481D1F6E5377304404207D5A0975FC2C3057EEF67530417AFFE7FB8055C126DC5C6CE94A4B44F330B5D9042026DC5C6CE94A4B44F330B5D9BBD77CBF958416295CF7E1CE6BCCDC18FF8C07B60441048BD2AEB9CB7E57CB2C4B482FFC81B7AFB9DE27E1E3BD23C23A4453BD9ACE3262547EF835C3DAC4FD97F8461A14611DC9C27745132DED8E545C1D54C72F046997022100A9FB57DBA1EEA9BC3E660A909D838D718C397AA3B561A6F7901E0E82974856A70201010342000459862118B22439FE7CF09B371CE559783EEF329DF3160F97D63178AFEFB35C499949E15C960635253A6E1A213C34B6B3B5AD61E3F4CE25B498E66E0E87D27C47"),
			expError:     false,
			expCAInfo:    &document.ChipAuthenticationInfo{Protocol: asn1.ObjectIdentifier{0, 4, 0, 127, 0, 7, 2, 2, 3, 2, 1}, Version: 1},
			expCAAlgInfo: &CaAlgorithmInfo{oid.OidPkEcdh, cryptoutils.TDES, 112, 2112},
		},
		{
			// no CA information - expect success but without CAInfo/CAAlgInfo
			dg14bytes:    utils.HexToBytes("6E1631143012060A04007F0007020204020402010202010D"),
			expError:     false,
			expCAInfo:    nil,
			expCAAlgInfo: nil,
		},
	}
	for _, tc := range testCases {
		dg14, err := document.NewDG14(tc.dg14bytes)
		if err != nil {
			t.Errorf("Unexpected error: %s", err)
		}

		caInfo, caAlgInfo, err := inferCAInfoFromKey(dg14.SecInfos.ChipAuthPubKeyInfos)

		if tc.expError {
			if err == nil {
				t.Errorf("Error expected")
			}
		} else {
			if err != nil {
				t.Errorf("Unexpected error: %s", err)
			}

			if !reflect.DeepEqual(tc.expCAInfo, caInfo) {
				t.Errorf("CAInfo differs to expected (Act:%+v) (Exp:%+v)", caInfo, tc.expCAInfo)
			}

			if !reflect.DeepEqual(tc.expCAAlgInfo, caAlgInfo) {
				t.Errorf("CAAlgInfo differs to expected (Act:%+v) (Exp:%+v)", caAlgInfo, tc.expCAAlgInfo)
			}
		}
	}
}

func TestInferCAInfoFromKeyProtocol(t *testing.T) {
	testCases := []struct {
		protocol  asn1.ObjectIdentifier
		expError  bool
		expCAInfo *document.ChipAuthenticationInfo
	}{
		{
			// error: DH
			protocol:  oid.OidPkDh,
			expError:  false,
			expCAInfo: &document.ChipAuthenticationInfo{Protocol: oid.OidCaDh3DesCbcCbc, Version: 1},
		},
		{
			// error: ECDH
			protocol:  oid.OidPkEcdh,
			expError:  false,
			expCAInfo: &document.ChipAuthenticationInfo{Protocol: oid.OidCaEcdh3DesCbcCbc, Version: 1},
		},
		{
			// error: invalid protocol
			protocol: oid.OidPk,
			expError: true,
		},
	}
	for _, tc := range testCases {
		caInfo, err := inferCAInfoFromKeyProtocol(tc.protocol)

		if tc.expError {
			if err == nil {
				t.Errorf("Error expected")
			}
		} else {
			if err != nil {
				t.Errorf("Unexpected error: %s", err)
			}

			if !reflect.DeepEqual(tc.expCAInfo, caInfo) {
				t.Errorf("CAInfo differs to expected (Act:%+v) (Exp:%+v)", caInfo, tc.expCAInfo)
			}
		}
	}
}

func TestSelectChipAuthParamsPrefersStrongerAlgorithm(t *testing.T) {
	weak := document.ChipAuthenticationInfo{Protocol: oid.OidCaEcdhAesCbcCmac128, Version: 1, KeyId: big.NewInt(1)}
	strong := document.ChipAuthenticationInfo{Protocol: oid.OidCaEcdhAesCbcCmac256, Version: 1, KeyId: big.NewInt(2)}
	for _, tc := range []struct {
		name  string
		infos []document.ChipAuthenticationInfo
	}{
		{"weaker first", []document.ChipAuthenticationInfo{weak, strong}},
		{"stronger first", []document.ChipAuthenticationInfo{strong, weak}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			infos := &document.SecurityInfos{
				ChipAuthInfos: tc.infos,
				ChipAuthPubKeyInfos: []document.ChipAuthenticationPublicKeyInfo{
					{Protocol: oid.OidPkEcdh, KeyId: weak.KeyId},
					{Protocol: oid.OidPkEcdh, KeyId: strong.KeyId},
				},
			}
			var doc document.Document
			doc.Mf.Lds1.Dg14 = &document.DG14{SecInfos: infos}
			params, err := selectChipAuthParams(&doc)
			if err != nil {
				t.Fatal(err)
			}
			if !params.Info.Protocol.Equal(strong.Protocol) || params.AlgInfo.keySizeBits != 256 || params.PubKeyInfo != &infos.ChipAuthPubKeyInfos[1] {
				t.Errorf("expected ECDH-AES-256 and its key, got %s, %d bits, key %v", params.Info.Protocol, params.AlgInfo.keySizeBits, params.PubKeyInfo.KeyId)
			}
		})
	}
}

func TestSelectChipAuthParams(t *testing.T) {
	testCases := []struct {
		name    string
		dg14hex string
	}{
		{
			// resolveCAInfo fails: ChipAuthInfo has an OID under id-CA-ECDH that is not in the alg lookup
			// OID 0.4.0.127.0.7.2.2.3.2.0 = 04 00 7F 00 07 02 02 03 02 00, version 1 = 02 01 01
			name:    "resolveCAInfo error (invalid CA OID)",
			dg14hex: "6E133111300F060A04007F00070202030200020101",
		},
		{
			// selectCAPubKeyInfo fails: valid ChipAuthInfo (id-CA-ECDH-AES-CBC-CMAC-128) but no ChipAuthPubKeyInfo present
			name:    "selectCAPubKeyInfo error (no matching public key)",
			dg14hex: "6E133111300F060A04007F00070202030202020101",
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			doc := &document.Document{}
			err := doc.NewDG(14, utils.HexToBytes(tc.dg14hex))
			if err != nil {
				t.Fatalf("unexpected error setting up DG14: %s", err)
			}

			_, err = selectChipAuthParams(doc)
			if err == nil {
				t.Error("expected error but got nil")
			}
		})
	}
}

// Regression for a nightly fuzz crash (FuzzDoChipAuth): a ChipAuthInfo with a KeyId
// alongside a matching public key that omits its (optional) KeyId used to panic.
func TestSelectCAPubKeyInfoPubKeyWithoutKeyId(t *testing.T) {
	caInfo := &document.ChipAuthenticationInfo{Protocol: oid.OidCaEcdhAesCbcCmac128, Version: 1, KeyId: big.NewInt(1)}
	caAlgInfo := caAlgInfoLookup[oid.OidCaEcdhAesCbcCmac128.String()]

	doc := &document.Document{}
	doc.Mf.Lds1.Dg14 = &document.DG14{SecInfos: &document.SecurityInfos{
		ChipAuthPubKeyInfos: []document.ChipAuthenticationPublicKeyInfo{{Protocol: oid.OidPkEcdh}},
	}}

	pubKey, err := selectCAPubKeyInfo(caInfo, &caAlgInfo, doc)
	if err == nil {
		t.Errorf("expected error but got nil (pubKey:%v)", pubKey)
	}
}

func TestExecuteCA(t *testing.T) {
	nfc := iso7816.NewNfcSession(&iso7816.StaticTransceiver{})
	doc := &document.Document{}
	chipAuth := NewChipAuth(nfc, doc)

	t.Run("DH not supported", func(t *testing.T) {
		params := &ChipAuthParams{
			Info:    &document.ChipAuthenticationInfo{Protocol: oid.OidCaDh3DesCbcCbc},
			AlgInfo: &CaAlgorithmInfo{targetOid: oid.OidPkDh},
			PubKeyInfo: &document.ChipAuthenticationPublicKeyInfo{
				Protocol: oid.OidPkDh,
			},
		}
		_, err := chipAuth.executeCA(params)
		if err == nil {
			t.Error("expected error for DH key type")
		}
	})

	t.Run("unknown key type", func(t *testing.T) {
		params := &ChipAuthParams{
			PubKeyInfo: &document.ChipAuthenticationPublicKeyInfo{
				Protocol: oid.OidPk,
			},
		}
		_, err := chipAuth.executeCA(params)
		if err == nil {
			t.Error("expected error for unknown key type")
		}
	})
}

func TestVerifyEvidence(t *testing.T) {
	// use AT test data to construct valid evidence, then test various invalid inputs
	dg14bytes := utils.HexToBytes("6E82017E3182017A300D060804007F0007020202020101300F060A04007F000702020302020201013012060A04007F0007020204020202010202010D30820142060904007F000702020102308201333081EC06072A8648CE3D02013081E0020101302C06072A8648CE3D0101022100A9FB57DBA1EEA9BC3E660A909D838D726E3BF623D52620282013481D1F6E5377304404207D5A0975FC2C3057EEF67530417AFFE7FB8055C126DC5C6CE94A4B44F330B5D9042026DC5C6CE94A4B44F330B5D9BBD77CBF958416295CF7E1CE6BCCDC18FF8C07B60441048BD2AEB9CB7E57CB2C4B482FFC81B7AFB9DE27E1E3BD23C23A4453BD9ACE3262547EF835C3DAC4FD97F8461A14611DC9C27745132DED8E545C1D54C72F046997022100A9FB57DBA1EEA9BC3E660A909D838D718C397AA3B561A6F7901E0E82974856A7020101034200041983917269AC877C0B61544C2C022000D2A5ABA723E2D80141E648B40911DC3459761F27480E4B57181A53D8FE1190EA86C939AC14363178CAFFC621F0F905C3")

	doc := &document.Document{}
	if err := doc.NewDG(14, dg14bytes); err != nil {
		t.Fatalf("Unexpected error: %s", err)
	}

	// valid evidence captured from AT test (SM RAPDU for Select EF DG14)
	validEvidence := &document.ChipAuthEvidence{
		TermPri:    utils.HexToBytes("80EBAFC8A51BECD4D90BB640EE38C9FD5C12748D28AAA37096B98C4533C4F5F5"),
		TermPubKey: utils.HexToBytes("044827C781BE1AC7A00B351214FD783AC76D99E831A6316C8FD6DE7BD96CFA31DA06B6B57BA380789729F4A028212A768C49BF5F97D98B1DB12BEEC1A1CD324FB2"),
		SmRapdu:    utils.HexToBytes("990290008E0803C4B125B4218CEF9000"),
		SmSsc:      utils.HexToBytes("00000000000000000000000000000002"),
	}

	t.Run("nil evidence", func(t *testing.T) {
		_, err := VerifyEvidence(doc, nil)
		if err == nil {
			t.Error("expected error for nil evidence")
		}
	})

	t.Run("missing DG14 security infos", func(t *testing.T) {
		partialDoc := *doc
		partialDoc.Mf.Lds1.Dg14 = &document.DG14{}
		for _, tc := range []struct {
			name string
			doc  *document.Document
		}{
			{"nil document", nil},
			{"missing DG14", &document.Document{}},
			{"missing security infos", &partialDoc},
		} {
			t.Run(tc.name, func(t *testing.T) {
				result, err := VerifyEvidence(tc.doc, validEvidence)
				if err == nil || result != nil {
					t.Fatalf("VerifyEvidence returned result %v, error %v; want nil result and an error", result, err)
				}
			})
		}
	})

	t.Run("empty TermPri", func(t *testing.T) {
		e := &document.ChipAuthEvidence{
			TermPri:    nil,
			TermPubKey: validEvidence.TermPubKey,
			SmRapdu:    validEvidence.SmRapdu,
		}
		_, err := VerifyEvidence(doc, e)
		if err == nil {
			t.Error("expected error for empty TermPri")
		}
	})

	// A private key longer than the group order is rejected before the curve code uses it,
	// even though it gives the same public key.
	t.Run("TermPri longer than the group order", func(t *testing.T) {
		e := *validEvidence
		e.TermPri = append([]byte{0x00}, validEvidence.TermPri...)
		result, err := VerifyEvidence(doc, &e)
		if result != nil || err == nil || !strings.Contains(err.Error(), "TermPri:") {
			t.Fatalf("expected a TermPri length error and nil result, got result %v, err %v", result, err)
		}
	})

	t.Run("empty SmRapdu", func(t *testing.T) {
		e := &document.ChipAuthEvidence{
			TermPri:    validEvidence.TermPri,
			TermPubKey: validEvidence.TermPubKey,
			SmRapdu:    nil,
		}
		_, err := VerifyEvidence(doc, e)
		if err == nil {
			t.Error("expected error for empty SmRapdu")
		}
	})

	oversized := make([]byte, maxEvidenceFieldLen+1)
	for _, tc := range []struct {
		name         string
		setOversized func(*document.ChipAuthEvidence)
	}{
		{"TermPri", func(e *document.ChipAuthEvidence) { e.TermPri = oversized }},
		{"TermPubKey", func(e *document.ChipAuthEvidence) { e.TermPubKey = oversized }},
		{"SmRapdu", func(e *document.ChipAuthEvidence) { e.SmRapdu = oversized }},
	} {
		t.Run("oversized "+tc.name, func(t *testing.T) {
			input := *validEvidence
			tc.setOversized(&input)
			result, err := VerifyEvidence(doc, &input)
			if result != nil || err == nil || !strings.Contains(err.Error(), "evidence field exceeds maximum length") {
				t.Fatalf("expected field size error and nil result, got result %v, err %v", result, err)
			}
		})
	}

	t.Run("wrong private key", func(t *testing.T) {
		e := &document.ChipAuthEvidence{
			TermPri:    utils.HexToBytes("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
			TermPubKey: validEvidence.TermPubKey,
			SmRapdu:    validEvidence.SmRapdu,
		}
		_, err := VerifyEvidence(doc, e)
		if err == nil {
			t.Error("expected error for wrong private key")
		}
	})

	t.Run("non-9000 status", func(t *testing.T) {
		e := &document.ChipAuthEvidence{
			TermPri:    validEvidence.TermPri,
			TermPubKey: validEvidence.TermPubKey,
			SmRapdu:    utils.HexToBytes("990269828E0870AD2E8835E91DEA6982"),
		}
		_, err := VerifyEvidence(doc, e)
		if err == nil {
			t.Error("expected error for non-9000 RAPDU status")
		}
	})

	t.Run("corrupted SmRapdu", func(t *testing.T) {
		corrupted := make([]byte, len(validEvidence.SmRapdu))
		copy(corrupted, validEvidence.SmRapdu)
		corrupted[len(corrupted)-3] ^= 0xFF
		e := &document.ChipAuthEvidence{
			TermPri:    validEvidence.TermPri,
			TermPubKey: validEvidence.TermPubKey,
			SmRapdu:    corrupted,
		}
		_, err := VerifyEvidence(doc, e)
		if err == nil {
			t.Error("expected error for corrupted SmRapdu")
		}
	})

	t.Run("tampered SmSsc", func(t *testing.T) {
		corrupted := make([]byte, len(validEvidence.SmSsc))
		copy(corrupted, validEvidence.SmSsc)
		corrupted[len(corrupted)-1] ^= 0xFF
		e := &document.ChipAuthEvidence{
			TermPri:    validEvidence.TermPri,
			TermPubKey: validEvidence.TermPubKey,
			SmRapdu:    validEvidence.SmRapdu,
			SmSsc:      corrupted,
		}
		_, err := VerifyEvidence(doc, e)
		if err == nil {
			t.Error("expected error for tampered SmSsc")
		}
	})

	t.Run("oversized SmSsc does not panic", func(t *testing.T) {
		// SmSsc wider than the algorithm's SSC (8 bytes for TDES) used to panic in
		// big.Int.FillBytes (found by fuzzing FuzzVerifyEvidence); must error cleanly.
		e := &document.ChipAuthEvidence{
			TermPri:    validEvidence.TermPri,
			TermPubKey: validEvidence.TermPubKey,
			SmRapdu:    validEvidence.SmRapdu,
			SmSsc:      make([]byte, 20), // wider than the 8-byte TDES SSC
		}
		for i := range e.SmSsc {
			e.SmSsc[i] = 0xFF
		}
		_, err := VerifyEvidence(doc, e)
		if err == nil {
			t.Error("expected error for oversized SmSsc")
		}
	})

	t.Run("undecodable terminal point", func(t *testing.T) {
		evidence := *validEvidence
		evidence.TermPubKey = []byte{0x04}
		result, err := VerifyEvidence(doc, &evidence)
		if result != nil || err == nil || !strings.Contains(err.Error(), "DecodePoint error") {
			t.Fatalf("expected no CA result and a terminal point error, got %v, %v", result, err)
		}
	})

	t.Run("unusable DG14 curve", func(t *testing.T) {
		var badDoc document.Document
		if err := badDoc.NewDG(14, dg14bytes); err != nil {
			t.Fatal(err)
		}
		key := &badDoc.Mf.Lds1.Dg14.SecInfos.ChipAuthPubKeyInfos[0].ChipAuthenticationPublicKey
		key.Algorithm.Parameters = asn1.RawValue{}
		result, err := VerifyEvidence(&badDoc, validEvidence)
		if result != nil || err == nil || !strings.Contains(err.Error(), "EcCurveAndPubKey error") {
			t.Fatalf("expected no CA result and a DG14 key error, got %v, %v", result, err)
		}
	})

	t.Run("mismatched TermPubKey", func(t *testing.T) {
		// chip public key from DG14 — a valid curve point, but does not correspond to validEvidence.TermPri
		chipPubKey := utils.HexToBytes("041983917269AC877C0B61544C2C022000D2A5ABA723E2D80141E648B40911DC3459761F27480E4B57181A53D8FE1190EA86C939AC14363178CAFFC621F0F905C3")
		e := &document.ChipAuthEvidence{
			TermPri:    validEvidence.TermPri,
			TermPubKey: chipPubKey,
			SmRapdu:    validEvidence.SmRapdu,
		}
		_, err := VerifyEvidence(doc, e)
		if err == nil {
			t.Error("expected error for mismatched TermPubKey")
		}
	})

	t.Run("valid evidence", func(t *testing.T) {
		result, err := VerifyEvidence(doc, validEvidence)
		if err != nil {
			t.Errorf("unexpected error: %s", err)
		}
		if result == nil || !result.Success {
			t.Error("expected success")
		}
		if result.Evidence == nil {
			t.Error("expected evidence in result")
		}
	})
}

func TestAlgInfo(t *testing.T) {
	testCases := []struct {
		protocol   asn1.ObjectIdentifier
		expError   bool
		expAlgInfo *CaAlgorithmInfo
	}{
		{
			// ok
			protocol:   oid.OidCaDh3DesCbcCbc,
			expError:   false,
			expAlgInfo: &CaAlgorithmInfo{oid.OidPkDh, cryptoutils.TDES, 112, 1112},
		},
		{
			// ok
			protocol:   oid.OidCaDhAesCbcCmac128,
			expError:   false,
			expAlgInfo: &CaAlgorithmInfo{oid.OidPkDh, cryptoutils.AES, 128, 1128},
		},
		{
			// ok
			protocol:   oid.OidCaDhAesCbcCmac192,
			expError:   false,
			expAlgInfo: &CaAlgorithmInfo{oid.OidPkDh, cryptoutils.AES, 192, 1192},
		},
		{
			// ok
			protocol:   oid.OidCaDhAesCbcCmac256,
			expError:   false,
			expAlgInfo: &CaAlgorithmInfo{oid.OidPkDh, cryptoutils.AES, 256, 1256},
		},
		{
			// ok
			protocol:   oid.OidCaEcdh3DesCbcCbc,
			expError:   false,
			expAlgInfo: &CaAlgorithmInfo{oid.OidPkEcdh, cryptoutils.TDES, 112, 2112},
		},
		{
			// ok
			protocol:   oid.OidCaEcdhAesCbcCmac128,
			expError:   false,
			expAlgInfo: &CaAlgorithmInfo{oid.OidPkEcdh, cryptoutils.AES, 128, 2128},
		},
		{
			// ok
			protocol:   oid.OidCaEcdhAesCbcCmac192,
			expError:   false,
			expAlgInfo: &CaAlgorithmInfo{oid.OidPkEcdh, cryptoutils.AES, 192, 2192},
		},
		{
			// ok
			protocol:   oid.OidCaEcdhAesCbcCmac256,
			expError:   false,
			expAlgInfo: &CaAlgorithmInfo{oid.OidPkEcdh, cryptoutils.AES, 256, 2256},
		},
		{
			// error (invalid protocol)
			protocol: oid.OidCa,
			expError: true,
		},
	}
	for _, tc := range testCases {
		algInfo, err := algInfo(tc.protocol)

		if tc.expError {
			if err == nil {
				t.Errorf("Error expected")
			}
		} else {
			if err != nil {
				t.Errorf("Unexpected error: %s", err)
			}

			if !reflect.DeepEqual(tc.expAlgInfo, algInfo) {
				t.Errorf("AlgInfo differs to expected (Act:%+v) (Exp:%+v)", algInfo, tc.expAlgInfo)
			}
		}
	}
}

// abortingOnExtendedLeTransceiver models a chip that rejects an extended Le on GENERAL AUTHENTICATE
// with 6700 and aborts the protocol in progress, answering 6985 until MSE:Set AT is re-sent.
// The final DG14 confirmation uses the recorded protected exchange.
type abortingOnExtendedLeTransceiver struct {
	confirmationResponse string
	aborted              bool
	ins                  []byte
}

func (t *abortingOnExtendedLeTransceiver) Transceive(_, ins, _, _ int, _ []byte, le int, encoded []byte) []byte {
	t.ins = append(t.ins, byte(ins))
	switch {
	case ins == int(iso7816.INS_MANAGE_SE):
		t.aborted = false
		return utils.HexToBytes("9000")
	case ins == int(iso7816.INS_GENERAL_AUTHENTICATE) && le > 256:
		t.aborted = true
		return utils.HexToBytes("6700")
	case ins == int(iso7816.INS_GENERAL_AUTHENTICATE) && t.aborted:
		return utils.HexToBytes("6985")
	case ins == int(iso7816.INS_GENERAL_AUTHENTICATE):
		return utils.HexToBytes("7C009000")
	case bytes.Equal(encoded, utils.HexToBytes(atProtectedSelectDG14)):
		return utils.HexToBytes(t.confirmationResponse)
	}
	return utils.HexToBytes("6A82")
}

func recordedATKeypair(_ *cryptoutils.Curve) (cryptoutils.EcKeypair, error) {
	return cryptoutils.NewEcKeypair(
		utils.HexToBytes("80EBAFC8A51BECD4D90BB640EE38C9FD5C12748D28AAA37096B98C4533C4F5F5"),
		utils.HexToBytes("4827C781BE1AC7A00B351214FD783AC76D99E831A6316C8FD6DE7BD96CFA31DA"),
		utils.HexToBytes("06B6B57BA380789729F4A028212A768C49BF5F97D98B1DB12BEEC1A1CD324FB2")), nil
}

// fixedKeys makes a key generator for ChipAuth from one that returns fixed test keys, which
// cannot fail.
func fixedKeys(generate func(ec *cryptoutils.Curve) cryptoutils.EcKeypair) func(*cryptoutils.Curve) (cryptoutils.EcKeypair, error) {
	return func(ec *cryptoutils.Curve) (cryptoutils.EcKeypair, error) {
		return generate(ec), nil
	}
}

func TestChipAuthRejectsUnselectedDG14(t *testing.T) {
	// Final SELECT response with the AT session's AES-CMAC over SSC=2 and DO99=6A82.
	chip := &iso7816.SequenceTransceiver{RApdus: [][]byte{
		utils.HexToBytes("9000"),
		utils.HexToBytes("7C009000"),
		utils.HexToBytes("99026A828E08BD17D956ED23A6FE6A82"),
	}}
	nfc := iso7816.NewNfcSession(chip)
	ca := NewChipAuth(nfc, chipAuthATDG14(t))
	ca.keyGeneratorEc = recordedATKeypair
	result, err := ca.DoChipAuth()
	if err == nil || !strings.Contains(err.Error(), "unable to select DG14") {
		t.Fatalf("expected failed DG14 confirmation, got %v", err)
	}
	if result == nil || result.Success || result.Evidence != nil {
		t.Fatalf("failed confirmation returned %+v", result)
	}
	if last := nfc.LastApdu(); last == nil || !bytes.Equal(last.Tx, utils.HexToBytes("00A4020C02010E")) || !bytes.Equal(last.Rx, utils.HexToBytes("6A82")) {
		t.Fatal("expected a decoded file-not-found response for SELECT DG14")
	}
	if nfc.SM() != nil {
		t.Fatal("unconfirmed CA keys left installed after the failed confirmation")
	}
}

// passthroughSM stands in for the BAC or PACE secure messaging that precedes CA, without
// protecting anything, so a test can see which secure messaging the session ends up with.
type passthroughSM struct{}

func (*passthroughSM) SSC() []byte                                     { return nil }
func (*passthroughSM) SetSSC([]byte) error                             { return nil }
func (*passthroughSM) KsEnc() []byte                                   { return nil }
func (*passthroughSM) String() string                                  { return "passthrough" }
func (*passthroughSM) Encode(c *iso7816.CApdu) (*iso7816.CApdu, error) { return c, nil }
func (*passthroughSM) Decode(r []byte) (*iso7816.RApdu, error)         { return iso7816.ParseRApdu(r) }

// The confirming SELECT is the first command under the new CA keys. If it fails, the session
// must go back to the secure messaging it had, not keep keys the chip never confirmed.
func TestChipAuthFailedConfirmationRestoresPriorSecureMessaging(t *testing.T) {
	chip := &iso7816.SequenceTransceiver{RApdus: [][]byte{
		utils.HexToBytes("9000"),     // MSE:Set AT, via the prior secure messaging
		utils.HexToBytes("7C009000"), // GENERAL AUTHENTICATE, via the prior secure messaging
		utils.HexToBytes("6988"),     // SELECT DG14 under the new keys: no valid SM response
	}}
	nfc := iso7816.NewNfcSession(chip)
	prior := &passthroughSM{}
	nfc.SetSecureMessaging(prior)
	ca := NewChipAuth(nfc, chipAuthATDG14(t))
	ca.keyGeneratorEc = recordedATKeypair
	result, err := ca.DoChipAuth()
	if err == nil || !strings.Contains(err.Error(), "SelectEF(DG14)") || result == nil || result.Success {
		t.Fatalf("expected the DG14 confirmation to fail, got result %v, err %v", result, err)
	}
	if got := nfc.SM(); got != iso7816.SecureMessenger(prior) {
		t.Fatalf("secure messaging after failed CA = %v, want the prior secure messaging", got)
	}
}

// Chip Authentication must restart from MSE:Set AT (not just resend GENERAL AUTHENTICATE) when the
// chip rejects an extended Le, then confirm the new keys with the AT passport's protected SELECT.
func TestChipAuthRestartsAfterExtendedLeRejected(t *testing.T) {
	for _, tc := range []struct {
		name, confirmationResponse string
		wantSuccess                bool
	}{
		{"protected DG14 confirmation", atSelectDG14Response, true},
		{"unprotected DG14 rejection", "6A82", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := chipAuthATDG14(t)
			chip := &abortingOnExtendedLeTransceiver{confirmationResponse: tc.confirmationResponse}
			nfc := iso7816.NewNfcSession(chip)
			nfc.SetMaxLe(65536)
			ca := NewChipAuth(nfc, doc)
			ca.keyGeneratorEc = recordedATKeypair

			result, err := ca.DoChipAuth()
			if want := []byte{0x22, 0x86, 0x22, 0x86, 0xA4}; !bytes.Equal(chip.ins, want) {
				t.Fatalf("APDU sequence (INS) = %x, want %x", chip.ins, want)
			}
			if !tc.wantSuccess {
				if err == nil || !strings.Contains(err.Error(), "SelectEF(DG14)") || result == nil || result.Success || result.Evidence != nil {
					t.Fatalf("expected DG14 confirmation error and no evidence, got result %v, error %v", result, err)
				}
				if nfc.SM() != nil {
					t.Fatal("unconfirmed CA keys left installed after the failed confirmation")
				}
				return
			}
			if err != nil || result == nil || !result.Success || result.Evidence == nil {
				t.Fatalf("expected CA evidence after the restart, got result %v, error %v", result, err)
			}
			replayed, err := VerifyEvidence(doc, result.Evidence)
			if err != nil || replayed == nil || !replayed.Success {
				t.Fatalf("offline verification of captured CA evidence failed: %v", err)
			}
		})
	}
}

// The MSE:Set KAT fallback is for 3DES only, so this AES-128 chip refusing MSE:Set AT fails
// Chip Authentication.
func TestChipAuthMseSetATRejected(t *testing.T) {
	at := chipAuthATDG14(t)
	nfc := iso7816.NewNfcSession(&iso7816.StaticTransceiver{RApdu: utils.HexToBytes("6A80")})

	chipAuth := NewChipAuth(nfc, at)
	chipAuth.keyGeneratorEc = recordedATKeypair

	result, err := chipAuth.DoChipAuth()
	if result != nil && result.Success {
		t.Errorf("expected Chip Authentication to fail")
	}
	var statusErr *iso7816.StatusError
	if !errors.As(err, &statusErr) || *statusErr != (iso7816.StatusError{Command: iso7816.CmdMseSetAT, Status: 0x6A80}) {
		t.Errorf("expected the MSE:Set AT refusal (6A80), got %v", err)
	}
	for _, entry := range nfc.ApduLog().Entries {
		if bytes.HasPrefix(entry.Tx, utils.HexToBytes("002241A6")) {
			t.Error("sent MSE:Set KAT to a non-3DES chip")
		}
	}
	if n := len(nfc.ApduLog().Entries); n != 1 {
		t.Errorf("expected 1 APDU (MSE:Set AT, no restart), got %d", n)
	}
}

func TestKeyReference(t *testing.T) {
	testCases := []struct {
		name   string
		keyId  *big.Int
		expRef []byte
		expErr bool
	}{
		{name: "zero", keyId: big.NewInt(0), expRef: utils.HexToBytes("00")},
		{name: "one byte", keyId: big.NewInt(1), expRef: utils.HexToBytes("01")},
		// the key ID of the CAInfo sample in TestResolveCAInfo, whose DER encoding (0200C3)
		// has a sign byte that the reference must not carry
		{name: "high bit set", keyId: big.NewInt(195), expRef: utils.HexToBytes("C3")},
		{name: "two bytes", keyId: big.NewInt(256), expRef: utils.HexToBytes("0100")},
		{name: "negative", keyId: big.NewInt(-1), expErr: true},
		{name: "negative, two bytes", keyId: big.NewInt(-256), expErr: true},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ref, err := keyReference(tc.keyId)
			if (err != nil) != tc.expErr {
				t.Fatalf("keyReference(%s) error: %v, want error: %t", tc.keyId, err, tc.expErr)
			}
			if !bytes.Equal(ref, tc.expRef) {
				t.Errorf("keyReference(%s) = %X, want %X", tc.keyId, ref, tc.expRef)
			}
		})
	}
}

// The AT chip refuses MSE:Set AT, so that is the only command sent, and it must carry the
// key ID of the selected key as its key reference.
func TestChipAuthMseSetATKeyReference(t *testing.T) {
	testCases := []struct {
		name    string
		keyId   *big.Int
		expData string // MSE:Set AT data; empty if no command may be sent
	}{
		{name: "no key ID", expData: "800A04007F00070202030202"},
		{name: "key ID 0", keyId: big.NewInt(0), expData: "800A04007F00070202030202840100"},
		{name: "key ID 195", keyId: big.NewInt(195), expData: "800A04007F000702020302028401C3"},
		{name: "key ID 256", keyId: big.NewInt(256), expData: "800A04007F0007020203020284020100"},
		{name: "negative key ID", keyId: big.NewInt(-1)},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			doc := chipAuthATDG14(t)
			secInfos := doc.Mf.Lds1.Dg14.SecInfos
			secInfos.ChipAuthInfos[0].KeyId = tc.keyId
			secInfos.ChipAuthPubKeyInfos[0].KeyId = tc.keyId
			nfc := iso7816.NewNfcSession(&iso7816.StaticTransceiver{RApdu: utils.HexToBytes("6A80")})
			ca := NewChipAuth(nfc, doc)
			ca.keyGeneratorEc = recordedATKeypair

			result, err := ca.DoChipAuth()
			if err == nil || result == nil || result.Success {
				t.Fatalf("expected Chip Authentication to fail, got %+v, %v", result, err)
			}
			entries := nfc.ApduLog().Entries
			if tc.expData == "" {
				if !strings.Contains(err.Error(), "negative key ID") || len(entries) != 0 {
					t.Fatalf("expected a key ID error before any command, got %v after %d APDUs", err, len(entries))
				}
				return
			}
			want := iso7816.NewCApdu(0x00, iso7816.INS_MANAGE_SE, 0x41, 0xA4, utils.HexToBytes(tc.expData), 0).Encode()
			if len(entries) != 1 || !bytes.Equal(entries[0].Tx, want) {
				t.Fatalf("expected only MSE:Set AT %X, got %d APDUs: %v", want, len(entries), entries)
			}
		})
	}
}

// A negative key ID fails MSE:Set AT before MSE:Set KAT can be reached, but MSE:Set KAT
// must not send one either.
func TestMseSetKATRejectsNegativeKeyId(t *testing.T) {
	doc := chipAuthATDG14(t)
	curve, _, err := doc.Mf.Lds1.Dg14.SecInfos.ChipAuthPubKeyInfos[0].ChipAuthenticationPublicKey.EcPubKey(true)
	if err != nil {
		t.Fatal(err)
	}
	termKeypair, _ := recordedATKeypair(curve)
	termPubKey, err := curve.EncodePoint(termKeypair.Pub)
	if err != nil {
		t.Fatal(err)
	}
	nfc := iso7816.NewNfcSession(&iso7816.MockTransceiver{})
	ca := NewChipAuth(nfc, doc)
	err = ca.doMseSetKAT(termPubKey, &document.ChipAuthenticationInfo{Protocol: oid.OidCaEcdh3DesCbcCbc, Version: 1, KeyId: big.NewInt(-1)})
	if err == nil || !strings.Contains(err.Error(), "negative key ID") || len(nfc.ApduLog().Entries) != 0 {
		t.Fatalf("expected a key ID error before any command, got %v", err)
	}
}

// chipAuthATDG14 returns a document holding the AT passport's DG14 (see TestChipAuthAT).
func chipAuthATDG14(t *testing.T) *document.Document {
	t.Helper()
	doc := &document.Document{}
	if err := doc.NewDG(14, utils.HexToBytes("6E82017E3182017A300D060804007F0007020202020101300F060A04007F000702020302020201013012060A04007F0007020204020202010202010D30820142060904007F000702020102308201333081EC06072A8648CE3D02013081E0020101302C06072A8648CE3D0101022100A9FB57DBA1EEA9BC3E660A909D838D726E3BF623D52620282013481D1F6E5377304404207D5A0975FC2C3057EEF67530417AFFE7FB8055C126DC5C6CE94A4B44F330B5D9042026DC5C6CE94A4B44F330B5D9BBD77CBF958416295CF7E1CE6BCCDC18FF8C07B60441048BD2AEB9CB7E57CB2C4B482FFC81B7AFB9DE27E1E3BD23C23A4453BD9ACE3262547EF835C3DAC4FD97F8461A14611DC9C27745132DED8E545C1D54C72F046997022100A9FB57DBA1EEA9BC3E660A909D838D718C397AA3B561A6F7901E0E82974856A7020101034200041983917269AC877C0B61544C2C022000D2A5ABA723E2D80141E648B40911DC3459761F27480E4B57181A53D8FE1190EA86C939AC14363178CAFFC621F0F905C3")); err != nil {
		t.Fatalf("Unexpected error: %s", err)
	}
	return doc
}

func TestChipAuthRejectsMalformedGeneralAuthenticateResponse(t *testing.T) {
	// AT session from TestChipAuthAT. At SSC F4 the chip returns protected
	// status 9000 with truncated dynamic authentication data (7C01).
	chip := &iso7816.SequenceTransceiver{RApdus: [][]byte{
		utils.HexToBytes("990290008E083F5136E82A6C34779000"),
		utils.HexToBytes("871101bd6c841f88035534499793bda0cd38da990290008e08bfc5c16c51d15dc69000"),
	}}
	sm, err := iso7816.NewSecureMessaging(cryptoutils.AES,
		utils.HexToBytes("524170DE3419B7AF2F23E45AD6EF9595"),
		utils.HexToBytes("97893F5FDC29A5C13A924FE7D8ED44FD"))
	if err != nil {
		t.Fatal(err)
	}
	if err := sm.SetSSC(utils.HexToBytes("000000000000000000000000000000F0")); err != nil {
		t.Fatal(err)
	}
	nfc := iso7816.NewNfcSession(chip)
	nfc.SetSecureMessaging(sm)
	ca := NewChipAuth(nfc, chipAuthATDG14(t))
	ca.keyGeneratorEc = recordedATKeypair
	result, err := ca.DoChipAuth()
	if err == nil || !strings.Contains(err.Error(), "[doGeneralAuthenticate] tlv.Decode error") {
		t.Fatalf("expected a GENERAL AUTHENTICATE decode error, got %v", err)
	}
	if result == nil || result.Success || result.Evidence != nil || nfc.SM() != sm {
		t.Fatal("malformed response produced CA success, evidence, or a replacement secure channel")
	}
	if got := len(nfc.ApduLog().Entries); got != 2 {
		t.Fatalf("sent %d APDUs, want only MSE:Set AT and GENERAL AUTHENTICATE", got)
	}
}

func recordedFRSecureMessaging(t *testing.T) *iso7816.SecureMessaging {
	t.Helper()
	sm, err := iso7816.NewSecureMessaging(cryptoutils.AES, utils.HexToBytes("17da5d46e356f5b31c3d65b1369ef531ca811effc76967d2b62335e1ad9fe5cb"), utils.HexToBytes("5cb99a25e6081581fac80c8da621087939b6bde273f2f7c65693b3a0ea3051ed"))
	if err != nil {
		t.Fatal(err)
	}

	err = sm.SetSSC(utils.HexToBytes("000000000000000000000000000000c6"))
	if err != nil {
		t.Fatalf("Unexpected error: %s", err)
	}
	return sm
}

func TestChipAuthRejectsUnusableDG14KeyBeforeSendingCommands(t *testing.T) {
	doc := chipAuthATDG14(t)
	key := &doc.Mf.Lds1.Dg14.SecInfos.ChipAuthPubKeyInfos[0].ChipAuthenticationPublicKey
	key.Algorithm.Parameters = asn1.RawValue{}
	nfc := iso7816.NewNfcSession(&iso7816.MockTransceiver{})
	result, err := NewChipAuth(nfc, doc).DoChipAuth()
	if err == nil || !strings.Contains(err.Error(), "EcCurveAndPubKey error") {
		t.Fatalf("expected a DG14 key error, got %v", err)
	}
	if result == nil || result.Success || result.Evidence != nil || len(nfc.ApduLog().Entries) != 0 {
		t.Fatal("unusable DG14 key produced a successful result, evidence, or a chip command")
	}
}

func TestChipAuthRejectsLegacySetKAT(t *testing.T) {
	var doc document.Document
	if err := doc.NewDG(14, utils.HexToBytes(frDG14Hex)); err != nil {
		t.Fatal(err)
	}
	// Protected status 6A80 with the recorded FR session's AES-CMAC at SSC C8.
	chip := &iso7816.StaticTransceiver{RApdu: utils.HexToBytes("99026A808E0810E992157FD2310C6A80")}
	nfc := iso7816.NewNfcSession(chip)
	sm := recordedFRSecureMessaging(t)
	nfc.SetSecureMessaging(sm)
	result, err := NewChipAuth(nfc, &doc).DoChipAuth()
	if err == nil || !strings.Contains(err.Error(), "MSE:Set KAT failed (Status:6a80)") {
		t.Fatalf("expected the chip's protected rejection, got %v", err)
	}
	if result == nil || result.Success || result.Evidence != nil || nfc.SM() != sm {
		t.Fatal("rejected MSE:Set KAT produced CA success, evidence, or replacement session keys")
	}
	entries := nfc.ApduLog().Entries
	if len(entries) != 1 || !bytes.HasPrefix(entries[0].Tx, utils.HexToBytes("002241A6")) {
		t.Fatal("expected only MSE:Set KAT")
	}
}

// mySetKATChip plays the MY chip from TestChipAuthMY as if it refused MSE:Set AT and
// implemented MSE:Set KAT instead. It protects its status words with the recorded BAC
// session's MAC key, so they pass secure messaging, and answers the protected SELECT of
// DG14 with the recorded response: MSE:Set KAT ends with the same session keys as
// MSE:Set AT, so that response confirms the KAT route. It fails the test unless MSE:Set KAT
// carries the recorded terminal public key, protected at its SSC: a real chip derives the
// session keys from whatever key it receives.
type mySetKATChip struct {
	t            *testing.T
	ssc          uint64
	setATRaw     []byte // when set, sent verbatim in reply to MSE:Set AT
	setATStatus  string // otherwise, the protected status for MSE:Set AT
	setKATRaw    []byte // when set, sent verbatim in reply to MSE:Set KAT
	setKATStatus string // otherwise, the protected status for MSE:Set KAT
	keyRef       string // key reference (0x84) that MSE:Set KAT must carry, if any
	sent         []string
}

func newMySetKATChip(t *testing.T) *mySetKATChip {
	return &mySetKATChip{t: t, ssc: binary.BigEndian.Uint64(utils.HexToBytes(myBACSSC))}
}

func (chip *mySetKATChip) protectedStatus(status string) []byte {
	chip.ssc += 2 // one for the command, one for the response
	ssc := binary.BigEndian.AppendUint64(nil, chip.ssc)
	do99 := append([]byte{0x99, 0x02}, utils.HexToBytes(status)...)
	mac, err := cryptoutils.ISO9797RetailMacDes(utils.HexToBytes(myBACKsMac), cryptoutils.ISO9797Method2Pad(append(ssc, do99...), cryptoutils.DES_BLOCK_SIZE_BYTES))
	if err != nil {
		panic(err)
	}
	rsp := append(do99, 0x8E, byte(len(mac)))
	rsp = append(rsp, mac...)
	return append(rsp, utils.HexToBytes(status)...)
}

func (chip *mySetKATChip) Transceive(_, ins, p1, p2 int, _ []byte, _ int, encoded []byte) []byte {
	chip.sent = append(chip.sent, fmt.Sprintf("%02X%02X%02X", ins, p1, p2))
	switch {
	case ins == int(iso7816.INS_MANAGE_SE) && p2 == 0xA4:
		if chip.setATRaw != nil {
			return chip.setATRaw
		}
		return chip.protectedStatus(chip.setATStatus)
	case ins == int(iso7816.INS_MANAGE_SE) && p2 == 0xA6:
		chip.checkSetKAT(encoded)
		if chip.setKATRaw != nil {
			return chip.setKATRaw
		}
		return chip.protectedStatus(chip.setKATStatus)
	case bytes.Equal(encoded, utils.HexToBytes("0CA4020C1587090106904D37288D69488E08A13B74E87B87E44600")):
		return utils.HexToBytes("990290008E08C2BF01FDDD1D599D9000")
	}
	return utils.HexToBytes("6A82")
}

func (chip *mySetKATChip) checkSetKAT(encoded []byte) {
	sm, err := iso7816.NewSecureMessaging(cryptoutils.TDES, utils.HexToBytes(myBACKsEnc), utils.HexToBytes(myBACKsMac))
	if err != nil {
		chip.t.Fatal(err)
	}
	if err := sm.SetSSC(binary.BigEndian.AppendUint64(nil, chip.ssc)); err != nil {
		chip.t.Fatal(err)
	}
	want, err := sm.Encode(iso7816.NewCApdu(0x00, iso7816.INS_MANAGE_SE, 0x41, 0xA6, utils.HexToBytes("914104"+myTermPubX+myTermPubY+chip.keyRef), 0))
	if err != nil {
		chip.t.Fatal(err)
	}
	if !bytes.Equal(encoded, want.Encode()) {
		chip.t.Errorf("chip received MSE:Set KAT %X, want %X", encoded, want.Encode())
	}
}

// newMyChipAuth sets up Chip Authentication for the MY sample from TestChipAuthMY over the
// given chip, inside the recorded BAC session and with the recorded terminal key pair.
func newMyChipAuth(t *testing.T, chip iso7816.Transceiver) (*ChipAuth, *iso7816.NfcSession, *iso7816.SecureMessaging, *document.Document) {
	t.Helper()
	doc := &document.Document{}
	if err := doc.NewDG(14, utils.HexToBytes(myDG14Hex)); err != nil {
		t.Fatal(err)
	}
	sm, err := iso7816.NewSecureMessaging(cryptoutils.TDES, utils.HexToBytes(myBACKsEnc), utils.HexToBytes(myBACKsMac))
	if err != nil {
		t.Fatal(err)
	}
	if err := sm.SetSSC(utils.HexToBytes(myBACSSC)); err != nil {
		t.Fatal(err)
	}
	nfc := iso7816.NewNfcSession(chip)
	nfc.SetSecureMessaging(sm)
	ca := NewChipAuth(nfc, doc)
	generated := false
	ca.keyGeneratorEc = func(*cryptoutils.Curve) (cryptoutils.EcKeypair, error) {
		// the session keys must come from the one key pair whose public key the chip received
		if generated {
			t.Fatal("Chip Authentication generated a second terminal key pair")
		}
		generated = true
		return cryptoutils.NewEcKeypair(utils.HexToBytes(myTermPri), utils.HexToBytes(myTermPubX), utils.HexToBytes(myTermPubY)), nil
	}
	return ca, nfc, sm, doc
}

// assertCommandOrder checks the INS P1 P2 of every command the chip received, including
// those whose exchange failed (and so never reached the APDU log).
func assertCommandOrder(t *testing.T, chip *mySetKATChip, commands ...string) {
	t.Helper()
	if !reflect.DeepEqual(chip.sent, commands) {
		t.Errorf("chip received %v, want %v", chip.sent, commands)
	}
}

func TestChipAuth3DESFallsBackToSetKATWhenSetATRefused(t *testing.T) {
	chip := newMySetKATChip(t)
	chip.setATStatus, chip.setKATStatus = "6A88", "9000"
	ca, nfc, _, doc := newMyChipAuth(t, chip)

	result, err := ca.DoChipAuth()
	if err != nil {
		t.Fatalf("Unexpected error: %s", err)
	}
	if result == nil || !result.Success {
		t.Fatal("expected Chip Authentication to succeed through MSE:Set KAT")
	}
	assertCommandOrder(t, chip, "2241A4", "2241A6", "A4020C")

	// same evidence and session keys as the MSE:Set AT route in TestChipAuthMY
	if !bytes.Equal(result.Evidence.SmRapdu, utils.HexToBytes("990290008e08c2bf01fddd1d599d9000")) ||
		!bytes.Equal(result.Evidence.SmSsc, utils.HexToBytes("0000000000000002")) {
		t.Errorf("unexpected evidence: %+v", result.Evidence)
	}
	verifyResult, err := VerifyEvidence(doc, result.Evidence)
	if err != nil || verifyResult == nil || !verifyResult.Success {
		t.Errorf("VerifyEvidence did not accept the MSE:Set KAT evidence: %v", err)
	}
	smExp, err := iso7816.NewSecureMessaging(cryptoutils.TDES, utils.HexToBytes("75b95468910849cdf1a1a2ae5452ce9b"), utils.HexToBytes("cd0bef85d5a82a7ae0fbc12368a41fef"))
	if err != nil {
		t.Fatal(err)
	}
	if err := smExp.SetSSC(utils.HexToBytes("0000000000000002")); err != nil {
		t.Fatal(err)
	}
	if smAct, ok := nfc.SM().(*iso7816.SecureMessaging); !ok || !smExp.Equal(*smAct) {
		t.Error("SM (Post) state differs to expected")
	}
}

// Key ID 0 reaches the chip as a one-byte key reference in the MSE:Set KAT fallback too.
func TestChipAuth3DESFallbackSendsKeyReference(t *testing.T) {
	chip := newMySetKATChip(t)
	chip.setATStatus, chip.setKATStatus, chip.keyRef = "6A88", "9000", "840100"
	ca, _, _, doc := newMyChipAuth(t, chip)
	secInfos := doc.Mf.Lds1.Dg14.SecInfos
	secInfos.ChipAuthInfos[0].KeyId = big.NewInt(0)
	secInfos.ChipAuthPubKeyInfos[0].KeyId = big.NewInt(0)

	result, err := ca.DoChipAuth()
	if err != nil || result == nil || !result.Success {
		t.Fatalf("expected Chip Authentication to succeed through MSE:Set KAT, got %+v, %v", result, err)
	}
	assertCommandOrder(t, chip, "2241A4", "2241A6", "A4020C")
}

func TestChipAuth3DESFallbackFailure(t *testing.T) {
	testCases := []struct {
		name          string
		setKATStatus  string
		setKATRaw     []byte
		wantErr       string               // reported along with the MSE:Set AT refusal
		wantStatusErr *iso7816.StatusError // found by errors.As
	}{
		{
			name:          "MSE:Set KAT refused",
			setKATStatus:  "6A80",
			wantErr:       "MSE:Set KAT failed (Status:6a80)",
			wantStatusErr: &iso7816.StatusError{Command: iso7816.CmdMseSetAT, Status: 0x6A88},
		},
		{name: "transport error", setKATRaw: []byte{}, wantErr: "doTransceive error"},
		{name: "unprotected status", setKATRaw: utils.HexToBytes("6A80"), wantErr: "SM.Decode error"},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			chip := newMySetKATChip(t)
			chip.setATStatus, chip.setKATStatus, chip.setKATRaw = "6A88", tc.setKATStatus, tc.setKATRaw
			ca, nfc, sm, _ := newMyChipAuth(t, chip)

			result, err := ca.DoChipAuth()
			if err == nil ||
				!strings.Contains(err.Error(), "MSE:Set AT failed (Status:6a88)") ||
				!strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected the MSE:Set AT refusal and %q, got %v", tc.wantErr, err)
			}
			var statusErr *iso7816.StatusError
			errors.As(err, &statusErr)
			if !reflect.DeepEqual(statusErr, tc.wantStatusErr) {
				t.Errorf("errors.As found %v, want %v", statusErr, tc.wantStatusErr)
			}
			if result == nil || result.Success || result.Evidence != nil || nfc.SM() != sm {
				t.Fatal("failed MSE:Set KAT fallback produced CA success, evidence, or replacement session keys")
			}
			assertCommandOrder(t, chip, "2241A4", "2241A6")
		})
	}
}

func TestChipAuth3DESDoesNotFallBackOnBrokenExchange(t *testing.T) {
	testCases := []struct {
		name     string
		setATRaw []byte
	}{
		{name: "transport error", setATRaw: []byte{}},
		{name: "unprotected status", setATRaw: utils.HexToBytes("6A88")},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			chip := newMySetKATChip(t)
			chip.setATRaw, chip.setKATStatus = tc.setATRaw, "9000"
			ca, nfc, sm, _ := newMyChipAuth(t, chip)

			result, err := ca.DoChipAuth()
			if err == nil {
				t.Fatal("expected Chip Authentication to fail")
			}
			if result == nil || result.Success || nfc.SM() != sm {
				t.Fatal("broken MSE:Set AT exchange produced CA success or replacement session keys")
			}
			assertCommandOrder(t, chip, "2241A4")
		})
	}
}

// A terminal key that cannot be used must end Chip Authentication with an error: before
// anything is sent if the public key cannot be encoded, and before secure messaging is
// replaced if no session keys can be derived.
func TestChipAuthRejectsUnusableTerminalKey(t *testing.T) {
	valid, err := recordedATKeypair(nil)
	if err != nil {
		t.Fatal(err)
	}
	errKeyGen := errors.New("no key")

	testCases := []struct {
		name      string
		keyGen    func(*cryptoutils.Curve) (cryptoutils.EcKeypair, error)
		wantApdus int
	}{
		{
			name:   "generator fails",
			keyGen: func(*cryptoutils.Curve) (cryptoutils.EcKeypair, error) { return cryptoutils.EcKeypair{}, errKeyGen },
		},
		{
			name: "public key not on the curve",
			keyGen: func(*cryptoutils.Curve) (cryptoutils.EcKeypair, error) {
				return cryptoutils.EcKeypair{Pri: valid.Pri, Pub: &cryptoutils.EcPoint{X: big.NewInt(1), Y: big.NewInt(1)}}, nil
			},
		},
		{
			name: "private key of zero",
			keyGen: func(*cryptoutils.Curve) (cryptoutils.EcKeypair, error) {
				return cryptoutils.EcKeypair{Pri: make([]byte, len(valid.Pri)), Pub: valid.Pub}, nil
			},
			// MSE:Set AT and GENERAL AUTHENTICATE, which only carry the public key
			wantApdus: 2,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			chip := &iso7816.SequenceTransceiver{RApdus: [][]byte{
				utils.HexToBytes("9000"),
				utils.HexToBytes("7C009000"),
			}}
			nfc := iso7816.NewNfcSession(chip)
			prior := &passthroughSM{}
			nfc.SetSecureMessaging(prior)
			ca := NewChipAuth(nfc, chipAuthATDG14(t))
			ca.keyGeneratorEc = tc.keyGen

			result, err := ca.DoChipAuth()
			if err == nil || result == nil || result.Success {
				t.Fatalf("DoChipAuth = %v, %v, want a failed result and an error", result, err)
			}
			if got := len(nfc.ApduLog().Entries); got != tc.wantApdus {
				t.Errorf("%d APDUs sent, want %d", got, tc.wantApdus)
			}
			if got := nfc.SM(); got != iso7816.SecureMessenger(prior) {
				t.Errorf("secure messaging after failed CA = %v, want the prior secure messaging", got)
			}
		})
	}
}

// A terminal private key of zero in an evidence file has no public key and gives no session
// keys.
func TestVerifyEvidenceRejectsZeroTermPri(t *testing.T) {
	doc := chipAuthATDG14(t)
	valid, err := recordedATKeypair(nil)
	if err != nil {
		t.Fatal(err)
	}
	curve, _, err := doc.Mf.Lds1.Dg14.SecInfos.ChipAuthPubKeyInfos[0].ChipAuthenticationPublicKey.EcPubKey(true)
	if err != nil {
		t.Fatal(err)
	}
	termPubKey, err := curve.EncodePoint(valid.Pub)
	if err != nil {
		t.Fatal(err)
	}

	for name, termPri := range map[string][]byte{
		"zero":               make([]byte, len(valid.Pri)),
		"at the group order": curve.Order().Bytes(),
	} {
		evidence := &document.ChipAuthEvidence{
			TermPri:    termPri,
			TermPubKey: termPubKey,
			SmRapdu:    utils.HexToBytes("990290008E0803C4B125B4218CEF9000"),
			SmSsc:      utils.HexToBytes("00000000000000000000000000000002"),
		}
		result, err := VerifyEvidence(doc, evidence)
		if result != nil || err == nil || !strings.Contains(err.Error(), "TermPri:") {
			t.Errorf("TermPri %s: VerifyEvidence = %v, %v, want a TermPri error", name, result, err)
		}
	}
}
