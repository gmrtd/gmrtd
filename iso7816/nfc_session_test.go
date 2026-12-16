package iso7816

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/gmrtd/gmrtd/cryptoutils"
	"github.com/gmrtd/gmrtd/internal/testlog"
	"github.com/gmrtd/gmrtd/tlv"
	"github.com/gmrtd/gmrtd/utils"
)

func TestSelectAidMrtd(t *testing.T) {
	var nfc *NfcSession

	{
		var transceiver *MockTransceiver = new(MockTransceiver)

		// add in expected request/response tuples
		transceiver.AddReqRsp("00A4040C07A0000002471001", "9000")

		nfc = NewNfcSession(transceiver)
	}

	selected, err := nfc.SelectAid([]byte(utils.HexToBytes("A0000002471001")))

	if err != nil {
		t.Errorf("Unexpected error: %s", err)
	}

	if !selected {
		t.Errorf("Unable to SELECT AID")
	}
}

func TestNfcSessionSecureMessagingTDES(t *testing.T) {
	// Worked example from 9303p11 D.4 SECURE MESSAGING
	logs := testlog.CaptureDebug(t)

	expEfComData := utils.HexToBytes("60145F0104303130365F36063034303030305C026175")

	var nfc *NfcSession

	{
		var transceiver *MockTransceiver = new(MockTransceiver)

		// add in expected request/response tuples
		transceiver.AddReqRsp("0CA4020C158709016375432908C044F68E08BF8B92D635FF24F800", "990290008E08FA855A5D4C50A8ED9000")
		transceiver.AddReqRsp("0CB000000D9701048E08ED6705417E96BA5500", "8709019FF0EC34F9922651990290008E08AD55CC17140B2DED9000")
		transceiver.AddReqRsp("0CB000040D9701128E082EA28A70F3C7B53500", "871901FB9235F4E4037F2327DCC8964F1F9B8C30F42C8E2FFF224A990290008E08C8B2787EAEA07D749000")

		nfc = NewNfcSession(transceiver)
	}

	var err error

	sm, err := NewSecureMessaging(cryptoutils.TDES, utils.HexToBytes("979EC13B1CBFE9DCD01AB0FED307EAE5"), utils.HexToBytes("F1CB1F1FB5ADF208806B89DC579DC1F8"))
	if err != nil {
		t.Errorf("Unexpected error: %s", err)
	}
	nfc.SetSecureMessaging(sm)

	err = nfc.SM().SetSSC(utils.HexToBytes("887022120C06C226"))
	if err != nil {
		t.Fatalf("Unexpected error: %s", err)
	}

	// Read EF.COM
	actEfComData, err := nfc.ReadFile(0x011e)
	if err != nil {
		t.Errorf("ReadFile error: %s", err)
	}

	if !bytes.Equal(actEfComData, expEfComData) {
		t.Errorf("Incorrect EF.COM data (Exp:%x, Act:%x)", expEfComData, actEfComData)
	}

	if !bytes.Equal(sm.ssc, utils.HexToBytes("887022120C06C22C")) {
		t.Errorf("Incorrect SSC")
	}

	// decrypted file data is the holder's personal data for a DG, so must not be logged
	testlog.AssertNoSecrets(t, logs.String(), map[string]string{
		"decrypted response (header)":    "60145F01",
		"decrypted response (remainder)": "04303130365F36063034303030305C026175",
	})
}

func TestNfcSessionSecureMessagingAES(t *testing.T) {
	expEfComData := utils.HexToBytes("60185F0104303130385F36063034303030305C06617563766D6E")

	var nfc *NfcSession

	{
		var transceiver *MockTransceiver = new(MockTransceiver)

		// add in expected request/response tuples
		transceiver.AddReqRsp("0CA4020C1D8711011D35E7EB510E21A0DD12380D9AD2B92D8E0828CB68B81D3FAFC000", "990290008E08E083EAA61ADABFCE9000")
		transceiver.AddReqRsp("0CB000000D9701048E084AFC933E0CDBE5F000", "871101D8059A9CF835105082CA2B1837E4AEC0990290008E08B36DB56761D706BB9000")
		transceiver.AddReqRsp("0CB000040D9701168E0811F7EFC907D1F27400", "87210142E919C115FAF69350B01813D77A9E8D91912A7F717AFD073F199070E61B79C6990290008E083382E3D983F441369000")

		nfc = NewNfcSession(transceiver)
	}

	var err error

	sm, err := NewSecureMessaging(cryptoutils.AES, utils.HexToBytes("74B94F408BBB2CD92571FD5B6370A94CCE7A2FA42AE3EB4DA47B97CE6EAA24C6"), utils.HexToBytes("9E28D5D9FF1D979BE752E8926BF0E1D35A440FC0AEFC4AA3BC5610055AC8B113"))
	if err != nil {
		t.Errorf("Unexpected error: %s", err)
	}
	nfc.SetSecureMessaging(sm)

	err = nfc.SM().SetSSC(utils.HexToBytes("00000000000000000000000000000020"))
	if err != nil {
		t.Fatalf("Unexpected error: %s", err)
	}

	// Read EF.COM
	actEfComData, err := nfc.ReadFile(0x011e)
	if err != nil {
		t.Errorf("ReadFile error: %s", err)
	}

	if !bytes.Equal(actEfComData, expEfComData) {
		t.Errorf("Incorrect EF.COM data (Exp:%x, Act:%x)", expEfComData, actEfComData)
	}

	if !bytes.Equal(sm.ssc, utils.HexToBytes("00000000000000000000000000000026")) {
		t.Errorf("Incorrect SSC")
	}
}

func TestGetChallengeHappy(t *testing.T) {
	var nfc *NfcSession = NewNfcSession(&StaticTransceiver{utils.HexToBytes("0123456789ABCDEF9000")})

	challenge, err := nfc.GetChallenge(8)

	if err != nil {
		t.Errorf("Unexpected error: %s", err)
	}

	if !bytes.Equal(challenge, utils.HexToBytes("0123456789ABCDEF")) {
		t.Errorf("Challenge differs to expected")
	}
}

func TestGetChallengeErrors(t *testing.T) {
	testCases := []struct {
		transceiver     Transceiver
		challengeLength int
	}{
		{
			// error: no response
			transceiver:     &StaticTransceiver{nil},
			challengeLength: 8,
		},
		{
			// error: bad rApdu status (6FFF: card dead)
			transceiver:     &StaticTransceiver{utils.HexToBytes("6FFF")},
			challengeLength: 8,
		},
		{
			// error: bad response length (9 bytes instead of 8)
			transceiver:     &StaticTransceiver{utils.HexToBytes("0123456789ABCDEF119000")},
			challengeLength: 8,
		},
	}
	for _, tc := range testCases {
		var nfc *NfcSession = NewNfcSession(tc.transceiver)

		_, err := nfc.GetChallenge(tc.challengeLength)

		if err == nil {
			t.Errorf("Error expected")
		}
	}
}

func TestDoInternalAuthenticateHappy(t *testing.T) {
	var nfc *NfcSession = NewNfcSession(&StaticTransceiver{utils.HexToBytes("0123456789ABCDEF01239000")})
	var rndIfd []byte = make([]byte, 20)

	_, err := nfc.InternalAuthenticate(rndIfd)
	if err != nil {
		t.Errorf("unexpected error: %s", err)
	}
}

func TestDoInternalAuthenticateNoRspErr(t *testing.T) {
	var nfc *NfcSession = NewNfcSession(&StaticTransceiver{})
	var rndIfd []byte = make([]byte, 20)

	_, err := nfc.InternalAuthenticate(rndIfd)
	// NB expect error due to lack of RApdu response
	if err == nil {
		t.Errorf("expected error")
	}
}

func TestDoInternalAuthenticateCardDeadErr(t *testing.T) {
	var nfc *NfcSession = NewNfcSession(&StaticTransceiver{RApdu: utils.HexToBytes("6FFF")}) // NB 6FFF = Card Dead
	var rndIfd []byte = make([]byte, 20)

	_, err := nfc.InternalAuthenticate(rndIfd)
	// NB expect error due to RApdu error
	if err == nil {
		t.Errorf("expected error")
	}
}

func TestExternalAuthenticateHappy(t *testing.T) {
	var nfc *NfcSession = NewNfcSession(&StaticTransceiver{utils.HexToBytes("0123456789ABCDEF01239000")})

	rspBytes, err := nfc.ExternalAuthenticate(utils.HexToBytes("01234567"), 10)

	if err != nil {
		t.Errorf("Unexpected error: %s", err)
	}

	if !bytes.Equal(rspBytes, utils.HexToBytes("0123456789ABCDEF0123")) {
		t.Errorf("Response differs to expected")
	}
}

func TestExternalAuthenticateErrors(t *testing.T) {
	testCases := []struct {
		transceiver Transceiver
		data        []byte
		le          int
	}{
		{
			// error: no response
			transceiver: &StaticTransceiver{nil},
			data:        utils.HexToBytes("01234567"),
			le:          10,
		},
		{
			// error: bad rApdu status (6FFF: card dead)
			transceiver: &StaticTransceiver{utils.HexToBytes("6FFF")},
			data:        utils.HexToBytes("01234567"),
			le:          10,
		},
		{
			// error: bad response length (9 bytes instead of 10)
			transceiver: &StaticTransceiver{utils.HexToBytes("0123456789ABCDEF019000")},
			data:        utils.HexToBytes("01234567"),
			le:          10,
		},
	}
	for _, tc := range testCases {
		var nfc *NfcSession = NewNfcSession(tc.transceiver)

		_, err := nfc.ExternalAuthenticate(tc.data, tc.le)

		if err == nil {
			t.Errorf("Error expected")
		}
	}
}

func TestGeneralAuthenticateHappy(t *testing.T) {
	testCases := []struct {
		cmdChaining bool
		data        []byte
		expCApdu    string
		expRApdu    string
		expData     []byte
	}{
		{
			cmdChaining: true,
			data:        utils.HexToBytes("7c43834104888e35d7ea83aa53e93beb418b4ca0d10870cec199d39ae10748dcf5f98015b08f97aa28a09edcef4a12a6a4cd76342184c2182940901ac3049054f8a46a7bc4"),
			expCApdu:    "10860000457c43834104888e35d7ea83aa53e93beb418b4ca0d10870cec199d39ae10748dcf5f98015b08f97aa28a09edcef4a12a6a4cd76342184c2182940901ac3049054f8a46a7bc400",
			expRApdu:    "7c43844104398a30a7eb4eb1cf05320f5cbb57ab973aaa17b53cee8042aa5a4bd7cc52be9c956f68718d73b3377323f74e38c79df3558c19b9bc2c918541b7685f87e028d09000",
			expData:     utils.HexToBytes("7c43844104398a30a7eb4eb1cf05320f5cbb57ab973aaa17b53cee8042aa5a4bd7cc52be9c956f68718d73b3377323f74e38c79df3558c19b9bc2c918541b7685f87e028d0"),
		},
		{
			cmdChaining: false,
			data:        utils.HexToBytes("7c0a8508ac66310b6d0d028a"),
			expCApdu:    "008600000c7c0a8508ac66310b6d0d028a00",
			expRApdu:    "7c0a86081d24b081d5ded1829000",
			expData:     utils.HexToBytes("7c0a86081d24b081d5ded182"),
		},
	}
	for _, tc := range testCases {
		var transceiver MockTransceiver

		transceiver.AddReqRsp(tc.expCApdu, tc.expRApdu)

		nfcSession := NewNfcSession(&transceiver)

		rApduBytes, err := nfcSession.GeneralAuthenticate(tc.cmdChaining, tc.data)

		if err != nil {
			t.Errorf("unexpected error: %s", err)
		}

		if !bytes.Equal(rApduBytes, tc.expData) {
			t.Errorf("rApdu data differs to expected (exp:%x, act:%x)", tc.expData, rApduBytes)
		}
	}
}

func TestGeneralAuthenticateErrors(t *testing.T) {
	testCases := []struct {
		transceiver Transceiver
		cmdChaining bool
		data        []byte
	}{
		{
			// error: no response
			transceiver: &StaticTransceiver{nil},
			cmdChaining: false,
			data:        utils.HexToBytes("7c0a8508ac66310b6d0d028a"),
		},
		{
			// error: bad rApdu status (6FFF: card dead)
			transceiver: &StaticTransceiver{utils.HexToBytes("6FFF")},
			cmdChaining: false,
			data:        utils.HexToBytes("7c0a8508ac66310b6d0d028a"),
		},
	}
	for _, tc := range testCases {
		var nfc *NfcSession = NewNfcSession(tc.transceiver)

		_, err := nfc.GeneralAuthenticate(tc.cmdChaining, tc.data)

		if err == nil {
			t.Errorf("Error expected")
		}
	}
}

func TestMseSetATHappy(t *testing.T) {
	testCases := []struct {
		p1       uint8
		p2       uint8
		data     []byte
		expCApdu string
		expRApdu string
	}{
		{
			p1:       0xc1,
			p2:       0xa4,
			data:     utils.HexToBytes("800a04007f00070202040201830101"),
			expCApdu: "0022c1a40f800a04007f00070202040201830101",
			expRApdu: "9000",
		},
	}
	for _, tc := range testCases {
		var transceiver MockTransceiver

		transceiver.AddReqRsp(tc.expCApdu, tc.expRApdu)

		nfcSession := NewNfcSession(&transceiver)

		err := nfcSession.MseSetAT(tc.p1, tc.p2, tc.data)

		if err != nil {
			t.Errorf("Unexpected error: %s", err)
		}
	}
}

func TestMseSetATErrors(t *testing.T) {
	testCases := []struct {
		transceiver Transceiver
		p1          uint8
		p2          uint8
		data        []byte
	}{
		{
			// error: no response
			transceiver: &StaticTransceiver{nil},
			p1:          0xc1,
			p2:          0xa4,
			data:        utils.HexToBytes("800a04007f00070202040201830101"),
		},
		{
			// error: bad rApdu status (6FFF: card dead)
			transceiver: &StaticTransceiver{utils.HexToBytes("6FFF")},
			p1:          0xc1,
			p2:          0xa4,
			data:        utils.HexToBytes("800a04007f00070202040201830101"),
		},
	}
	for _, tc := range testCases {
		nfcSession := NewNfcSession(tc.transceiver)

		err := nfcSession.MseSetAT(tc.p1, tc.p2, tc.data)

		if err == nil {
			t.Errorf("Error expected")
		}
	}
}

func TestMseSetStatusError(t *testing.T) {
	// the data Chip Authentication sends for the MY passport recorded in chipauth.TestChipAuthMY:
	// the id-CA-ECDH-3DES-CBC-CBC OID for MSE:Set AT, and the terminal public key for MSE:Set KAT
	const setATData = "800a04007f00070202030201"
	const setKATData = "914104" +
		"3da6d3b923689b96aa65d744f1bd1537fcf1f8a5dd9bc6b01d7b30fc1812645b" +
		"510cb66bed899c67a802a7881313e4bca87055cde3cf615efdbadbb64bc32462"
	type mseCommand struct {
		name  string // as logged and reported in StatusError.Command
		cApdu string
		send  func(*NfcSession) error
	}
	setAT := mseCommand{CmdMseSetAT, "002241a40c" + setATData, func(nfc *NfcSession) error {
		return nfc.MseSetAT(0x41, 0xa4, utils.HexToBytes(setATData))
	}}
	setKAT := mseCommand{CmdMseSetKAT, "002241a643" + setKATData, func(nfc *NfcSession) error {
		return nfc.MseSetKAT(utils.HexToBytes(setKATData))
	}}

	testCases := []struct {
		name          string
		cmd           mseCommand
		rApdu         string
		wantErr       string       // contained in the error; empty for success
		wantStatusErr *StatusError // set only when the chip refused the command
	}{
		{name: "MSE:Set AT accepted", cmd: setAT, rApdu: "9000"},
		{
			name: "MSE:Set AT refused", cmd: setAT, rApdu: "6A88",
			wantErr:       "MSE:Set AT failed (Status:6a88)",
			wantStatusErr: &StatusError{Command: CmdMseSetAT, Status: 0x6A88},
		},
		{name: "MSE:Set AT exchange broken", cmd: setAT, wantErr: "[MseSetAT] DoAPDU error"},
		{name: "MSE:Set KAT accepted", cmd: setKAT, rApdu: "9000"},
		{
			name: "MSE:Set KAT refused", cmd: setKAT, rApdu: "6A80",
			wantErr:       "MSE:Set KAT failed (Status:6a80)",
			wantStatusErr: &StatusError{Command: CmdMseSetKAT, Status: 0x6A80},
		},
		{name: "MSE:Set KAT exchange broken", cmd: setKAT, wantErr: "[MseSetKAT] DoAPDU error"},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var transceiver MockTransceiver
			transceiver.AddReqRsp(tc.cmd.cApdu, tc.rApdu)
			nfc := NewNfcSession(&transceiver)

			err := tc.cmd.send(nfc)

			gotErr := ""
			if err != nil {
				gotErr = err.Error()
			}
			if (gotErr == "") != (tc.wantErr == "") || !strings.Contains(gotErr, tc.wantErr) {
				t.Fatalf("got error %q, want one containing %q", gotErr, tc.wantErr)
			}
			var statusErr *StatusError
			errors.As(err, &statusErr)
			if !reflect.DeepEqual(statusErr, tc.wantStatusErr) {
				t.Errorf("errors.As found %v, want %v", statusErr, tc.wantStatusErr)
			}
			if entries := nfc.ApduLog().Entries; len(entries) != 1 || !strings.HasPrefix(entries[0].Desc, tc.cmd.name) {
				t.Errorf("expected one APDU logged as %s, got %+v", tc.cmd.name, entries)
			}
		})
	}
}

func TestSelectMF(t *testing.T) {
	testCases := []struct {
		transceiver Transceiver
		expError    bool
	}{
		{
			// happy - success
			transceiver: &StaticTransceiver{utils.HexToBytes("9000")},
			expError:    false,
		},
		{
			// unhappy - new zealand passport returning 6982
			// NB SelectMF itself is strict; tolerance for vendor-specific error statuses like
			// this now lives in reader.go's selectMF step, not here (see TestSelectMF in
			// reader/reader_test.go for the tolerant, reader-level behaviour)
			transceiver: &StaticTransceiver{utils.HexToBytes("6982")},
			expError:    true,
		},
		{
			// unhappy - china passport returning 6A81
			transceiver: &StaticTransceiver{utils.HexToBytes("6A81")},
			expError:    true,
		},
		{
			// unhappy - australia passport returning 6A86
			transceiver: &StaticTransceiver{utils.HexToBytes("6A86")},
			expError:    true,
		},
		{
			// unhappy - ukraine passport returning 6A87
			transceiver: &StaticTransceiver{utils.HexToBytes("6A87")},
			expError:    true,
		},
		{
			// unhappy - empty response
			transceiver: &StaticTransceiver{nil},
			expError:    true,
		},
		{
			// unhappy - unrecognised/vendor-specific status
			transceiver: &StaticTransceiver{utils.HexToBytes("6FFF")},
			expError:    true,
		},
	}
	for _, tc := range testCases {
		var nfc *NfcSession = NewNfcSession(tc.transceiver)

		err := nfc.SelectMF()

		if tc.expError != (err != nil) {
			t.Errorf("Error state differs to expected (Exp:%t) (Act:%t)", tc.expError, (err != nil))
		}
	}
}

func TestSelectMFFallback(t *testing.T) {
	// 1st attempt (implicit, no data) fails, 2nd attempt (explicit, data=3F00) succeeds
	var transceiver *MockTransceiver = new(MockTransceiver)

	transceiver.AddReqRsp("00A4000C", "6A86")
	transceiver.AddReqRsp("00A4000C023F00", "9000")

	var nfc *NfcSession = NewNfcSession(transceiver)

	if err := nfc.SelectMF(); err != nil {
		t.Errorf("Unexpected error: %s", err)
	}
}

func TestSelectMFFallbackBothFail(t *testing.T) {
	// both 1st (implicit) and 2nd (explicit) attempts fail
	var transceiver *MockTransceiver = new(MockTransceiver)

	transceiver.AddReqRsp("00A4000C", "6A86")
	transceiver.AddReqRsp("00A4000C023F00", "6A86")

	var nfc *NfcSession = NewNfcSession(transceiver)

	if err := nfc.SelectMF(); err == nil {
		t.Errorf("Expected error but got none")
	}
}

func TestSelectEF(t *testing.T) {
	testCases := []struct {
		fileId      uint16
		transceiver Transceiver
		expError    bool
		expSelected bool
	}{
		{
			// happy - success
			fileId:      0x0101,
			transceiver: &StaticTransceiver{utils.HexToBytes("9000")},
			expError:    false,
			expSelected: true,
		},
		{
			// happy - malaysia passport returning 6283
			fileId:      0x0101,
			transceiver: &StaticTransceiver{utils.HexToBytes("6283")},
			expError:    false,
			expSelected: false,
		},
		{
			// happy - file not found
			fileId:      0x0101,
			transceiver: &StaticTransceiver{utils.HexToBytes("6A82")},
			expError:    false,
			expSelected: false,
		},
		{
			// unhappy - empty response
			fileId:      0x0101,
			transceiver: &StaticTransceiver{nil},
			expError:    true,
			expSelected: false,
		},
		{
			// unhappy - card dead response
			fileId:      0x0101,
			transceiver: &StaticTransceiver{utils.HexToBytes("6FFF")},
			expError:    true,
			expSelected: false,
		},
	}
	for _, tc := range testCases {
		var nfc *NfcSession = NewNfcSession(tc.transceiver)

		selected, err := nfc.SelectEF(tc.fileId)

		if tc.expError != (err != nil) {
			t.Errorf("Error state differs to expected (Exp:%t) (Act:%t)", tc.expError, (err != nil))
		}

		if tc.expSelected != selected {
			t.Errorf("Selected state differs to expected (Exp:%t) (Act:%t)", tc.expSelected, selected)
		}
	}
}

func TestSelectAid(t *testing.T) {
	testCases := []struct {
		aid         []byte
		transceiver Transceiver
		expError    bool
		expSelected bool
	}{
		{
			// happy - success
			aid:         []byte("A0000002471001"),
			transceiver: &StaticTransceiver{utils.HexToBytes("9000")},
			expError:    false,
			expSelected: true,
		},
		{
			// happy - file not found
			aid:         []byte("A0000002471001"),
			transceiver: &StaticTransceiver{utils.HexToBytes("6A82")},
			expError:    false,
			expSelected: false,
		},
		{
			// unhappy - empty response
			aid:         []byte("A0000002471001"),
			transceiver: &StaticTransceiver{nil},
			expError:    true,
			expSelected: false,
		},
		{
			// unhappy - card dead response
			aid:         []byte("A0000002471001"),
			transceiver: &StaticTransceiver{utils.HexToBytes("6FFF")},
			expError:    true,
			expSelected: false,
		},
	}
	for _, tc := range testCases {
		var nfc *NfcSession = NewNfcSession(tc.transceiver)

		selected, err := nfc.SelectAid(tc.aid)

		if tc.expError != (err != nil) {
			t.Errorf("Error state differs to expected (Exp:%t) (Act:%t)", tc.expError, (err != nil))
		}

		if tc.expSelected != selected {
			t.Errorf("Selected state differs to expected (Exp:%t) (Act:%t)", tc.expSelected, selected)
		}
	}
}

func TestReadFileSuccess(t *testing.T) {
	var fileId uint16 = 0x0101

	var transceiver *MockTransceiver = new(MockTransceiver)
	{
		// add in expected request/response tuples
		transceiver.AddReqRsp("00A4020C020101", "9000")                       // SELECT FILE
		transceiver.AddReqRsp("00B0000004", "110F12349000")                   // READ BINARY
		transceiver.AddReqRsp("00B000040D", "567890ABCDEF112233445566779000") // READ BINARY
	}

	var expData []byte = utils.HexToBytes("110F1234567890ABCDEF11223344556677")

	var nfc *NfcSession = NewNfcSession(transceiver)

	data, err := nfc.ReadFile(fileId)
	if err != nil {
		t.Errorf("unexpected error: %s", err)
	}

	if !bytes.Equal(data, expData) {
		t.Errorf("data mismatch (act:%X) (exp:%X)", data, expData)
	}
}

func TestReadBinaryFromOffsetNoRspErr(t *testing.T) {
	var nfc *NfcSession = NewNfcSession(&StaticTransceiver{})

	data, err := nfc.ReadBinaryFromOffset(0, 10)
	if err == nil {
		t.Errorf("expected error")
	}

	if len(data) != 0 {
		t.Errorf("didn't expect data")
	}
}

func TestReadBinaryOffsetEncoding(t *testing.T) {
	for _, tc := range []struct {
		offset, length, maxLe   int
		command, response, want string
	}{
		{0x7fff, 2, 256, "00b07fff01", "ab9000", "ab"},
		{0x8000, 2, 256, "00b10000045402800004", "5302abcd9000", "abcd"},
		{0xffff, 127, 256, "00b10000045402ffff81", "5301ab9000", "ab"},
		{0x10000, 128, 256, "00b1000005540301000083", "5301cd9000", "cd"},
		{0x8000, 256, 512, "00b10000000004540280000104", "5301ab9000", "ab"},
		{0x8000, 65536, 65536, "00b10000000004540280000000", "5301ab9000", "ab"},
	} {
		t.Run(tc.command, func(t *testing.T) {
			var chip MockTransceiver
			chip.AddReqRsp(tc.command, tc.response)
			nfc := NewNfcSession(&chip)
			nfc.SetMaxLe(tc.maxLe)
			got, err := nfc.ReadBinaryFromOffset(tc.offset, tc.length)
			if err != nil || !bytes.Equal(got, utils.HexToBytes(tc.want)) {
				t.Fatalf("got %x, error %v; want %s", got, err, tc.want)
			}
		})
	}
}

func TestReadBinaryInvalidParameters(t *testing.T) {
	for _, tc := range []struct{ offset, length, maxLe int }{
		{-1, 1, 256}, {0, 0, 256}, {0, 65537, 256}, {0x8000, 1, 2},
	} {
		nfc := NewNfcSession(nil) // invalid parameters must fail before transport
		nfc.SetMaxLe(tc.maxLe)
		if _, err := nfc.ReadBinaryFromOffset(tc.offset, tc.length); err == nil {
			t.Errorf("accepted invalid read parameters %+v", tc)
		}
	}
}

func TestReadBinaryOddRejectsInvalidResponses(t *testing.T) {
	for _, response := range []string{
		"6b00", "9000", "5401ab9000", "5302ab9000", "5300ff9000", "5303abcdef9000",
	} {
		nfc := NewNfcSession(&StaticTransceiver{utils.HexToBytes(response)})
		if got, err := nfc.ReadBinaryFromOffset(0x8000, 2); err == nil || got != nil {
			t.Errorf("response %s: got %x, error %v", response, got, err)
		}
	}
}

func newAESOddReadSession(t *testing.T, chip Transceiver) *NfcSession {
	t.Helper()
	sm, err := NewSecureMessaging(cryptoutils.AES, utils.HexToBytes("cc86415f2ed7e8fd663b754265695ae1"), utils.HexToBytes("581e84b8ee06c4d3eee30461498d7fb3"))
	if err != nil {
		t.Fatal(err)
	}
	if err := sm.SetSSC(utils.HexToBytes("000000000000000000000000000000ba")); err != nil {
		t.Fatal(err)
	}
	nfc := NewNfcSession(chip)
	nfc.SetSecureMessaging(sm)
	return nfc
}

func TestReadBinaryOddWithSecureMessaging(t *testing.T) {
	// Existing odd READ BINARY vector from the secure messaging tests.
	var chip MockTransceiver
	chip.AddReqRsp("0cb100001f8510c5a336d85279c04670501af40e8b245d9701048e0813eb22fa6bd4c35e00",
		"85102f658f0cbdc82a464ce0da4923f24a89990290008e0816472f37efb08a559000")
	nfc := newAESOddReadSession(t, &chip)
	got, err := nfc.ReadBinaryFromOffset(0x8000, 2)
	if err != nil || !bytes.Equal(got, utils.HexToBytes("abcd")) {
		t.Fatalf("expected decrypted file bytes abcd, got %x, error %v", got, err)
	}
}

func TestReadFileRemainderWithShortProtectedResponses(t *testing.T) {
	// OpenSSL AES-CBC/CMAC vectors for the final 221 file bytes. The first
	// response carries 220 bytes; the second starts at offset 0x80dc.
	var chip MockTransceiver
	chip.AddReqRsp("0cb100001f8510c5a336d85279c04670501af40e8b245d9701df8e08aaa1675e7d1c34e700",
		"8581e0db6d1dabf1a85b9360592f497ebeea17474f190655a5254bbb11d21c294092f5e546c5f183c1a55ba363a460f2069ff86a93d2298f3e677db33eaeddd37edcf72e62704c5f899a3fdc318b6bf3a49f130e16511811909a3cb16f308c498f3b06344bf5fad4116ff6312c638d69572a990d40dbc4d2177dfced9e4c387d52b4afae268e9307a9e984615568634eefdf3b78e8e48413fcf1c9a8950b447eba92f9d1df154f7d6788640cc43140e2beb871479be8e112ec2f2175228c4ad90127dc84f917668fb5a7676bfd7f9dc9979ef4a52ac1a0b94a3da4f089aa0fd12611e2990290008e08a0d0fa31a1be32b29000")
	chip.AddReqRsp("0cb100001f8510033c145cf7ebcf7793f1509fd60b87d79701038e08214873b420f92fe800",
		"8510901daaf70658cad95303a4cfe7e0c97c990290008e08c945029eaaa8ac189000")
	nfc := newAESOddReadSession(t, &chip)
	nfc.SetMaxLe(4096)
	file := bytes.NewBuffer(make([]byte, 0x8000))
	want := make([]byte, 221)
	for i := range want {
		want[i] = byte(i)
	}
	if err := nfc.readFileRemainder(file, file.Len()+len(want)); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(file.Bytes()[0x8000:], want) {
		t.Fatal("protected reads did not reconstruct the file tail")
	}
}

func TestProtectedOddReadExtendedLe(t *testing.T) {
	nfc := newAESOddReadSession(t, nil)
	nfc.SetMaxLe(65536)
	for _, tc := range []struct{ length, wantLe int }{{254, 257}, {65536, 65503}} {
		cmd, err := nfc.readBinaryCommand(0x8000, tc.length)
		if err != nil {
			t.Fatal(err)
		}
		if cmd.le != tc.wantLe || calcSmLe(cmd) != 65536 {
			t.Errorf("request for %d bytes: inner Le %d, outer Le %d", tc.length, cmd.le, calcSmLe(cmd))
		}
	}
}

func TestReadFileAcrossExtendedOffset(t *testing.T) {
	file := make([]byte, 0x8000+300)
	copy(file, utils.HexToBytes("75828128")) // DG2 tag and a 33,064-byte body
	for i := 4; i < len(file); i++ {
		file[i] = byte(i ^ (i >> 8))
	}
	var chip MockTransceiver
	chip.AddReqRsp("00a4020c020102", "9000")
	chip.AddReqRsp("00b0000004", utils.BytesToHex(file[:4])+"9000")
	for offset := 4; offset < 0x8000; {
		n := min(256, 0x8000-offset)
		chip.AddReqRsp(fmt.Sprintf("00b0%04x%02x", offset, byte(n)), utils.BytesToHex(file[offset:offset+n])+"9000")
		offset += n
	}
	// A short Le of 256 holds a three-byte DO53 header and 253 file bytes.
	chip.AddReqRsp("00b10000045402800000", "5381fd"+utils.BytesToHex(file[0x8000:0x80fd])+"9000")
	chip.AddReqRsp("00b1000004540280fd31", "532f"+utils.BytesToHex(file[0x80fd:])+"9000")
	got, err := NewNfcSession(&chip).ReadFile(0x0102)
	if err != nil || !bytes.Equal(got, file) {
		t.Fatalf("file differs after boundary read: got %d bytes, error %v", len(got), err)
	}
}

func TestReadBinaryFromOffsetCardDeadErr(t *testing.T) {
	var nfc *NfcSession = NewNfcSession(&StaticTransceiver{utils.HexToBytes("6FFF")}) // NB 6FFF = Card Dead

	data, err := nfc.ReadBinaryFromOffset(0, 10)
	if err == nil {
		t.Errorf("expected error")
	}

	if len(data) != 0 {
		t.Errorf("didn't expect data")
	}
}

func TestReadBinaryFromOffsetTooManyBytes(t *testing.T) {
	/*
	* expect an error if we get more bytes than we requested
	 */
	var nfc *NfcSession = NewNfcSession(&StaticTransceiver{utils.HexToBytes("12345678909000")}) // 5 bytes (x1234567890)

	data, err := nfc.ReadBinaryFromOffset(0, 4) // only 4 bytes requested
	if err == nil {
		t.Errorf("expected error (too many bytes)")
	}

	if len(data) != 0 {
		t.Errorf("didn't expect data")
	}
}

func TestReadFileTlvLengthTooLong(t *testing.T) {
	/*
	* expect an error when the TLV file length exceeds the configured maximum (i.e. 65534 > 65535)
	 */
	var nfc *NfcSession = NewNfcSession(&StaticTransceiver{utils.HexToBytes("6182FFFF9000")}) // len:65535

	// set to smaller maximum which is less than advertised file length (65534 < 65535)
	nfc.readFileMaxTlvLength = tlv.TlvLength(65534)

	data, err := nfc.ReadFile(0x0101) // DG1
	if err == nil {
		t.Errorf("expected error (TLV file length exceeds maximum) %s", err)
	}

	if len(data) != 0 {
		t.Errorf("didn't expect data")
	}
}

// simulates an error reading the file header (to determine the file length)
// - select file (ok)
// - read binary from offset (0,4) --> error rApdu response (6985 - conditions of use not satisfied)
func TestReadFileErrorReadingHeader(t *testing.T) {
	var fileId uint16 = 0x0101

	var transceiver *MockTransceiver = new(MockTransceiver)
	{
		// add in expected request/response tuples
		transceiver.AddReqRsp("00A4020C020101", "9000") // SELECT FILE
		transceiver.AddReqRsp("00B0000004", "6985")     // READ BINARY
	}

	var nfc *NfcSession = NewNfcSession(transceiver)

	data, err := nfc.ReadFile(fileId)
	if err == nil {
		t.Errorf("expected error")
	}

	if len(data) != 0 {
		t.Errorf("didn't expect data")
	}
}

// simulates an error caused by an incomplete file header (tag, but no length)
// - select file (ok)
// - read binary from offset (0,4) --> ok, but only returns tag (e.g. 0x11)
func TestReadFileErrorMissingHeaderLength(t *testing.T) {
	var fileId uint16 = 0x0101

	var transceiver *MockTransceiver = new(MockTransceiver)
	{
		// add in expected request/response tuples
		transceiver.AddReqRsp("00A4020C020101", "9000") // SELECT FILE
		transceiver.AddReqRsp("00B0000004", "119000")   // READ BINARY
	}

	var nfc *NfcSession = NewNfcSession(transceiver)

	data, err := nfc.ReadFile(fileId)
	if err == nil {
		t.Errorf("expected error")
	}

	if len(data) != 0 {
		t.Errorf("didn't expect data")
	}
}

func TestReadFileCompleteInFirstRead(t *testing.T) {
	for _, tc := range []struct {
		name, data string
		wantErr    bool
	}{
		{"shorter than requested", "5301AB", false},
		{"exactly four bytes", "5302ABCD", false},
		{"extra byte after TLV", "5301ABCD", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var chip MockTransceiver
			chip.AddReqRsp("00A4020C020101", "9000")
			chip.AddReqRsp("00B0000004", tc.data+"9000")
			got, err := NewNfcSession(&chip).ReadFile(0x0101)
			if tc.wantErr {
				if err == nil || got != nil {
					t.Fatalf("expected a length error and no data, got %x, %v", got, err)
				}
				return
			}
			if err != nil || !bytes.Equal(got, utils.HexToBytes(tc.data)) {
				t.Fatalf("ReadFile = %x, %v; want %s", got, err, tc.data)
			}
		})
	}
}

func TestReadFileErrorMoreData(t *testing.T) {
	var fileId uint16 = 0x0101

	var transceiver *MockTransceiver = new(MockTransceiver)
	{
		// add in expected request/response tuples
		transceiver.AddReqRsp("00A4020C020101", "9000")                         // SELECT FILE
		transceiver.AddReqRsp("00B0000004", "110F12349000")                     // READ BINARY
		transceiver.AddReqRsp("00B000040D", "567890ABCDEF11223344556677889000") // READ BINARY (1 byte more than expected)
	}

	var nfc *NfcSession = NewNfcSession(transceiver)

	data, err := nfc.ReadFile(fileId)
	if err == nil {
		t.Errorf("expected error")
	}

	if len(data) != 0 {
		t.Errorf("didn't expect data")
	}
}

// simulates an error caused by a purported success response without any data
func TestReadFileErrorEmptyResponse(t *testing.T) {
	var fileId uint16 = 0x0101

	var transceiver *MockTransceiver = new(MockTransceiver)
	{
		// add in expected request/response tuples
		transceiver.AddReqRsp("00A4020C020101", "9000")     // SELECT FILE
		transceiver.AddReqRsp("00B0000004", "110F12349000") // READ BINARY
		transceiver.AddReqRsp("00B000040D", "9000")         // READ BINARY (no data, but indicating success)
	}

	var nfc *NfcSession = NewNfcSession(transceiver)

	data, err := nfc.ReadFile(fileId)
	if err == nil {
		t.Errorf("expected error")
	}

	if len(data) != 0 {
		t.Errorf("didn't expect data")
	}
}

// simulates an error caused by an error whilst reading the data
func TestReadFileErrorLastFrame(t *testing.T) {
	var fileId uint16 = 0x0101

	var transceiver *MockTransceiver = new(MockTransceiver)
	{
		// add in expected request/response tuples
		transceiver.AddReqRsp("00A4020C020101", "9000")     // SELECT FILE
		transceiver.AddReqRsp("00B0000004", "110F12349000") // READ BINARY
		transceiver.AddReqRsp("00B000040D", "6985")         // READ BINARY (Error)
	}

	var nfc *NfcSession = NewNfcSession(transceiver)

	data, err := nfc.ReadFile(fileId)
	if err == nil {
		t.Errorf("expected error")
	}

	if len(data) != 0 {
		t.Errorf("didn't expect data")
	}
}

func TestLastApdu(t *testing.T) {
	var nfc *NfcSession = NewNfcSession(&StaticTransceiver{utils.HexToBytes("9000")})

	if nfc.LastApdu() != nil {
		t.Fatalf("LastApdu should be nil before any APDU")
	}

	_, err := nfc.SelectEF(0x0101)
	if err != nil {
		t.Fatalf("Unexpected error: %s", err)
	}

	lastApdu := nfc.LastApdu()
	if lastApdu == nil {
		t.Fatalf("LastApdu should not be nil after APDU")
	}

	expTx := utils.HexToBytes("00A4020C020101")
	if !bytes.Equal(lastApdu.Tx, expTx) {
		t.Errorf("LastApdu Tx differs (exp:%x, act:%x)", expTx, lastApdu.Tx)
	}

	expRx := utils.HexToBytes("9000")
	if !bytes.Equal(lastApdu.Rx, expRx) {
		t.Errorf("LastApdu Rx differs (exp:%x, act:%x)", expRx, lastApdu.Rx)
	}

	if lastApdu.Child != nil {
		t.Errorf("LastApdu Child should be nil without SM")
	}
}

type observedMessenger struct {
	SecureMessenger
	encodeErr error
	decoded   bool
}

func (sm *observedMessenger) Encode(cmd *CApdu) (*CApdu, error) {
	if sm.encodeErr != nil {
		return nil, sm.encodeErr
	}
	return sm.SecureMessenger.Encode(cmd)
}

func (sm *observedMessenger) Decode(data []byte) (*RApdu, error) {
	sm.decoded = true
	return sm.SecureMessenger.Decode(data)
}

func TestDoAPDUStopsOnProtectedCommandFailure(t *testing.T) {
	encodeErr := errors.New("cannot protect command")
	for _, tc := range []struct {
		name      string
		encodeErr error
		wantSent  int
		wantErr   string
	}{
		{"encoding failed", encodeErr, 0, "SM.Encode error"},
		{"truncated protected response", nil, 1, "doTransceive error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sm, err := NewSecureMessaging(cryptoutils.AES, make([]byte, 16), make([]byte, 16))
			if err != nil {
				t.Fatal(err)
			}
			observer := &observedMessenger{SecureMessenger: sm, encodeErr: tc.encodeErr}
			chip := &SequenceTransceiver{RApdus: [][]byte{{0x90}}}
			nfc := NewNfcSession(chip)
			nfc.SetSecureMessaging(observer)
			response, err := nfc.DoAPDU(NewCApdu(0, INS_READ_BINARY, 0, 0, nil, 4), "read")
			if response != nil || err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected nil response and %q, got %v, %v", tc.wantErr, response, err)
			}
			if tc.encodeErr != nil && !errors.Is(err, tc.encodeErr) {
				t.Errorf("lost encoding error: %v", err)
			}
			if chip.idx != tc.wantSent || observer.decoded {
				t.Errorf("sent %d commands, decode called %v", chip.idx, observer.decoded)
			}
		})
	}
}

func TestLastApduWithSM(t *testing.T) {
	var transceiver *MockTransceiver = new(MockTransceiver)
	transceiver.AddReqRsp("0CA4020C158709016375432908C044F68E08BF8B92D635FF24F800", "990290008E08FA855A5D4C50A8ED9000")

	nfc := NewNfcSession(transceiver)

	sm, err := NewSecureMessaging(cryptoutils.TDES, utils.HexToBytes("979EC13B1CBFE9DCD01AB0FED307EAE5"), utils.HexToBytes("F1CB1F1FB5ADF208806B89DC579DC1F8"))
	if err != nil {
		t.Fatalf("Unexpected error: %s", err)
	}
	nfc.SetSecureMessaging(sm)
	err = nfc.SM().SetSSC(utils.HexToBytes("887022120C06C226"))
	if err != nil {
		t.Fatalf("Unexpected error: %s", err)
	}

	_, err = nfc.SelectEF(0x011e)
	if err != nil {
		t.Fatalf("Unexpected error: %s", err)
	}

	lastApdu := nfc.LastApdu()
	if lastApdu == nil {
		t.Fatalf("LastApdu should not be nil")
	}

	// parent should have plaintext APDU
	expPlaintextTx := utils.HexToBytes("00A4020C02011E")
	if !bytes.Equal(lastApdu.Tx, expPlaintextTx) {
		t.Errorf("LastApdu Tx (plaintext) differs (exp:%x, act:%x)", expPlaintextTx, lastApdu.Tx)
	}

	expPlaintextRx := utils.HexToBytes("9000")
	if !bytes.Equal(lastApdu.Rx, expPlaintextRx) {
		t.Errorf("LastApdu Rx (plaintext) differs (exp:%x, act:%x)", expPlaintextRx, lastApdu.Rx)
	}

	// child should have encrypted (SM) APDU
	if lastApdu.Child == nil {
		t.Fatalf("LastApdu Child should not be nil with SM")
	}

	expEncTx := utils.HexToBytes("0CA4020C158709016375432908C044F68E08BF8B92D635FF24F800")
	if !bytes.Equal(lastApdu.Child.Tx, expEncTx) {
		t.Errorf("LastApdu Child Tx (encrypted) differs (exp:%x, act:%x)", expEncTx, lastApdu.Child.Tx)
	}

	expEncRx := utils.HexToBytes("990290008E08FA855A5D4C50A8ED9000")
	if !bytes.Equal(lastApdu.Child.Rx, expEncRx) {
		t.Errorf("LastApdu Child Rx (encrypted) differs (exp:%x, act:%x)", expEncRx, lastApdu.Child.Rx)
	}
}

// MockTransceiverHugeLength simulates evil chip sending TLV with gigantic length
type MockTransceiverTooManyChunks struct {
	chunkCnt int
}

func (t *MockTransceiverTooManyChunks) Transceive(cla, ins, p1, p2 int, data []byte, le int, rapdu []byte) []byte {
	if ins == int(INS_SELECT) {
		// SELECT FILE - return success
		return []byte{0x90, 0x00}
	} else if ins == int(INS_READ_BINARY) {
		offset := p1*256 + p2

		if offset == 0 {
			// Tag: 0x61 (DG1)
			// Length: 0x82 0xFF FF
			return append([]byte{
				0x61,       // Tag
				0x82,       // 2 byte length
				0xFF, 0xFF, // Length = 65535
			}, []byte{0x90, 0x00}...)
		} else {
			// Subsequent reads - just return 1 byte to keep it going
			t.chunkCnt++
			return []byte{0x00, 0x90, 0x00}
		}
	}

	panic("unexpected APDU")
}

func TestReadFileTooManyChunksErr(t *testing.T) {
	// expect error due to too many chunks during ReadFile
	mockTrans := &MockTransceiverTooManyChunks{}
	nfc := NewNfcSession(mockTrans)

	nfc.readFileMaxChunks = 100

	_, err := nfc.ReadFile(0x0101) // DG1

	if err == nil {
		t.Errorf("Expected error")
	}

	if mockTrans.chunkCnt != 100 {
		t.Errorf("Expected 100 chunks before error (actual:%1d)", mockTrans.chunkCnt)
	}
}

// Some chips (e.g. French ID cards) reject an extended Le on GENERAL AUTHENTICATE with
// 6700 and abort the protocol in progress, so GENERAL AUTHENTICATE must NOT resend the
// command itself: it returns ErrExtendedLeRejected (for the caller to restart, e.g. PACE
// from MSE:Set AT) and switches the session to a short Le for later auth commands.
func TestGeneralAuthenticateExtendedLeRejectedSwitchesToShortLe(t *testing.T) {
	data := utils.HexToBytes("7C00")
	extended := NewCApdu(0x10, INS_GENERAL_AUTHENTICATE, 0x00, 0x00, data, 65536).Encode()
	short := NewCApdu(0x10, INS_GENERAL_AUTHENTICATE, 0x00, 0x00, data, authShortLe).Encode()

	transceiver := new(MockTransceiver)
	transceiver.AddReqRsp(utils.BytesToHex(extended), "6700")
	transceiver.AddReqRsp(utils.BytesToHex(short), "7C0A800801020304050607089000")

	nfc := NewNfcSession(transceiver)
	nfc.SetMaxLe(65536)

	if _, err := nfc.GeneralAuthenticate(true, data); !errors.Is(err, ErrExtendedLeRejected) {
		t.Fatalf("expected ErrExtendedLeRejected, got: %v", err)
	}
	if n := len(nfc.ApduLog().Entries); n != 1 {
		t.Fatalf("expected the rejected command not to be resent (1 APDU), got %d", n)
	}

	// the next auth command goes straight to the short Le
	out, err := nfc.GeneralAuthenticate(true, data)
	if err != nil {
		t.Fatalf("unexpected error: %s", err)
	}
	if !bytes.Equal(out, utils.HexToBytes("7C0A80080102030405060708")) {
		t.Errorf("unexpected response: %x", out)
	}
	entries := nfc.ApduLog().Entries
	if len(entries) != 2 || !bytes.Equal(entries[1].Tx, short) {
		t.Errorf("expected 2nd call to use short Le directly, sent: %x", entries[len(entries)-1].Tx)
	}
	if nfc.maxLe != 65536 {
		t.Errorf("maxLe should be left unchanged for READ BINARY, got %d", nfc.maxLe)
	}
}

// With a short Le already in use there is nothing to fall back to, so 6700 is an error
// (and only one APDU is sent).
func TestGeneralAuthenticateWrongLengthWithShortLeIsError(t *testing.T) {
	transceiver := new(MockTransceiver)
	transceiver.AddReqRsp(utils.BytesToHex(NewCApdu(0x00, INS_GENERAL_AUTHENTICATE, 0x00, 0x00, utils.HexToBytes("7C00"), 256).Encode()), "6700")

	nfc := NewNfcSession(transceiver)

	if _, err := nfc.GeneralAuthenticate(false, utils.HexToBytes("7C00")); err == nil {
		t.Errorf("expected error")
	}
	if n := len(nfc.ApduLog().Entries); n != 1 {
		t.Errorf("expected 1 APDU, got %d", n)
	}
}

// Only 6700 triggers the short-Le retry - other errors fail immediately.
func TestGeneralAuthenticateOtherErrorNoRetry(t *testing.T) {
	transceiver := new(MockTransceiver)
	transceiver.AddReqRsp(utils.BytesToHex(NewCApdu(0x00, INS_GENERAL_AUTHENTICATE, 0x00, 0x00, utils.HexToBytes("7C00"), 65536).Encode()), "6982")

	nfc := NewNfcSession(transceiver)
	nfc.SetMaxLe(65536)

	if _, err := nfc.GeneralAuthenticate(false, utils.HexToBytes("7C00")); err == nil {
		t.Errorf("expected error")
	}
	if n := len(nfc.ApduLog().Entries); n != 1 {
		t.Errorf("expected 1 APDU, got %d", n)
	}
}

func TestInternalAuthenticateRetriesWithShortLeOnWrongLength(t *testing.T) {
	challenge := utils.HexToBytes("0102030405060708")
	extended := NewCApdu(0, INS_INTERNAL_AUTHENTICATE, 0, 0, challenge, 65536).Encode()
	short := NewCApdu(0, INS_INTERNAL_AUTHENTICATE, 0, 0, challenge, 256).Encode()
	for _, tc := range []struct {
		name, shortResponse, wantErr string
	}{
		{"short retry succeeds", "0123456789ABCDEF9000", ""},
		{"short retry rejected", "0123456789ABCDEF6985", "Status:6985"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var chip MockTransceiver
			chip.AddReqRsp(utils.BytesToHex(extended), "6700")
			chip.AddReqRsp(utils.BytesToHex(short), tc.shortResponse)
			nfc := NewNfcSession(&chip)
			nfc.SetMaxLe(65536)

			out, err := nfc.InternalAuthenticate(challenge)
			entries := nfc.ApduLog().Entries
			if len(entries) != 2 || !bytes.Equal(entries[0].Tx, extended) || !bytes.Equal(entries[1].Tx, short) {
				t.Fatalf("expected the same challenge in one extended and one short command, got %v", entries)
			}
			if tc.wantErr != "" {
				if out != nil || err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("expected no data and %q, got %x, %v", tc.wantErr, out, err)
				}
				return
			}
			if err != nil || !bytes.Equal(out, utils.HexToBytes("0123456789ABCDEF")) {
				t.Fatalf("short retry returned %x, %v", out, err)
			}
		})
	}
}

func TestReadFileReusesSuccessfulFallbackLength(t *testing.T) {
	payload := make([]byte, 400)
	for i := range payload {
		payload[i] = byte(i)
	}
	file := tlv.NewTlvSimpleNode(0x53, payload).Encode()
	var chip MockTransceiver
	chip.AddReqRsp("00A4020C020101", "9000")
	chip.AddReqRsp("00A4020C020102", "9000")
	chip.AddReqRsp("00B0000004", fmt.Sprintf("%x9000", file[:4]))
	chip.AddReqRsp("00B0000400", "6700") // Le=256 is too large.
	chip.AddReqRsp("00B00004C0", fmt.Sprintf("%x9000", file[4:196]))
	chip.AddReqRsp("00B000C4C0", fmt.Sprintf("%x9000", file[196:388]))
	chip.AddReqRsp("00B0018410", fmt.Sprintf("%x9000", file[388:]))
	nfc := NewNfcSession(&chip)
	nfc.SetMaxLe(256)
	for _, id := range []uint16{0x0101, 0x0102} {
		got, err := nfc.ReadFile(id)
		if err != nil || !bytes.Equal(got, file) {
			t.Fatalf("ReadFile(%04x) returned %d bytes, error %v", id, len(got), err)
		}
	}
	var commands []string
	for _, entry := range nfc.ApduLog().Entries {
		commands = append(commands, fmt.Sprintf("%X", entry.Tx))
	}
	want := []string{
		"00A4020C020101", "00B0000004", "00B0000400", "00B00004C0", "00B000C4C0", "00B0018410",
		"00A4020C020102", "00B0000004", "00B00004C0", "00B000C4C0", "00B0018410",
	}
	if !slices.Equal(commands, want) {
		t.Errorf("APDU sequence = %v, want %v", commands, want)
	}
}

func TestReadFileAdvancesByShortMiddleResponse(t *testing.T) {
	var chip MockTransceiver
	chip.AddReqRsp("00A4020C020101", "9000")
	chip.AddReqRsp("00B0000004", "531001029000")
	chip.AddReqRsp("00B0000404", "030405069000")
	chip.AddReqRsp("00B0000804", "07089000") // Only two of four requested bytes.
	chip.AddReqRsp("00B0000A04", "090A0B0C9000")
	chip.AddReqRsp("00B0000E04", "0D0E0F109000")
	nfc := NewNfcSession(&chip)
	nfc.SetMaxLe(4)
	got, err := nfc.ReadFile(0x0101)
	want := utils.HexToBytes("53100102030405060708090A0B0C0D0E0F10")
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("ReadFile returned %x, err %v, want %x", got, err, want)
	}
}

func TestReadFileDiscardsDataAfterLaterChunkFails(t *testing.T) {
	chip := &SequenceTransceiver{RApdus: [][]byte{
		utils.HexToBytes("9000"), utils.HexToBytes("530E01029000"),
		utils.HexToBytes("030405069000"), utils.HexToBytes("6985"),
	}, Fallback: &StaticTransceiver{RApdu: utils.HexToBytes("6985")}}
	nfc := NewNfcSession(chip)
	nfc.SetMaxLe(4)
	data, err := nfc.ReadFile(0x0101)
	if data != nil || err == nil || !strings.Contains(err.Error(), "(offset:8,length:4):6985") {
		t.Fatalf("expected no partial file and a read error at offset 8, got %x, %v", data, err)
	}
	var commands []string
	for _, entry := range nfc.ApduLog().Entries {
		commands = append(commands, fmt.Sprintf("%X", entry.Tx))
	}
	want := []string{"00A4020C020101", "00B0000004", "00B0000404", "00B0000804"}
	if !slices.Equal(commands, want) {
		t.Errorf("commands = %v, want %v", commands, want)
	}
}

func TestSecureMessagingContinuesAfterProtectedFileNotFound(t *testing.T) {
	// The second exchange is the ICAO D.4 SELECT EF.COM vector. The preceding
	// SELECT EF.SOD and its 6A82 response use the same keys, computed with OpenSSL.
	var chip MockTransceiver
	chip.AddReqRsp("0ca4020c158709017c667c01993b61778e08252b9cb8b9efe82200", "99026a828e0823a691371f8c3a8b6a82")
	chip.AddReqRsp("0ca4020c158709016375432908c044f68e08bf8b92d635ff24f800", "990290008e08fa855a5d4c50a8ed9000")
	nfc := NewNfcSession(&chip)
	sm, err := NewSecureMessaging(cryptoutils.TDES, utils.HexToBytes("979EC13B1CBFE9DCD01AB0FED307EAE5"), utils.HexToBytes("F1CB1F1FB5ADF208806B89DC579DC1F8"))
	if err != nil {
		t.Fatal(err)
	}
	if err := sm.SetSSC(utils.HexToBytes("887022120C06C224")); err != nil {
		t.Fatal(err)
	}
	nfc.SetSecureMessaging(sm)
	for _, step := range []struct {
		file     uint16
		selected bool
		ssc      string
	}{
		{0x011D, false, "887022120C06C226"},
		{0x011E, true, "887022120C06C228"},
	} {
		selected, err := nfc.SelectEF(step.file)
		if err != nil || selected != step.selected {
			t.Fatalf("SelectEF(%04x) = %t, %v, want selected=%t", step.file, selected, err, step.selected)
		}
		if !bytes.Equal(sm.SSC(), utils.HexToBytes(step.ssc)) {
			t.Fatalf("SSC after SelectEF(%04x) = %x, want %s", step.file, sm.SSC(), step.ssc)
		}
	}
}

func TestSecureMessagingRetriesAfterUnprotectedStatus(t *testing.T) {
	// ICAO 9303 Part 11 D.4 SELECT EF.COM, after a status-only rejection of the first command.
	var retry MockTransceiver
	retry.AddReqRsp("0CA4020C158709016375432908C044F68E08BF8B92D635FF24F800", "990290008E08FA855A5D4C50A8ED9000")
	nfc := NewNfcSession(&SequenceTransceiver{RApdus: [][]byte{utils.HexToBytes("6985")}, Fallback: &retry})
	sm, err := NewSecureMessaging(cryptoutils.TDES, utils.HexToBytes("979EC13B1CBFE9DCD01AB0FED307EAE5"), utils.HexToBytes("F1CB1F1FB5ADF208806B89DC579DC1F8"))
	if err != nil {
		t.Fatal(err)
	}
	start := utils.HexToBytes("887022120C06C226")
	if err := sm.SetSSC(start); err != nil {
		t.Fatal(err)
	}
	nfc.SetSecureMessaging(sm)
	if selected, err := nfc.SelectEF(0x011E); selected || err == nil || !strings.Contains(err.Error(), "missing data") {
		t.Fatalf("expected rejection of the unprotected response, got selected=%t, err=%v", selected, err)
	}
	if !bytes.Equal(sm.SSC(), start) {
		t.Fatalf("SSC after rejection = %x, want %x", sm.SSC(), start)
	}
	if selected, err := nfc.SelectEF(0x011E); !selected || err != nil {
		t.Fatalf("protected retry failed: selected=%t, err=%v", selected, err)
	}
	if want := utils.HexToBytes("887022120C06C228"); !bytes.Equal(sm.SSC(), want) {
		t.Fatalf("SSC after retry = %x, want %x", sm.SSC(), want)
	}
}
