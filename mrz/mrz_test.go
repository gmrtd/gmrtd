package mrz

import (
	"reflect"
	"strings"
	"testing"
)

func TestParseName(t *testing.T) {
	testCases := []struct {
		input   string
		expName MrzName
	}{
		{
			input:   "Primary  Secondary",
			expName: MrzName{Primary: "Primary", Secondary: "Secondary"},
		},
		{
			input:   "Primary name only",
			expName: MrzName{Primary: "Primary name only", Secondary: ""},
		},
	}
	for _, tc := range testCases {
		actName, err := ParseName(tc.input)
		if err != nil {
			t.Errorf("unexpected error: %s", err)
		}

		if actName.Primary != tc.expName.Primary {
			t.Errorf("Primary name differs to expected (exp:%s) (act:%s)", tc.expName.Primary, actName.Primary)
		}

		if actName.Secondary != tc.expName.Secondary {
			t.Errorf("Secondary name differs to expected (exp:%s) (act:%s)", tc.expName.Secondary, actName.Secondary)
		}
	}
}

func TestParseNameTooManyComponentsErr(t *testing.T) {
	_, err := ParseName("Invalid name  with  three components")

	if err == nil {
		t.Errorf("error expected")
	}
}

func TestEncodeValueBadParamsErr(t *testing.T) {
	// No need to check whether `recover()` is nil. Just turn off the panic.
	defer func() { _ = recover() }()

	// NB bad parameters where min-len > max-len (i.e. 5 > 3)
	encodeValue("Test", 5, 3)

	// Never reaches here if panic
	t.Errorf("expected panic, but didn't get")
}

func TestEncodeValueTruncateOk(t *testing.T) {
	var minLen int = 0
	var maxLen int = 41
	var value string = "This string is too long and will be truncated"
	var expValue string = "This<string<is<too<long<and<will<be<trunc"

	// NB bad parameters where min-len > max-len (i.e. 5 > 3)
	actValue := encodeValue(value, minLen, maxLen)

	if actValue != expValue {
		t.Errorf("encodeValue differs to expected (Exp:%s) (Act:%s)", expValue, actValue)
	}
}

func TestEncodeValueRightPadOk(t *testing.T) {
	var minLen int = 50
	var maxLen int = -1
	var value string = "This string is short and will be right padded"
	var expValue string = "This<string<is<short<and<will<be<right<padded<<<<<"

	// NB bad parameters where min-len > max-len (i.e. 5 > 3)
	actValue := encodeValue(value, minLen, maxLen)

	if actValue != expValue {
		t.Errorf("encodeValue differs to expected (Exp:%s) (Act:%s)", expValue, actValue)
	}
}

func TestMrzDecodeBadLengthErr(t *testing.T) {
	// NB valid MRZ has length of: 72/88/90
	//    so this is clearly invalid
	var badMrz = "BadMrz"

	_, err := MrzDecode(badMrz)

	if err == nil {
		t.Errorf("Error expected")
	}
}

func TestCalcCheckdigit(t *testing.T) {
	testCases := []struct {
		data          string
		expCheckDigit string
	}{
		{
			// TD1
			data:          "D231458907<<<<<<<<<<<<<<<34071279507122<<<<<<<<<<<",
			expCheckDigit: "2",
		},
		{
			// TD2 sample
			data:          "HA672242<658022549601086<<<<<<<",
			expCheckDigit: "8",
		},
		{
			// TD3 sample
			data:          "HA672242<658022549601086<<<<<<<<<<<<<<0",
			expCheckDigit: "8",
		},
	}
	for _, tc := range testCases {
		act, err := calcCheckdigit(tc.data)
		if err != nil {
			t.Errorf("unexpected error: %s", err)
		}

		if act != tc.expCheckDigit {
			t.Errorf("Incorrect check-digit (Exp:%s, Act:%s, Data:%s)", tc.expCheckDigit, act, tc.data)
		}
	}
}

func TestCalcCheckdigitBadCharErr(t *testing.T) {
	var badData string = "HA672242<658022549601086?<<<<<<"

	_, err := calcCheckdigit(badData)

	if err == nil {
		t.Errorf("expected error")
	}
}

func TestVerifyOptionalDataCheckdigit(t *testing.T) {
	testCases := []struct {
		data       string
		checkDigit string
		expErr     bool
	}{
		{data: "<<<<<<<<<<<<<<", checkDigit: "<"}, // all fillers, check digit unset
		{data: "<<<<<<<<<<<<<<", checkDigit: "0"},
		{data: "ZE184226B<<<<<", checkDigit: "1"},
		{data: "ZE184226B<<<<<", checkDigit: "<", expErr: true},
		{data: "ZE184226B<<<<<", checkDigit: "2", expErr: true},
	}
	for i, tc := range testCases {
		if err := verifyOptionalDataCheckdigit(tc.data, tc.checkDigit); (err != nil) != tc.expErr {
			t.Errorf("[%d] err = %v, expErr %v", i, err, tc.expErr)
		}
	}
}

// Only TD3 optional data may leave its check digit unset: dates and document numbers of all
// fillers still have a computed check digit ('0'). Found by FuzzConvertMrzToMrzi, where an
// all-filler date of expiry with a '<' check digit was accepted and put '<' into the MRZi.
func TestVerifyCheckdigitFillersRequireCheckDigit(t *testing.T) {
	// The check digit comes from the document, so the error quotes it.
	if err := verifyCheckdigit(fieldDateOfBirth, "740812", "\x1b"); err == nil || strings.ContainsRune(err.Error(), 0x1b) {
		t.Errorf("expected the check digit quoted in the error, got %q", err)
	}

	if err := verifyCheckdigit(fieldDateOfExpiry, "<<<<<<", "<"); err == nil {
		t.Errorf("expected error for '<' check digit")
	}
	if err := verifyCheckdigit(fieldDateOfBirth, "<<<<<<", "0"); err != nil {
		t.Errorf("unexpected error: %s", err)
	}

	// TD3 with an all-filler date of expiry and a '<' check digit (ConvertMrzToMrzi ignores the
	// composite check digit, so this is rejected only for the date of expiry)
	td3 := "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<L898902C36UTO7408122F<<<<<<<ZE184226B<<<<<10"
	if _, err := ConvertMrzToMrzi(td3); err == nil {
		t.Errorf("ConvertMrzToMrzi: expected error")
	}
}

func TestVerifyCheckdigitErrors(t *testing.T) {
	testCases := []struct {
		data       string
		checkDigit string
	}{
		{
			// NB trigger Atoi error by passing non-integer value for the check-digit
			data:       "123456789",
			checkDigit: "A",
		},
		{
			// NB valid check-digit would be '7', so give '1' to trigger validation error
			data:       "123456789",
			checkDigit: "1",
		},
		{
			// NB invalid character ('*') within data, so check-digit cannot be computed
			data:       "1234*6789",
			checkDigit: "1",
		},
	}
	for _, tc := range testCases {
		err := verifyCheckdigit("document number", tc.data, tc.checkDigit)

		if err == nil {
			t.Errorf("expected error, but didn't get")
			continue
		}

		// MRZ data is personal data, and errors end up in app logs
		if strings.Contains(err.Error(), tc.data) {
			t.Errorf("error includes the field value: %s", err)
		}
		if !strings.Contains(err.Error(), "document number") {
			t.Errorf("error doesn't name the field: %s", err)
		}
	}

}

func TestMrzDecode(t *testing.T) {
	testCases := []struct {
		data string
		exp  MRZ
	}{
		{
			// TD1
			data: "I<UTOD231458907<<<<<<<<<<<<<<<7408122F1204159UTO<<<<<<<<<<<6ERIKSSON<<ANNA<MARIA<<<<<<<<<<",
			exp:  MRZ{DocumentCode: "I", IssuingState: "UTO", NameOfHolder: &MrzName{Primary: "ERIKSSON", Secondary: "ANNA MARIA"}, DocumentNumber: "D23145890", Nationality: "UTO", DateOfBirth: "740812", Sex: "F", DateOfExpiry: "120415", OptionalData: "", OptionalData2: ""},
		},
		{
			// TD2
			data: "I<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<D231458907UTO7408122F1204159<<<<<<<6",
			exp:  MRZ{DocumentCode: "I", IssuingState: "UTO", NameOfHolder: &MrzName{Primary: "ERIKSSON", Secondary: "ANNA MARIA"}, DocumentNumber: "D23145890", Nationality: "UTO", DateOfBirth: "740812", Sex: "F", DateOfExpiry: "120415", OptionalData: ""},
		},
		{
			// TD3
			data: "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<L898902C36UTO7408122F1204159ZE184226B<<<<<10",
			exp:  MRZ{DocumentCode: "P", IssuingState: "UTO", NameOfHolder: &MrzName{Primary: "ERIKSSON", Secondary: "ANNA MARIA"}, DocumentNumber: "L898902C3", Nationality: "UTO", DateOfBirth: "740812", Sex: "F", DateOfExpiry: "120415", OptionalData: "ZE184226B"},
		},
		{
			// test TD3 that is used by other UTs (e.g. Passive-Auth)
			data: "P<D<<DOE<<JOHN<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<D123456785UTO6508092M3505207<<<<<<<<<<<<<<<0",
			exp:  MRZ{DocumentCode: "P", IssuingState: "D", NameOfHolder: &MrzName{Primary: "DOE", Secondary: "JOHN"}, DocumentNumber: "D12345678", Nationality: "UTO", DateOfBirth: "650809", Sex: "M", DateOfExpiry: "350520"},
		},
	}
	for _, tc := range testCases {
		mrz, err := MrzDecode(tc.data)

		if err != nil {
			t.Errorf("Unexpected error: %s", err)
		}

		if !reflect.DeepEqual(mrz, &(tc.exp)) {
			t.Errorf("Incorrect MRZ\n[Act] %+v\n[Exp] %+v", mrz, tc.exp)
		}
	}
}

func TestMrzDecodeMrziEncode(t *testing.T) {
	testCases := []struct {
		inp_mrz  string
		exp_mrzi string
	}{
		{
			// TD1 (90 chars)
			inp_mrz:  "I<UTOD23145890<7349<<<<<<<<<<<3407127M9507122UTO<<<<<<<<<<<2STEVENSON<<PETER<JOHN<<<<<<<<<",
			exp_mrzi: "D23145890734934071279507122",
		},
		{
			// TD2 (72 chars)
			inp_mrz:  "I<UTOSTEVENSON<<PETER<JOHN<<<<<<<<<<D23145890<UTO3407127M95071227349<<<8",
			exp_mrzi: "D23145890734934071279507122",
		},
		{
			// TD3 (88 chars)
			inp_mrz:  "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<L898902C36UTO7408122F1204159ZE184226B<<<<<10",
			exp_mrzi: "L898902C3674081221204159",
		},
		{
			// TD1 extended document-number with spaces for fillers (as OCR may read them): found by
			// FuzzConvertMrzToMrzi, where the space was skipped when locating the separator, so
			// MrzDecode read a longer, wrong document number than ConvertMrzToMrzi
			inp_mrz:  "I UTOD23145890 7349           3407127M9507122UTO           2STEVENSON  PETER JOHN         ",
			exp_mrzi: "D23145890734934071279507122",
		},
	}
	for _, tc := range testCases {
		mrz, err := MrzDecode(tc.inp_mrz)
		if err != nil {
			t.Errorf("Unexpected error: %s", err)
			continue
		}

		actMrzi, err := mrz.EncodeMrzi()
		if err != nil {
			t.Errorf("Unexpected error: %s", err)
		}

		if tc.exp_mrzi != string(actMrzi) {
			t.Errorf("Bad MRZi (Exp:%s) (Act:%s)", tc.exp_mrzi, actMrzi)
		}
	}
}

func TestMrzDecodeErrors(t *testing.T) {
	testCases := []struct {
		data string
	}{
		{
			// TD1
			// invalid document-number check-digit (7->5)
			data: "I<UTOD231458905<<<<<<<<<<<<<<<7408122F1204159UTO<<<<<<<<<<<6ERIKSSON<<ANNA<MARIA<<<<<<<<<<",
		},
		{
			// TD1
			// invalid date-of-birth check-digit (2->4)
			data: "I<UTOD231458907<<<<<<<<<<<<<<<7408124F1204159UTO<<<<<<<<<<<6ERIKSSON<<ANNA<MARIA<<<<<<<<<<",
		},
		{
			// TD1
			// invalid date-of-expiry check-digit (9->1)
			data: "I<UTOD231458907<<<<<<<<<<<<<<<7408122F1204151UTO<<<<<<<<<<<6ERIKSSON<<ANNA<MARIA<<<<<<<<<<",
		},
		{
			// TD1
			// invalid composite check-digit (6->7)
			data: "I<UTOD231458907<<<<<<<<<<<<<<<7408122F1204159UTO<<<<<<<<<<<7ERIKSSON<<ANNA<MARIA<<<<<<<<<<",
		},
		{
			// TD1 (90 chars)
			// *** removed last character to make length invalid!
			data: "I<UTOD23145890<7349<<<<<<<<<<<3407127M9507122UTO<<<<<<<<<<<2STEVENSON<<PETER<JOHN<<<<<<<<",
		},
		{
			// TD2
			// invalid document-number check-digit (7->6)
			data: "I<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<D231458906UTO7408122F1204159<<<<<<<6",
		},
		{
			// TD2
			// invalid date-of-birth check-digit (2->3)
			data: "I<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<D231458907UTO7408123F1204159<<<<<<<6",
		},
		{
			// TD2
			// invalid date-of-expiry check-digit (9->8)
			data: "I<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<D231458907UTO7408122F1204158<<<<<<<6",
		},
		{
			// TD2
			// invalid composite check-digit (6->8)
			data: "I<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<D231458907UTO7408122F1204159<<<<<<<8",
		},
		{
			// TD2 (72 chars)
			// *** removed last character to make length invalid!
			data: "I<UTOSTEVENSON<<PETER<JOHN<<<<<<<<<<D23145890<UTO3407127M95071227349<<<",
		},
		{
			// TD3
			// invalid document-number check-digit (6->4)
			data: "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<L898902C34UTO7408122F1204159ZE184226B<<<<<10",
		},
		{
			// TD3
			// invalid date-of-birth check-digit (2->6)
			data: "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<L898902C36UTO7408126F1204159ZE184226B<<<<<10",
		},
		{
			// TD3
			// invalid date-of-expiry check-digit (9->1)
			data: "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<L898902C36UTO7408122F1204151ZE184226B<<<<<10",
		},
		{
			// TD3
			// invalid optional-data check-digit (1->2)
			data: "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<L898902C36UTO7408122F1204159ZE184226B<<<<<20",
		},
		{
			// TD3
			// invalid composite check-digit (0->2)
			data: "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<L898902C36UTO7408122F1204159ZE184226B<<<<<12",
		},
		{
			// TD3 (88 chars)
			// *** removed last character to make length invalid!
			data: "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<L898902C36UTO7408122F1204159ZE184226B<<<<<1",
		},
	}
	for _, tc := range testCases {
		mrz, err := MrzDecode(tc.data)

		if err == nil {
			t.Errorf("Error expected")
		}

		if mrz != nil {
			t.Errorf("MRZ not expected for error case")
		}
	}
}

func TestDecodeTD1Errors(t *testing.T) {
	testCases := []struct {
		data string
	}{
		{
			// TD1 (90 chars)
			// invalid length (91 instead of 90)
			data: "I<UTOD23145890<7349<<<<<<<<<<<3407127M9507122UTO<<<<<<<<<<<2STEVENSON<<PETER<JOHN<<<<<<<<<0",
		},
		{
			// TD1 (90 chars)
			// invalid name (3 components)
			data: "I<UTOD23145890<7349<<<<<<<<<<<3407127M9507122UTO<<<<<<<<<<<2STEVENSON<<PETER<<JOHN<<<<<<<<",
		},
		{
			// TD1 (90 chars)
			// extended document-number not valid
			data: "I<UTOD23145890<7<<<<<<<<<<<<<<3407127M9507122UTO<<<<<<<<<<<2STEVENSON<<PETER<JOHN<<<<<<<<<",
		},
	}
	for _, tc := range testCases {
		_, err := decodeTD1(tc.data)
		// NB we expect an error
		if err == nil {
			t.Fatalf("error expected")
		}
	}
}

func TestDecodeTD2Errors(t *testing.T) {
	testCases := []struct {
		data string
	}{
		{
			// TD2 (72 chars)
			// invalid length (73 instead of 72)
			data: "I<UTOSTEVENSON<<PETER<JOHN<<<<<<<<<<D23145890<UTO3407127M95071227349<<<80",
		},
		{
			// TD2 (72 chars)
			// invalid name (3 components)
			data: "I<UTOSTEVENSON<<PETER<<JOHN<<<<<<<<<D23145890<UTO3407127M95071227349<<<8",
		},
		{
			// TD2 (72 chars)
			// extended document-number not valid
			data: "I<UTOSTEVENSON<<PETER<JOHN<<<<<<<<<<D23145890<UTO3407127M95071227<<<<<<8",
		},
	}
	for _, tc := range testCases {
		_, err := decodeTD2(tc.data)
		// NB we expect an error
		if err == nil {
			t.Fatalf("error expected")
		}
	}
}

func TestDecodeTD3Errors(t *testing.T) {
	testCases := []struct {
		data string
	}{
		{
			// TD3 (88 chars)
			// invalid length (89 instead of 88)
			data: "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<L898902C36UTO7408122F1204159ZE184226B<<<<<100",
		},
		{
			// TD3 (88 chars)
			// invalid name (3 components)
			data: "P<UTOERIKSSON<<ANNA<<MARIA<<<<<<<<<<<<<<<<<<L898902C36UTO7408122F1204159ZE184226B<<<<<10",
		},
	}
	for _, tc := range testCases {
		_, err := decodeTD3(tc.data)
		// NB we expect an error
		if err == nil {
			t.Fatalf("error expected")
		}
	}
}

func TestConvertMrzToMrzi(t *testing.T) {
	testCases := []struct {
		desc    string
		inp_mrz string
		exp     string
	}{
		{
			desc:    "TD1 standard",
			inp_mrz: "I<UTOD231458907<<<<<<<<<<<<<<<7408122F1204159UTO<<<<<<<<<<<6ERIKSSON<<ANNA<MARIA<<<<<<<<<<",
			exp:     "D23145890774081221204159",
		},
		{
			desc:    "TD1 extended document-number",
			inp_mrz: "I<UTOD23145890<7349<<<<<<<<<<<3407127M9507122UTO<<<<<<<<<<<2STEVENSON<<PETER<JOHN<<<<<<<<<",
			exp:     "D23145890734934071279507122",
		},
		{
			desc:    "TD2 standard",
			inp_mrz: "I<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<D231458907UTO7408122F1204159<<<<<<<6",
			exp:     "D23145890774081221204159",
		},
		{
			desc:    "TD2 extended document-number",
			inp_mrz: "I<UTOSTEVENSON<<PETER<JOHN<<<<<<<<<<D23145890<UTO3407127M95071227349<<<8",
			exp:     "D23145890734934071279507122",
		},
		{
			desc:    "TD3",
			inp_mrz: "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<L898902C36UTO7408122F1204159ZE184226B<<<<<10",
			exp:     "L898902C3674081221204159",
		},
		{
			// found by FuzzConvertMrzToMrzi: a space for a '<' filler passed the check digit but was
			// kept in the MRZi, giving the wrong BAC/PACE key
			desc:    "TD2 with spaces for fillers in document number",
			inp_mrz: "I UTOERIKSSON  ANNA MARIA           D2314589 7UTO7408122F1204159       6",
			exp:     "D2314589<774081221204159",
		},
		{
			desc:    "TD1 extended document-number with spaces for fillers",
			inp_mrz: "I UTOD23145890 7349           3407127M9507122UTO           2STEVENSON  PETER JOHN         ",
			exp:     "D23145890734934071279507122",
		},
	}
	for _, tc := range testCases {
		t.Run(tc.desc, func(t *testing.T) {
			act, err := ConvertMrzToMrzi(tc.inp_mrz)
			if err != nil {
				t.Errorf("unexpected error: %s", err)
			}
			if act != tc.exp {
				t.Errorf("MRZi mismatch (Exp:%s, Act:%s)", tc.exp, act)
			}
		})
	}
}

// TestConvertMrzToMrziOcrTolerance verifies that ConvertMrzToMrzi succeeds on MRZ strings
// that MrzDecode would reject due to errors outside the three required fields.
func TestConvertMrzToMrziOcrTolerance(t *testing.T) {
	testCases := []struct {
		desc    string
		inp_mrz string
		exp     string
	}{
		{
			// composite check-digit corrupted (6->7) — MrzDecode rejects this
			desc:    "TD1 bad composite CD",
			inp_mrz: "I<UTOD231458907<<<<<<<<<<<<<<<7408122F1204159UTO<<<<<<<<<<<7ERIKSSON<<ANNA<MARIA<<<<<<<<<<",
			exp:     "D23145890774081221204159",
		},
		{
			// composite check-digit corrupted (6->8) — MrzDecode rejects this
			desc:    "TD2 bad composite CD",
			inp_mrz: "I<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<D231458907UTO7408122F1204159<<<<<<<8",
			exp:     "D23145890774081221204159",
		},
		{
			// optional-data check-digit corrupted (1->2) — MrzDecode rejects this
			desc:    "TD3 bad optional-data CD",
			inp_mrz: "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<L898902C36UTO7408122F1204159ZE184226B<<<<<20",
			exp:     "L898902C3674081221204159",
		},
		{
			// composite check-digit corrupted (0->2) — MrzDecode rejects this
			desc:    "TD3 bad composite CD",
			inp_mrz: "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<L898902C36UTO7408122F1204159ZE184226B<<<<<12",
			exp:     "L898902C3674081221204159",
		},
	}
	for _, tc := range testCases {
		t.Run(tc.desc, func(t *testing.T) {
			act, err := ConvertMrzToMrzi(tc.inp_mrz)
			if err != nil {
				t.Errorf("unexpected error: %s", err)
			}
			if act != tc.exp {
				t.Errorf("MRZi mismatch (Exp:%s, Act:%s)", tc.exp, act)
			}
		})
	}
}

func TestConvertMrzToMrziErrors(t *testing.T) {
	testCases := []struct {
		desc    string
		inp_mrz string
	}{
		{
			desc:    "bad MRZ length",
			inp_mrz: "BadMrz",
		},
		{
			desc:    "TD1 bad document-number CD",
			inp_mrz: "I<UTOD231458905<<<<<<<<<<<<<<<7408122F1204159UTO<<<<<<<<<<<6ERIKSSON<<ANNA<MARIA<<<<<<<<<<",
		},
		{
			desc:    "TD1 bad date-of-birth CD",
			inp_mrz: "I<UTOD231458907<<<<<<<<<<<<<<<7408124F1204159UTO<<<<<<<<<<<6ERIKSSON<<ANNA<MARIA<<<<<<<<<<",
		},
		{
			desc:    "TD1 bad date-of-expiry CD",
			inp_mrz: "I<UTOD231458907<<<<<<<<<<<<<<<7408122F1204151UTO<<<<<<<<<<<6ERIKSSON<<ANNA<MARIA<<<<<<<<<<",
		},
		{
			desc:    "TD1 invalid extended document-number encoding",
			inp_mrz: "I<UTOD23145890<7<<<<<<<<<<<<<<3407127M9507122UTO<<<<<<<<<<<2STEVENSON<<PETER<JOHN<<<<<<<<<",
		},
		{
			desc:    "TD2 bad document-number CD",
			inp_mrz: "I<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<D231458906UTO7408122F1204159<<<<<<<6",
		},
		{
			desc:    "TD2 bad date-of-birth CD",
			inp_mrz: "I<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<D231458907UTO7408123F1204159<<<<<<<6",
		},
		{
			desc:    "TD2 bad date-of-expiry CD",
			inp_mrz: "I<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<D231458907UTO7408122F1204158<<<<<<<6",
		},
		{
			desc:    "TD2 invalid extended document-number encoding",
			inp_mrz: "I<UTOSTEVENSON<<PETER<JOHN<<<<<<<<<<D23145890<UTO3407127M95071227<<<<<<8",
		},
		{
			desc:    "TD3 bad document-number CD",
			inp_mrz: "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<L898902C34UTO7408122F1204159ZE184226B<<<<<10",
		},
		{
			desc:    "TD3 bad date-of-birth CD",
			inp_mrz: "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<L898902C36UTO7408126F1204159ZE184226B<<<<<10",
		},
		{
			desc:    "TD3 bad date-of-expiry CD",
			inp_mrz: "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<L898902C36UTO7408122F1204151ZE184226B<<<<<10",
		},
	}
	for _, tc := range testCases {
		t.Run(tc.desc, func(t *testing.T) {
			_, err := ConvertMrzToMrzi(tc.inp_mrz)
			if err == nil {
				t.Errorf("error expected")
			}
		})
	}
}

func TestEncodeMrziErrors(t *testing.T) {
	testCases := []struct {
		mrz MRZ
	}{
		{
			// NB invalid 'DocumentNumber' due to presence of illegal character ('!')
			mrz: MRZ{DocumentNumber: "INVALID!", DateOfBirth: "820101", DateOfExpiry: "321010"},
		},
		{
			// NB invalid 'DateOfBirth' due to presence of illegal character ('!')
			mrz: MRZ{DocumentNumber: "VALID", DateOfBirth: "82010!", DateOfExpiry: "321010"},
		},
		{
			// NB invalid 'DateOfExpiry' due to presence of illegal character ('!')
			mrz: MRZ{DocumentNumber: "VALID", DateOfBirth: "820101", DateOfExpiry: "32101!"},
		},
	}
	for _, tc := range testCases {
		_, err := tc.mrz.EncodeMrzi()
		// NB we expect an error
		if err == nil {
			t.Errorf("error expected")
		}
	}
}
