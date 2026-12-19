package document

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/gmrtd/gmrtd/mrz"
	"github.com/gmrtd/gmrtd/utils"
)

var jpegTestBytes []byte = utils.HexToBytes("ffd8ffe000104a46494600010100000100010000ffdb004300ffdb004301010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101ffc0000b080001000101011100ffc40014000100000000000000000000000000000000ffc40014100100000000000000000000000000000000ffda0008010100003f00d2cf20ffd9")

func TestResolveCountry(t *testing.T) {
	info, err := ResolveCountry("FRA")
	if err != nil {
		t.Fatalf("unexpected error: %s", err)
	}
	if info.Alpha2 != "FR" || info.Alpha3 != "FRA" || info.Name != "France" {
		t.Errorf("unexpected CountryInfo: %+v", info)
	}
}

func TestResolveCountryGermanySpecialCase(t *testing.T) {
	info, err := ResolveCountry("D")
	if err != nil {
		t.Fatalf("unexpected error: %s", err)
	}
	if info.Alpha2 != "DE" || info.Alpha3 != "DEU" || info.Name != "Germany" {
		t.Errorf("unexpected CountryInfo: %+v", info)
	}
}

func TestResolveCountryUnresolvable(t *testing.T) {
	if _, err := ResolveCountry("UTO"); err == nil {
		t.Error("expected error for unresolvable (fictitious) country code")
	}
}

// The code comes from DG1, so the error quotes it rather than passing control characters on to
// whatever displays the error.
func TestResolveCountryQuotesCode(t *testing.T) {
	_, err := ResolveCountry("\x1b[2J")
	if err == nil || strings.ContainsRune(err.Error(), 0x1b) || !strings.Contains(err.Error(), `"\x1b[2J"`) {
		t.Errorf("expected the code quoted in the error, got %q", err)
	}
}

func TestResolveCountryEmpty(t *testing.T) {
	if info, err := ResolveCountry(""); err == nil {
		t.Errorf("expected error for empty country code, got %+v", info)
	}
}

func TestResolveCountryTolerantFallsBackToRawAlpha3(t *testing.T) {
	info := resolveCountryTolerant("UTO")
	if info == nil || info.Alpha3 != "UTO" || info.Alpha2 != "" || info.Name != "" {
		t.Errorf("resolveCountryTolerant(UTO) = %+v, want {Alpha3:UTO}", info)
	}
}

func TestResolveCountryTolerantResolvesKnownCode(t *testing.T) {
	info := resolveCountryTolerant("FRA")
	if info == nil || info.Alpha2 != "FR" || info.Alpha3 != "FRA" || info.Name != "France" {
		t.Errorf("resolveCountryTolerant(FRA) = %+v", info)
	}
}

func TestBuildIdentityAttributesNilDocument(t *testing.T) {
	summary := buildIdentityAttributes(&Document{})

	if summary == nil {
		t.Fatal("expected non-nil IdentityAttributes even when no DGs are present")
	}
	if summary.Name != nil || summary.DateOfBirth != "" || len(summary.FaceImages) != 0 {
		t.Errorf("expected an empty summary, got %+v", summary)
	}
}

func TestBuildIdentityAttributesSampleDocument(t *testing.T) {
	doc, err := SampleDocument()
	if err != nil {
		t.Fatalf("SampleDocument error: %s", err)
	}

	summary := buildIdentityAttributes(doc)

	if summary.DocumentCode != "I" {
		t.Errorf("DocumentCode = %q, want %q", summary.DocumentCode, "I")
	}
	if summary.DocumentNumber != "D23145890" {
		t.Errorf("DocumentNumber = %q, want %q", summary.DocumentNumber, "D23145890")
	}
	if summary.Sex != "F" {
		t.Errorf("Sex = %q, want %q", summary.Sex, "F")
	}

	// DG11's NameOfHolder wins over DG1 MRZ's, but the raw MRZ name is still surfaced
	if summary.Name == nil || summary.Name.Primary != "SMITH" || summary.Name.Secondary != "JOHN J" {
		t.Errorf("Name = %+v, want SMITH/JOHN J (DG11 should win over DG1 MRZ)", summary.Name)
	}
	if summary.NameMrzRaw == nil || summary.NameMrzRaw.Primary != "ERIKSSON" || summary.NameMrzRaw.Secondary != "ANNA MARIA" {
		t.Errorf("NameMrzRaw = %+v, want ERIKSSON/ANNA MARIA (DG1 MRZ value)", summary.NameMrzRaw)
	}

	// DG11 sample has no FullDateOfBirth tag, so DOB falls back to the raw DG1 MRZ value
	// (740812) - no century is guessed
	if summary.DateOfBirth != "740812" {
		t.Errorf("DateOfBirth = %q, want %q", summary.DateOfBirth, "740812")
	}
	if summary.DateOfBirthMrzRaw != "740812" {
		t.Errorf("DateOfBirthMrzRaw = %q, want %q", summary.DateOfBirthMrzRaw, "740812")
	}
	if summary.DateOfBirthDg11Raw != "" {
		t.Errorf("DateOfBirthDg11Raw = %q, want empty (sample has no FullDateOfBirth tag)", summary.DateOfBirthDg11Raw)
	}

	// DG1 MRZ is DateOfExpiry's only source; its 2-digit year (12) is expanded to an
	// explicit century since that's unambiguous for expiry dates (unlike DOB) - see
	// resolveExpiryDate. DateOfExpiryMrzRaw keeps the untouched MRZ value.
	if summary.DateOfExpiry != "20120415" {
		t.Errorf("DateOfExpiry = %q, want %q", summary.DateOfExpiry, "20120415")
	}
	if summary.DateOfExpiryMrzRaw != "120415" {
		t.Errorf("DateOfExpiryMrzRaw = %q, want %q", summary.DateOfExpiryMrzRaw, "120415")
	}
	if summary.Expired == nil || !*summary.Expired {
		t.Errorf("Expired = %v, want true (sample expired 2012-04-15)", summary.Expired)
	}

	// DG1's fictitious "UTO" issuing-state/nationality cannot be resolved to an
	// alpha-2/name, but the raw alpha-3 code is still surfaced
	if summary.IssuingState == nil || summary.IssuingState.Alpha3 != "UTO" || summary.IssuingState.Alpha2 != "" || summary.IssuingState.Name != "" {
		t.Errorf("IssuingState = %+v, want {Alpha3:UTO} (fictitious 'UTO' code)", summary.IssuingState)
	}
	if summary.Nationality == nil || summary.Nationality.Alpha3 != "UTO" || summary.Nationality.Alpha2 != "" || summary.Nationality.Name != "" {
		t.Errorf("Nationality = %+v, want {Alpha3:UTO} (fictitious 'UTO' code)", summary.Nationality)
	}

	if len(summary.PlaceOfBirth) != 2 || summary.PlaceOfBirth[0] != "ANYTOWN" {
		t.Errorf("PlaceOfBirth = %v", summary.PlaceOfBirth)
	}
	if summary.Telephone != "16125551212" {
		t.Errorf("Telephone = %q", summary.Telephone)
	}
	if summary.Profession != "TRAVEL AGENT" {
		t.Errorf("Profession = %q", summary.Profession)
	}

	if len(summary.FaceImages) != 1 || summary.FaceImages[0].Format != utils.ImageFormatJPEG {
		t.Errorf("FaceImages = %+v", summary.FaceImages)
	}
	if len(summary.SignatureImages) != 1 || summary.SignatureImages[0].Format != utils.ImageFormatJPEG {
		t.Errorf("SignatureImages = %+v", summary.SignatureImages)
	}

	if len(summary.PersonsToNotify) != 2 {
		t.Fatalf("PersonsToNotify = %d entries, want 2", len(summary.PersonsToNotify))
	}
	if summary.PersonsToNotify[0].Name == nil || summary.PersonsToNotify[0].Name.Primary != "SMITH" {
		t.Errorf("PersonsToNotify[0] = %+v", summary.PersonsToNotify[0])
	}
}

func TestBuildIdentityAttributesDobPrecedenceDg11WinsOverMrz(t *testing.T) {
	doc := &Document{}
	doc.Mf.Lds1.Dg1 = &DG1{Mrz: &mrz.MRZ{DateOfBirth: "740812"}}
	doc.Mf.Lds1.Dg11 = &DG11{Details: PersonDetails{FullDateOfBirth: "20210915"}}

	summary := buildIdentityAttributes(doc)

	// resolved DOB favours DG11, but both raw sources remain independently visible
	if summary.DateOfBirth != "20210915" {
		t.Errorf("DateOfBirth = %q, want %q (DG11 FullDateOfBirth should win over MRZ)", summary.DateOfBirth, "20210915")
	}
	if summary.DateOfBirthMrzRaw != "740812" {
		t.Errorf("DateOfBirthMrzRaw = %q, want %q", summary.DateOfBirthMrzRaw, "740812")
	}
	if summary.DateOfBirthDg11Raw != "20210915" {
		t.Errorf("DateOfBirthDg11Raw = %q, want %q", summary.DateOfBirthDg11Raw, "20210915")
	}
}

func TestBuildIdentityAttributesNamePrecedenceDg11WinsOverMrz(t *testing.T) {
	doc := &Document{}
	doc.Mf.Lds1.Dg1 = &DG1{Mrz: &mrz.MRZ{NameOfHolder: &mrz.MrzName{Primary: "ERIKSSON", Secondary: "ANNA MARIA"}}}
	doc.Mf.Lds1.Dg11 = &DG11{Details: PersonDetails{NameOfHolder: &mrz.MrzName{Primary: "SMITH", Secondary: "JOHN J"}}}

	summary := buildIdentityAttributes(doc)

	// resolved Name favours DG11, but the raw MRZ name remains independently visible
	if summary.Name == nil || summary.Name.Primary != "SMITH" || summary.Name.Secondary != "JOHN J" {
		t.Errorf("Name = %+v, want SMITH/JOHN J (DG11 should win over DG1 MRZ)", summary.Name)
	}
	if summary.NameMrzRaw == nil || summary.NameMrzRaw.Primary != "ERIKSSON" || summary.NameMrzRaw.Secondary != "ANNA MARIA" {
		t.Errorf("NameMrzRaw = %+v, want ERIKSSON/ANNA MARIA (DG1 MRZ value)", summary.NameMrzRaw)
	}
}

func TestBuildIdentityAttributesMrzOnlyDobNoCenturyGuessed(t *testing.T) {
	doc := &Document{}
	doc.Mf.Lds1.Dg1 = &DG1{Mrz: &mrz.MRZ{DateOfBirth: "050615"}}

	summary := buildIdentityAttributes(doc)

	// no DG11, so DateOfBirth is the raw MRZ value as-is - gmrtd does not guess a century
	if summary.DateOfBirth != "050615" {
		t.Errorf("DateOfBirth = %q, want %q", summary.DateOfBirth, "050615")
	}
}

func TestBuildIdentityAttributesAgeFromDg11UnambiguousDob(t *testing.T) {
	doc := &Document{}
	dob := time.Now().AddDate(-30, 0, 0)
	doc.Mf.Lds1.Dg11 = &DG11{Details: PersonDetails{FullDateOfBirth: dob.Format("20060102")}}

	summary := buildIdentityAttributes(doc)

	if summary.Age == nil || *summary.Age != 30 {
		t.Errorf("Age = %v, want 30", summary.Age)
	}
	if len(summary.PossibleAges) != 0 {
		t.Errorf("PossibleAges = %v, want empty (unambiguous DOB)", summary.PossibleAges)
	}
}

func TestBuildIdentityAttributesPossibleAgesFromMrzOnlyAmbiguousDob(t *testing.T) {
	doc := &Document{}
	// "050615": interpreted as 1905-06-15 gives an implausible age (>maxPlausibleAge), so
	// only the 2005-06-15 interpretation should survive
	doc.Mf.Lds1.Dg1 = &DG1{Mrz: &mrz.MRZ{DateOfBirth: "050615"}}

	summary := buildIdentityAttributes(doc)

	if summary.Age != nil {
		t.Errorf("Age = %v, want nil (ambiguous DOB)", summary.Age)
	}
	wantAge := calculateAge(time.Date(2005, 6, 15, 0, 0, 0, 0, time.UTC), time.Now())
	if len(summary.PossibleAges) != 1 || summary.PossibleAges[0] != wantAge {
		t.Errorf("PossibleAges = %v, want [%d]", summary.PossibleAges, wantAge)
	}
}

func TestBuildIdentityAttributesPossibleAgesBothCenturiesPlausible(t *testing.T) {
	doc := &Document{}
	// "250101": both the 1925-01-01 and 2025-01-01 interpretations are plausible (neither
	// in the future, neither over maxPlausibleAge), so both survive as PossibleAges
	doc.Mf.Lds1.Dg1 = &DG1{Mrz: &mrz.MRZ{DateOfBirth: "250101"}}

	summary := buildIdentityAttributes(doc)

	if summary.Age != nil {
		t.Errorf("Age = %v, want nil (ambiguous DOB)", summary.Age)
	}
	wantOld := calculateAge(time.Date(1925, 1, 1, 0, 0, 0, 0, time.UTC), time.Now())
	wantYoung := calculateAge(time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC), time.Now())
	if len(summary.PossibleAges) != 2 || summary.PossibleAges[0] != wantYoung || summary.PossibleAges[1] != wantOld {
		t.Errorf("PossibleAges = %v, want [%d %d] (youngest first)", summary.PossibleAges, wantYoung, wantOld)
	}
}

func TestBuildIdentityAttributesNoAgeWhenDobMissing(t *testing.T) {
	summary := buildIdentityAttributes(&Document{})

	if summary.Age != nil {
		t.Errorf("Age = %v, want nil", summary.Age)
	}
	if len(summary.PossibleAges) != 0 {
		t.Errorf("PossibleAges = %v, want empty", summary.PossibleAges)
	}
	if summary.Expired != nil {
		t.Errorf("Expired = %v, want nil", *summary.Expired)
	}
}

func TestResolveExpired(t *testing.T) {
	sgt := time.FixedZone("SGT", 8*60*60)
	now := time.Date(2026, 9, 28, 12, 0, 0, 0, time.UTC)

	testCases := []struct {
		name         string
		dateOfExpiry string
		now          time.Time
		want         *bool
	}{
		{"expired yesterday", "20260927", now, new(true)},
		{"expires today", "20260928", now, new(false)},
		{"expires tomorrow", "20260929", now, new(false)},
		{"long expired", "20120415", now, new(true)},
		// 23:30 on 28/9 in SGT is 15:30 on 28/9 UTC, still the expiry date locally
		{"expiry day, late in non-UTC zone", "20260928", time.Date(2026, 9, 28, 23, 30, 0, 0, sgt), new(false)},
		// 00:30 on 29/9 in SGT is 16:30 on 28/9 UTC, but locally it's the day after expiry
		{"day after expiry in non-UTC zone", "20260928", time.Date(2026, 9, 29, 0, 30, 0, 0, sgt), new(true)},
		{"non-expiring sentinel", "999999", now, nil},
		{"empty", "", now, nil},
	}

	for _, tc := range testCases {
		got := resolveExpired(tc.dateOfExpiry, tc.now)
		if (got == nil) != (tc.want == nil) || (got != nil && *got != *tc.want) {
			t.Errorf("%s: resolveExpired(%q) = %v, want %v", tc.name, tc.dateOfExpiry, fmtBoolPtr(got), fmtBoolPtr(tc.want))
		}
	}
}

func fmtBoolPtr(b *bool) string {
	if b == nil {
		return "nil"
	}
	return fmt.Sprint(*b)
}

// PersonalNumber (DG11 only) and MRZ optional data must be kept separate - MRZ optional
// data is issuer-discretionary and should not be assumed to be a personal number.
func TestBuildIdentityAttributesPersonalNumberNotConflatedWithMrzOptionalData(t *testing.T) {
	doc := &Document{}
	doc.Mf.Lds1.Dg1 = &DG1{Mrz: &mrz.MRZ{OptionalData: "SOMEDATA", OptionalData2: "MOREDATA"}}
	doc.Mf.Lds1.Dg11 = &DG11{Details: PersonDetails{PersonalNumber: "12345678"}}

	summary := buildIdentityAttributes(doc)

	if summary.PersonalNumber != "12345678" {
		t.Errorf("PersonalNumber = %q, want %q", summary.PersonalNumber, "12345678")
	}
	if summary.MrzOptionalData != "SOMEDATA" {
		t.Errorf("MrzOptionalData = %q, want %q", summary.MrzOptionalData, "SOMEDATA")
	}
	if summary.MrzOptionalData2 != "MOREDATA" {
		t.Errorf("MrzOptionalData2 = %q, want %q", summary.MrzOptionalData2, "MOREDATA")
	}
}

func TestBuildIdentityAttributesDg12IssuingAuthorityDateOfIssueAndImages(t *testing.T) {
	doc := &Document{}
	doc.Mf.Lds1.Dg12 = &DG12{Details: DocumentDetails{
		IssuingAuthority: "JAKARTA - AMBASSADE DE FRANCE EN INDONESIE",
		DateOfIssue:      "20170905",
		ImageFront:       jpegTestBytes,
		ImageRear:        jpegTestBytes,
	}}

	summary := buildIdentityAttributes(doc)

	if summary.IssuingAuthority != "JAKARTA - AMBASSADE DE FRANCE EN INDONESIE" {
		t.Errorf("IssuingAuthority = %q", summary.IssuingAuthority)
	}

	if summary.DateOfIssue != "20170905" {
		t.Errorf("DateOfIssue = %q, want %q", summary.DateOfIssue, "20170905")
	}
	if summary.DateOfIssueRaw != "20170905" {
		t.Errorf("DateOfIssueRaw = %q, want %q", summary.DateOfIssueRaw, "20170905")
	}

	if summary.DocumentImageFront == nil || summary.DocumentImageFront.Format != utils.ImageFormatJPEG {
		t.Errorf("DocumentImageFront = %+v", summary.DocumentImageFront)
	}
	if summary.DocumentImageRear == nil || summary.DocumentImageRear.Format != utils.ImageFormatJPEG {
		t.Errorf("DocumentImageRear = %+v", summary.DocumentImageRear)
	}
}

func TestBuildIdentityAttributesCountryResolution(t *testing.T) {
	doc := &Document{}
	doc.Mf.Lds1.Dg1 = &DG1{Mrz: &mrz.MRZ{IssuingState: "DEU", Nationality: "FRA"}}

	summary := buildIdentityAttributes(doc)

	if summary.IssuingState == nil || summary.IssuingState.Alpha2 != "DE" || summary.IssuingState.Name != "Germany" {
		t.Errorf("IssuingState = %+v", summary.IssuingState)
	}
	if summary.Nationality == nil || summary.Nationality.Alpha2 != "FR" || summary.Nationality.Name != "France" {
		t.Errorf("Nationality = %+v", summary.Nationality)
	}
}

func TestSummaryIdentityAttributesPopulatedWhenTrusted(t *testing.T) {
	docEx := &DocumentEx{
		Session: Session{
			PassiveAuthResult: &PassiveAuthResult{Success: true, Sod: NewPassiveAuth(nil)},
		},
	}
	docEx.Document.Mf.Lds1.Dg1 = &DG1{Mrz: &mrz.MRZ{DocumentNumber: "D23145890"}}

	summary := docEx.Summary()

	if !summary.DataTrusted {
		t.Fatal("expected DataTrusted to be true")
	}
	if summary.IdentityAttributes == nil {
		t.Fatal("expected IdentityAttributes to be populated when DataTrusted is true")
	}
	if summary.IdentityAttributes.DocumentNumber != "D23145890" {
		t.Errorf("IdentityAttributes.DocumentNumber = %q", summary.IdentityAttributes.DocumentNumber)
	}
}

// IdentityAttributes still reflects the (unverified) DG data even when DataTrusted is
// false - callers may want to inspect it for manual review, but must check DataTrusted
// before treating it as authentic.
func TestSummaryIdentityAttributesStillPopulatedWhenNotTrusted(t *testing.T) {
	docEx := &DocumentEx{
		Session: Session{
			PassiveAuthResult: &PassiveAuthResult{Success: false},
		},
	}
	docEx.Document.Mf.Lds1.Dg1 = &DG1{Mrz: &mrz.MRZ{DocumentNumber: "D23145890"}}

	summary := docEx.Summary()

	if summary.DataTrusted {
		t.Fatal("expected DataTrusted to be false")
	}
	if summary.IdentityAttributes == nil {
		t.Fatal("expected IdentityAttributes to still be populated even when DataTrusted is false")
	}
	if summary.IdentityAttributes.DocumentNumber != "D23145890" {
		t.Errorf("IdentityAttributes.DocumentNumber = %q", summary.IdentityAttributes.DocumentNumber)
	}
}

func TestSummaryPreservesUnknownMRZExpiry(t *testing.T) {
	var doc DocumentEx
	doc.Document.Mf.Lds1.Dg1 = &DG1{Mrz: &mrz.MRZ{DateOfExpiry: "999999"}}
	attrs := doc.Summary().IdentityAttributes
	if attrs == nil {
		t.Fatal("summary missing identity attributes")
	}
	if attrs.DateOfExpiry != "999999" || attrs.DateOfExpiryMrzRaw != "999999" || attrs.Expired != nil {
		t.Errorf("expiry = %q, raw = %q, expired = %v; want 999999, 999999 and nil", attrs.DateOfExpiry, attrs.DateOfExpiryMrzRaw, attrs.Expired)
	}
}

func TestCalculateAgeAtBirthday(t *testing.T) {
	birth := time.Date(2000, time.June, 15, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		month     time.Month
		day, want int
	}{
		{time.May, 31, 17},
		{time.June, 14, 17},
		{time.June, 15, 18},
		{time.June, 16, 18},
		{time.July, 1, 18},
	} {
		now := time.Date(2018, tc.month, tc.day, 0, 0, 0, 0, time.UTC)
		if got := calculateAge(birth, now); got != tc.want {
			t.Errorf("age on %s = %d, want %d", now.Format(time.DateOnly), got, tc.want)
		}
	}
}
