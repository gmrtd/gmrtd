// Package reader drives a complete MRTD read over an NFC session: selecting the
// application, PACE or BAC access control, reading EF.COM, EF.SOD and the data groups,
// Chip and Active Authentication, and Passive Authentication against a CSCA
// certificate pool.
//
// Access control fails closed: ReadDocument returns an error, before any data group is
// read, if no secure messaging is established.
package reader

import (
	"bytes"
	"encoding/asn1"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"

	"github.com/gmrtd/gmrtd/activeauth"
	"github.com/gmrtd/gmrtd/bac"
	"github.com/gmrtd/gmrtd/chipauth"
	"github.com/gmrtd/gmrtd/cms"
	"github.com/gmrtd/gmrtd/document"
	"github.com/gmrtd/gmrtd/iso7816"
	"github.com/gmrtd/gmrtd/oid"
	"github.com/gmrtd/gmrtd/pace"
	"github.com/gmrtd/gmrtd/passiveauth"
	"github.com/gmrtd/gmrtd/password"
	"github.com/gmrtd/gmrtd/utils"
)

// TODO - refer to BSI doc.. s5.6 for different inspection flows
// https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TR03135/BSI-TR-03135-1-v2-5.pdf?__blob=publicationFile&v=3
//
// e.g. special rules for inferring AA?.... and also CA
//
//After BAC or PACE has been performed and the EF.SOD has been read, check if EF.DG14 is available. If EF.DG14
//is present and the parameters required for CA are included in this data group, CA is performed in version 1 in
//order to authenticate the chip. If EF.DG14 is available, but the parameters required for CA are not included, the
//information available in EF.DG14 can be evaluated as follows: If elliptic curves are used, AA MAY be performed
//by using the information available in EF.DG14 as domain parameters.
//28 Federal Office for Information Security
//Authentication of MRTDs
//If EF.DG14 is not available, check if EF.DG15 is available. If EF.DG15 is available, AA is performed. If EF.DG15 is
//not available, the authenticity of the chip cannot be verified, since neither AA nor CAv1 could be performed.
//If EF.DG14 and EF.DG15 are available, AA MAY be performed in addition to CAv1.
//After the authenticity check has been performed, existing and accessible data groups SHALL be read – at least
//EF.DG1 and EF.DG2. If fingerprints are stored in EF.DG3 and if they are protected with EAC according to [BSI
//TR-03110], they can be accessed only after TAv1 was performed successfully. For this purpose, the EF.CVCA
//file SHALL be read first in order to obtain the information required for performing TAv1.

// File identifiers of the MRTD elementary files (ICAO Doc 9303 Part 10).
//
// EF.CardAccess, EF.CardSecurity and EF.DIR are in the master file; EF.COM, EF.SOD and
// the data groups are in the eMRTD application. EF.CardSecurity and EF.SOD share the
// file identifier 0x011D because they are in different directories.
const (
	MRTDFileIdCardAccess   = uint16(0x011C)
	MRTDFileIdCardSecurity = uint16(0x011D)
	MRTDFileIdEFSOD        = uint16(0x011D)
	MRTDFileIdEFCOM        = uint16(0x011E)
	MRTDFileIdEFDIR        = uint16(0x2F00)

	MRTDFileIdDG1  = uint16(0x0101)
	MRTDFileIdDG2  = uint16(0x0102)
	MRTDFileIdDG7  = uint16(0x0107)
	MRTDFileIdDG11 = uint16(0x010B)
	MRTDFileIdDG12 = uint16(0x010C)
	MRTDFileIdDG13 = uint16(0x010D)
	MRTDFileIdDG14 = uint16(0x010E)
	MRTDFileIdDG15 = uint16(0x010F)
	MRTDFileIdDG16 = uint16(0x0110)
)

// MRTD_AID is the application identifier of the eMRTD (LDS1) application.
const MRTD_AID = "A0000002471001"

// Maps DG (1-16) to File Identifier
var dgToFileId = map[int]uint16{
	1:  MRTDFileIdDG1,
	2:  MRTDFileIdDG2,
	7:  MRTDFileIdDG7,
	11: MRTDFileIdDG11,
	12: MRTDFileIdDG12,
	13: MRTDFileIdDG13,
	14: MRTDFileIdDG14,
	15: MRTDFileIdDG15,
	16: MRTDFileIdDG16,
}

// Reader is not safe for concurrent use: it is a single-use, single-goroutine
// object for driving one document read. The mu mutex guards the mutable
// configuration fields below (set via SkipPace/SkipImages/
// AllowBacFallbackOnPaceError/RequireAuthenticDocument/AllowCompromisedKeys/WithAAChallenge)
// and serialises ReadDocument, so
// a Reader that is accidentally shared and called from multiple goroutines
// fails safe (calls queue up) rather than corrupting the Go heap - see
// mobile.Reader for the same concern one layer up, which is where callers are
// most likely to accidentally share an instance across threads.
type Reader struct {
	mu sync.Mutex

	status                      ReaderStatus
	nfc                         *iso7816.NfcSession
	cscaCertPool                cms.CertPool
	skipPace                    bool // skip PACE
	skipImages                  bool // skip image DGs (DG2, DG7)
	allowBacFallbackOnPaceError bool // permit BAC after a recorded PACE error
	requireAuthenticDocument    bool // fail ReadDocument unless the document is verifiably authentic
	allowCompromisedKeys        bool // accept documents signed with a key known to be compromised
	aaChallenge                 []byte
}

// NewReader returns a Reader that reads a document over nfc, reports progress to status,
// and performs Passive Authentication against cscaCertPool.
func NewReader(status ReaderStatus, nfc *iso7816.NfcSession, cscaCertPool cms.CertPool) *Reader {
	var reader Reader
	reader.status = status
	reader.nfc = nfc
	reader.cscaCertPool = cscaCertPool
	return &reader
}

// SkipPace configures the reader to use BAC even when the chip supports PACE. BAC needs an
// MRZ password, so with a CAN, ReadDocument fails with ErrNoSecureMessaging. PACE-CAM is
// skipped with the rest of PACE, so RequireAuthenticDocument then only counts AA and CA,
// where the document offers them: a document whose only chip authentication is PACE-CAM
// passes on Passive Authentication alone, and a clone of it is not detected.
func (reader *Reader) SkipPace() {
	reader.mu.Lock()
	defer reader.mu.Unlock()
	reader.skipPace = true
}

// SkipImages configures the reader not to read the image data groups (DG2 and DG7). Without
// it, the data is not trusted (DocumentSummary.DataTrusted) when EF.SOD lists one of them and
// the chip does not return it.
func (reader *Reader) SkipImages() {
	reader.mu.Lock()
	defer reader.mu.Unlock()
	reader.skipImages = true
}

// AllowBacFallbackOnPaceError configures the reader to continue to BAC when
// PACE is attempted and fails. The default is fail-closed: a PACE error stops
// ReadDocument before BAC. Session.PaceErr is still recorded either way. BAC
// itself always fails closed: if it fails, or cannot run because the password
// is not an MRZ (e.g. CAN), ReadDocument returns an error.
func (reader *Reader) AllowBacFallbackOnPaceError() {
	reader.mu.Lock()
	defer reader.mu.Unlock()
	reader.allowBacFallbackOnPaceError = true
}

// RequireAuthenticDocument configures ReadDocument to return an error wrapping
// ErrDocumentNotAuthentic when either:
//
//   - the data is not trusted (DocumentSummary.DataTrusted is false: Passive
//     Authentication or Document.Verify failed), or
//   - chip authentication (AA, CA or PACE-CAM) was attempted, or DG14 lists PACE-CAM
//     and SkipPace is not set, but none verifiably succeeded
//     (Session.VerifiedChipAuthStatus is CHIP_AUTH_STATUS_NONE).
//
// A failure of one method is tolerated when another succeeds, and a document that
// offers no chip authentication method passes when its data is trusted: AA, CA and
// PACE-CAM are optional in ICAO 9303.
//
// AA and CA are attempted when DG15 and DG14 offer them, and Passive Authentication
// covers both files, so a clone cannot hide them. PACE is chosen from EF.CardAccess,
// which is not signed, so a clone can leave PACE-CAM out of it, or leave the file out
// to get BAC; checking DG14 for PACE-CAM catches both. A document that lists PACE-CAM
// only in EF.CardAccess and EF.CardSecurity is not covered, since neither file is in
// EF.SOD and a clone can leave both out. SkipPace skips PACE-CAM with the rest of
// PACE, which leaves AA and CA.
//
// A method the document offers but gmrtd cannot perform (e.g. an unsupported AA
// signature algorithm) counts as failed, so such a genuine document is rejected.
//
// The default is off. The DocumentEx is still returned with the error.
func (reader *Reader) RequireAuthenticDocument() {
	reader.mu.Lock()
	defer reader.mu.Unlock()
	reader.requireAuthenticDocument = true
}

// AllowCompromisedKeys configures the reader to accept documents signed with a key that is
// known to be compromised (see package compromisedkeys). Anyone may have forged such a
// document, so by default Passive Authentication fails with
// passiveauth.ErrCertificateCompromised. The match is reported either way, in
// PassiveAuthSummary.CompromisedKeyCheck, which the caller should then act on.
func (reader *Reader) AllowCompromisedKeys() {
	reader.mu.Lock()
	defer reader.mu.Unlock()
	reader.allowCompromisedKeys = true
}

// WithAAChallenge sets a caller-supplied 8-byte RND.IFD challenge for Active
// Authentication. If not called, a random challenge is generated internally.
//
// Security-conscious callers should always supply their own challenge rather
// than relying on the internally generated random value. When the library
// generates the challenge it is ephemeral — if it is not captured and passed
// to the verifier, there is no way to confirm the AA response was generated
// for this specific session (relay-attack prevention). The recommended pattern:
//
//  1. Generate a cryptographically random 8-byte value.
//  2. Supply it here via WithAAChallenge before calling ReadDocument.
//  3. Pass the same value to verifier.Verifier.WithAAChallenge when verifying
//     the captured evidence; the verifier will hard-error on a nonce mismatch.
func (reader *Reader) WithAAChallenge(challenge []byte) (*Reader, error) {
	if len(challenge) != 8 {
		return nil, fmt.Errorf("[WithAAChallenge] challenge must be exactly 8 bytes, got %d", len(challenge))
	}
	reader.mu.Lock()
	defer reader.mu.Unlock()
	reader.aaChallenge = bytes.Clone(challenge)
	return reader, nil
}

// ReaderState is the state of one ReadDocument call: the card's ATR and ATS, the password
// used for access control, and the document being read.
type ReaderState struct {
	atr      []byte
	ats      []byte
	password *password.Password
	docEx    *document.DocumentEx
}

// NewReaderState returns the initial state for reading a document with the given ATR, ATS
// and password.
func NewReaderState(atr, ats []byte, password *password.Password) *ReaderState {
	var out ReaderState

	out.atr = bytes.Clone(atr)
	out.ats = bytes.Clone(ats)
	out.password = password
	out.docEx = new(document.DocumentEx)

	return &out
}

// ReadDocument reads the document using password for access control, then runs Chip and
// Active Authentication, Document.Verify and Passive Authentication. atr and ats are the
// card's answer to reset and answer to select, if available, and may be empty.
//
// Access control fails closed, before any LDS file is read: a PACE error (unless
// AllowBacFallbackOnPaceError is set), a BAC error, or no secure messaging at all (e.g. a CAN
// password with PACE skipped or unavailable, see ErrNoSecureMessaging) returns an error, and
// Session.PaceErr / Session.BacErr still record the cause.
//
// On error, docEx and apduLog are still returned, holding whatever was read before the
// failure, e.g. for diagnostics or to show why RequireAuthenticDocument rejected a document
// (ErrDocumentNotAuthentic). A document from a read that failed part way is incomplete and
// may not have been through Passive Authentication: never treat it as a successful read.
func (reader *Reader) ReadDocument(password *password.Password, atr, ats []byte) (docEx *document.DocumentEx, apduLog *iso7816.ApduLog, err error) {
	// Locked for the whole call: Reader is single-use/single-session, and this
	// also serialises accidental concurrent calls on a shared instance instead
	// of racing on skipPace/skipImages/aaChallenge and corrupting the heap.
	reader.mu.Lock()
	defer reader.mu.Unlock()

	defer func() {
		if e := recover(); e != nil {
			switch x := e.(type) {
			case string:
				err = errors.New(x)
			case error:
				err = x
			default:
				err = errors.New("unknown panic")
			}
		}
	}()

	var state *ReaderState = NewReaderState(atr, ats, password)

	err = runSteps(
		reader,
		state,
		recordAtrAts,
		selectMF,
		readEfCardAccess,
		performPace,
		selectMrtdApplication,
		performBac,
		readEfDir,
		readEfSod,
		readEfCom,
		readLDS1dgs,
		performChipAuthentication,
		verifyDocument,
		performPassiveAuthentication,
		checkAuthenticDocument,
	)
	if err != nil {
		return state.docEx, reader.nfc.ApduLog(), fmt.Errorf("[ReadDocument] runSteps error: %w", err)
	}

	reader.reportPhase(STATUS_PHASE_FINISHED)
	slog.Info("** ReadDocument FINISHED **", "VerifiedChipAuthStatus", state.docEx.Session.VerifiedChipAuthStatus())

	return state.docEx, reader.nfc.ApduLog(), nil
}

// ReaderStep is one step of a document read. ReadDocument runs its steps in order and stops
// at the first error.
type ReaderStep func(*Reader, *ReaderState) error

func runSteps(reader *Reader, state *ReaderState, steps ...ReaderStep) error {
	for _, step := range steps {
		if err := step(reader, state); err != nil {
			return fmt.Errorf("[runSteps] error: %w", err)
		}
	}
	return nil
}
func recordAtrAts(_ *Reader, state *ReaderState) (err error) {
	// record ATR/ATS
	// NB we don't really do much with these today, just recording

	var chipActivationRsp document.ChipActivationRsp

	chipActivationRsp.Atr = bytes.Clone(state.atr)
	chipActivationRsp.Ats = bytes.Clone(state.ats)

	state.docEx.Session.ChipActivationRsp = &chipActivationRsp

	slog.Debug("ATR/ATS",
		"ATR", utils.BytesToHex(state.docEx.Session.ChipActivationRsp.Atr),
		"ATS", utils.BytesToHex(state.docEx.Session.ChipActivationRsp.Ats),
	)

	return nil
}

func selectMF(reader *Reader, _ *ReaderState) (err error) {
	// NB spec recommends not to use, but iOS may pre-select the MRTD AID
	// NB selecting the MF is the first exchange with the chip, so this is where
	//    the read reports that it is connecting
	reader.reportPhase(STATUS_PHASE_CONNECTING)
	slog.Info("Selecting MF")
	if err = reader.nfc.SelectMF(); err != nil {
		// NB SelectMF is not essential to the read (see spec note above), and we've seen a
		// growing list of vendor/passport-specific error statuses here over time (e.g. NZ, CN,
		// AU, Ukraine) that each had to be tolerated individually to keep the read working.
		// Rather than extending that allow-list per-passport indefinitely, tolerate any error
		// here and continue - if the chip is genuinely unreachable, a later step will fail with
		// a clearer error anyway.
		slog.Warn("selectMF", "Tolerating error", err)
	}
	return nil
}

func selectMrtdApplication(reader *Reader, _ *ReaderState) (err error) {
	slog.Info("Selecting MRTD AID")
	_, err = reader.nfc.SelectAid(utils.HexToBytes(MRTD_AID))
	if err != nil {
		return fmt.Errorf("[selectMrtdApplication] Select MRTD AID error: %w", err)
	}
	return nil
}

// reads EF.SOD
func readEfSod(reader *Reader, state *ReaderState) (err error) {
	slog.Info("Read EF.SOD")
	reader.reportPhase(STATUS_PHASE_READING_SECURITY_OBJECT)
	sodData, err := reader.nfc.ReadFile(MRTDFileIdEFSOD)
	if err != nil {
		return fmt.Errorf("[readEfSod] ReadFile error: %w", err)
	}
	state.docEx.Document.Mf.Lds1.Sod, err = document.NewSOD(sodData)
	if err != nil {
		return fmt.Errorf("[readEfSod] NewSOD error: %w", err)
	}

	return nil
}

// reads EF.COM
func readEfCom(reader *Reader, state *ReaderState) (err error) {
	slog.Info("Read EF.COM")
	reader.reportPhase(STATUS_PHASE_READING_COMMON_DATA)
	efComData, err := reader.nfc.ReadFile(MRTDFileIdEFCOM)
	if err != nil {
		return fmt.Errorf("[readEfCom] ReadFile error: %w", err)
	}
	state.docEx.Document.Mf.Lds1.Com, err = document.NewCOM(efComData)
	if err != nil {
		return fmt.Errorf("[readEfCom] NewCOM error: %w", err)
	}

	return nil
}

// reads EF.DIR
func readEfDir(reader *Reader, state *ReaderState) (err error) {
	// TODO - ReadFile won't work correctly here, as the file may contain
	//        consecutive tag 61 entries, but ReadFile will only read the 1st!
	//        - not a big deal as this file is not used for any processing
	//		  - EF.DIR observed on NL passport
	slog.Info("Read EF.DIR")
	reader.reportPhase(STATUS_PHASE_READING_DIR)
	efDirData, err := reader.nfc.ReadFile(MRTDFileIdEFDIR)
	if err != nil {
		return fmt.Errorf("[readEfDir] Read EF.DIR error: %w", err)
	}
	state.docEx.Document.Mf.Dir, err = document.NewEFDIR(efDirData)
	if err != nil {
		return fmt.Errorf("[readEfDir] Parse EF.DIR error: %w", err)
	}

	return nil
}

// reads EF.CardAccess
func readEfCardAccess(reader *Reader, state *ReaderState) (err error) {
	slog.Info("Read EF.CardAccess")
	reader.reportPhase(STATUS_PHASE_READING_CARD_ACCESS)
	// may not be present (OR may be present but not have PACE info)
	cardAccessData, err := reader.nfc.ReadFile(MRTDFileIdCardAccess)
	if err != nil {
		return fmt.Errorf("[readEfCardAccess] Read Card.Access error: %w", err)
	}
	state.docEx.Document.Mf.CardAccess, err = document.NewCardAccess(cardAccessData)
	if err != nil {
		return fmt.Errorf("[readEfCardAccess] Parse Card.Access error: %w", err)
	}

	return nil
}

// reads the LDS1 data-groups (DGs) based on the DG hashes present in EF.SOD
func readLDS1dgs(reader *Reader, state *ReaderState) (err error) {
	if state.docEx.Document.Mf.Lds1.Sod == nil {
		return fmt.Errorf("[readLDS1dgs] SOD is missing")
	}

	dgHashes := state.docEx.Document.Mf.Lds1.Sod.LdsSecurityObject.DataGroupHashValues

	for _, dgHash := range dgHashes {
		fileId, fileIdOk := dgToFileId[dgHash.DataGroupNumber]
		if !fileIdOk {
			// ignore if cannot resolve to file-id
			slog.Info("Skipping DG", "DG", dgHash.DataGroupNumber)
			continue
		}

		if reader.skipImages && (dgHash.DataGroupNumber == 2 || dgHash.DataGroupNumber == 7) {
			slog.Info("Skipping image DG", "DG", dgHash.DataGroupNumber)
			continue
		}

		slog.Info("Reading DG", "DG", dgHash.DataGroupNumber)
		reader.reportDataGroup(dgHash.DataGroupNumber)

		var dgBytes []byte

		dgBytes, err = reader.nfc.ReadFile(uint16(fileId))
		if err != nil {
			return fmt.Errorf("[readLDS1dgs] ReadFile(fileId:%d) error: %w", fileId, err)
		}
		if dgBytes == nil {
			// left out of the document: verifyDocument marks it untrusted
			slog.Warn("DG listed in EF.SOD not found on the chip", "DG", dgHash.DataGroupNumber)
		}

		err = state.docEx.Document.NewDG(dgHash.DataGroupNumber, dgBytes)
		if err != nil {
			return fmt.Errorf("[readLDS1dgs] Parse DG(fileId:%d) error: %w", dgHash.DataGroupNumber, err)
		}
	}

	return nil
}

func performPace(reader *Reader, state *ReaderState) error {
	if reader.skipPace {
		return nil
	}
	reader.reportPhase(STATUS_PHASE_ACCESS_CONTROL_PACE)
	state.docEx.Session.PaceResult, state.docEx.Session.PaceCamResult, state.docEx.Session.PaceErr = pace.NewPace(reader.nfc, &state.docEx.Document, state.password).DoPACE()
	if state.docEx.Session.PaceErr == nil {
		return nil
	}
	// Default: fail closed so PACE-fail does not silently fall through to BAC.
	// Opt in via AllowBacFallbackOnPaceError for interoperability cases.
	if reader.allowBacFallbackOnPaceError {
		return nil
	}
	// Every PACE configuration the chip advertises is one this reader cannot perform. No PACE
	// command was sent, so nothing was rejected: continue with BAC, as when EF.CardAccess is
	// absent. Session.PaceErr still records why PACE was not used.
	if errors.Is(state.docEx.Session.PaceErr, pace.ErrPACEUnsupportedLocally) {
		return nil
	}
	return fmt.Errorf("[performPace] PACE failed: %w", state.docEx.Session.PaceErr)
}

func performBac(reader *Reader, state *ReaderState) error {
	// NB we only attempt BAC if we don't already have SecureMessaging (i.e. via PACE)
	if reader.nfc.SM() != nil {
		return nil
	}
	reader.reportPhase(STATUS_PHASE_ACCESS_CONTROL_BAC)
	state.docEx.Session.BacResult, state.docEx.Session.BacErr = bac.NewBAC(reader.nfc, &state.docEx.Document, state.password).DoBAC()
	if reader.nfc.SM() != nil {
		return nil
	}
	// fail closed: no secure messaging after access control, so the rest of the read would go to an
	// unauthenticated chip (NB Session.BacErr still records a BAC error)
	if state.docEx.Session.BacErr != nil {
		return fmt.Errorf("[performBac] BAC failed: %w", state.docEx.Session.BacErr)
	}
	// DoBAC skips any password that isn't MRZi (e.g. CAN), so with PACE skipped, unsupported locally or
	// failed under AllowBacFallbackOnPaceError there is no access control at all
	if state.docEx.Session.PaceErr != nil {
		return fmt.Errorf("[performBac] %w (PACE: %w)", ErrNoSecureMessaging, state.docEx.Session.PaceErr)
	}
	return fmt.Errorf("[performBac] %w (BAC requires an MRZ password)", ErrNoSecureMessaging)
}

func performChipAuthentication(reader *Reader, state *ReaderState) error {
	slog.Info("Chip Authentication (AA/CA)")

	// note: AA has the strongest backend verification level, so always execute if available (even if PACE-CAM has completed)
	{
		reader.reportPhase(STATUS_PHASE_ACTIVE_AUTHENTICATION)

		// attempt active-authentication (if supported)
		// NB errors are just recorded at this point
		aa := activeauth.NewActiveAuth(reader.nfc, &state.docEx.Document)
		if reader.aaChallenge != nil {
			var err error
			if aa, err = aa.WithChallenge(reader.aaChallenge); err != nil {
				return fmt.Errorf("[performChipAuthentication] WithChallenge error: %w", err)
			}
		}
		state.docEx.Session.ActiveAuthResult, state.docEx.Session.ActiveAuthErr = aa.DoActiveAuth()
	}

	// CA has a lower backend verification level, so only perform if ChipAuth not already completed (e.g. via AA or PACE-CAM)
	if !state.docEx.Session.ChipAuthProtocolCompleted() {
		reader.reportPhase(STATUS_PHASE_CHIP_AUTHENTICATION)

		// attempt chip-authentication (if supported)
		// NB errors are just recorded at this point
		state.docEx.Session.ChipAuthResult, state.docEx.Session.ChipAuthErr = chipauth.NewChipAuth(reader.nfc, &state.docEx.Document).DoChipAuth()
	}

	return nil
}

func performPassiveAuthentication(reader *Reader, state *ReaderState) error {
	// perform passive authentication
	// NB errors are just recorded at this point
	reader.reportPhase(STATUS_PHASE_PASSIVE_AUTHENTICATION)
	state.docEx.Session.PassiveAuthResult, state.docEx.Session.PassiveAuthErr = passiveauth.PassiveAuthWithConfig(
		&state.docEx.Document, reader.cscaCertPool, passiveauth.Config{AllowCompromisedKeys: reader.allowCompromisedKeys})
	return nil
}

func verifyDocument(reader *Reader, state *ReaderState) error {
	// NB errors are just recorded at this point - see Session.DocumentVerifyErr / DocumentSummary.DataTrusted
	reader.reportPhase(STATUS_PHASE_VERIFYING_DOCUMENT)
	err := state.docEx.Document.Verify()
	if err == nil {
		err = reader.verifyImagesRead(&state.docEx.Document)
	}
	state.docEx.Session.DocumentVerifyErr = err
	if state.docEx.Session.DocumentVerifyErr != nil {
		slog.Error("Document.Verify", "error", state.docEx.Session.DocumentVerifyErr)
	}
	return nil
}

// verifyImagesRead checks that the read returned the images EF.SOD lists, unless SkipImages is
// set. Document.Verify does not require DG2 and DG7, since a read may skip them, so without this
// a chip could withhold the holder's face image by answering that DG2 does not exist.
func (reader *Reader) verifyImagesRead(doc *document.Document) error {
	lds := &doc.Mf.Lds1
	if reader.skipImages || lds.Sod == nil {
		return nil
	}
	if lds.Dg2 == nil && lds.Sod.HasDgHash(2) {
		return fmt.Errorf("[verifyImagesRead] DG2 listed in EF.SOD but not returned by the chip")
	}
	if lds.Dg7 == nil && lds.Sod.HasDgHash(7) {
		return fmt.Errorf("[verifyImagesRead] DG7 listed in EF.SOD but not returned by the chip")
	}
	return nil
}

// ErrNoSecureMessaging is returned (wrapped) by ReadDocument when access control ends without
// secure messaging and no BAC error to report: BAC only runs with an MRZ password, so a CAN read
// with PACE skipped, unsupported locally or failed under AllowBacFallbackOnPaceError stops here
// instead of reading the chip in plain. When PACE was attempted, the PACE error is wrapped too.
var ErrNoSecureMessaging = errors.New("no secure messaging established after access control")

// ErrDocumentNotAuthentic is returned (wrapped) by ReadDocument when
// RequireAuthenticDocument is set and the document is not verifiably authentic.
var ErrDocumentNotAuthentic = errors.New("document is not authentic")

func checkAuthenticDocument(reader *Reader, state *ReaderState) error {
	if !reader.requireAuthenticDocument {
		return nil
	}

	session := &state.docEx.Session

	if !state.docEx.Summary().DataTrusted {
		return fmt.Errorf("[checkAuthenticDocument] %w: data not trusted: %w", ErrDocumentNotAuthentic,
			errOrDefault(errors.Join(session.DocumentVerifyErr, session.PassiveAuthErr), "passive authentication unsuccessful"))
	}

	if session.VerifiedChipAuthStatus() != document.CHIP_AUTH_STATUS_NONE {
		return nil
	}

	if chipAuthAttempted(session) {
		return fmt.Errorf("[checkAuthenticDocument] %w: chip authentication attempted but not verified: %w", ErrDocumentNotAuthentic,
			errOrDefault(errors.Join(session.ActiveAuthErr, session.ChipAuthErr, paceCamErr(session)), "no chip authentication method verified"))
	}

	// SkipPace is the caller's own choice, not a downgrade, and it skips PACE-CAM with the rest of PACE.
	if !reader.skipPace && dg14ListsPaceCam(state.docEx.Document.Mf.Lds1.Dg14) {
		return fmt.Errorf("[checkAuthenticDocument] %w: DG14 lists PACE-CAM, but the read did not perform it: %w", ErrDocumentNotAuthentic,
			paceCamSkipCause(session))
	}

	return nil
}

// dg14ListsPaceCam reports whether DG14 lists a PACE-CAM configuration, including one gmrtd
// cannot perform, which counts as failed. PACE is chosen from EF.CardAccess, which is not
// signed, and Document.Verify only checks that DG14 contains what EF.CardAccess lists, so a
// clone can hide PACE-CAM from the read but not from DG14.
func dg14ListsPaceCam(dg14 *document.DG14) bool {
	if dg14 == nil || dg14.SecInfos == nil {
		return false
	}
	return slices.ContainsFunc(dg14.SecInfos.PaceInfos, func(info document.PaceInfo) bool {
		return oid.OidHasPrefix(info.Protocol, oid.OidPaceEcdhCam)
	})
}

// paceCamSkipCause says why a read whose DG14 lists PACE-CAM did not perform it, so that a
// genuine document gmrtd could not run PACE-CAM on can be told from a clone hiding it. A
// PACE-CAM that was tried and failed is reported as an attempt instead (see paceCamErr).
func paceCamSkipCause(session *document.Session) error {
	switch {
	case session.PaceErr != nil:
		return session.PaceErr
	case session.PaceResult != nil:
		return fmt.Errorf("PACE used %s", oid.OidDesc(session.PaceResult.Oid))
	default:
		// DoPACE returns neither a result nor an error only when EF.CardAccess is absent.
		return errors.New("EF.CardAccess not found")
	}
}

// chipAuthAttempted reports whether AA, CA or PACE-CAM was attempted; each records neither a
// result nor an error when the document does not offer it.
func chipAuthAttempted(session *document.Session) bool {
	return session.ActiveAuthResult != nil || session.ActiveAuthErr != nil ||
		session.ChipAuthResult != nil || session.ChipAuthErr != nil ||
		session.PaceCamResult != nil || paceCamErr(session) != nil
}

// paceCamErr returns the PACE error when a PACE-CAM configuration was selected (only reachable
// under AllowBacFallbackOnPaceError). PaceResult.Oid is only set once a configuration has been
// selected, so ErrPACEUnsupportedLocally, where no PACE command was sent, is not an attempt.
func paceCamErr(session *document.Session) error {
	if session.PaceErr == nil || session.PaceResult == nil || !isPaceCamOid(session.PaceResult.Oid) {
		return nil
	}
	return session.PaceErr
}

func isPaceCamOid(o asn1.ObjectIdentifier) bool {
	return o.Equal(oid.OidPaceEcdhCamAesCbcCmac128) ||
		o.Equal(oid.OidPaceEcdhCamAesCbcCmac192) ||
		o.Equal(oid.OidPaceEcdhCamAesCbcCmac256)
}

func errOrDefault(err error, msg string) error {
	if err != nil {
		return err
	}
	return errors.New(msg)
}
