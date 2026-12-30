// Package mobile is gmrtd's API for iOS and Android apps, bound with gomobile: reading a
// document through a Transceiver the app provides, verifying a serialised document
// offline, and getting the results as JSON or CBOR.
package mobile

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sync"

	"github.com/gmrtd/gmrtd/cms"
	"github.com/gmrtd/gmrtd/document"
	"github.com/gmrtd/gmrtd/internal/version"
	"github.com/gmrtd/gmrtd/iso7816"
	"github.com/gmrtd/gmrtd/oid"
	"github.com/gmrtd/gmrtd/passiveauth"
	"github.com/gmrtd/gmrtd/password"
	"github.com/gmrtd/gmrtd/reader"
	"github.com/gmrtd/gmrtd/verifier"
)

var (
	cscaOnce     sync.Once
	cscaCertPool cms.CertPool
	cscaInitErr  error
)

// PreloadCscaCertPool loads the bundled CSCA master list, which is otherwise loaded on the
// first read or verification. Call it early, e.g. at app launch and off the main thread,
// to avoid that delay. It returns the load error, if any; later calls return the same
// result.
func PreloadCscaCertPool() error {
	cscaOnce.Do(func() {
		cscaCertPool, cscaInitErr = cms.DefaultMasterList()
	})
	return cscaInitErr
}

func getCscaCertPool() (cms.CertPool, error) {
	if err := PreloadCscaCertPool(); err != nil {
		return nil, err
	}
	return cscaCertPool, nil
}

// bind doesn't like referencing iso7816.Transceiver
// so we redefine the interface here
type Transceiver interface {
	Transceive(cla, ins, p1, p2 int, data []byte, le int, encodedData []byte) []byte
}

// NB notes for maintainers of this package, deliberately kept out of the doc
// comment below so that gobind does not copy them into the generated Java and
// Objective-C that host application developers read:
//   - bind doesn't like referencing reader.ReaderStatus, so the interface is
//     redefined here rather than reused.
//   - the phase crosses the binding as a plain int rather than as
//     reader.StatusPhase: gomobile only binds named types whose underlying type is
//     an interface or a struct pointer, so a Go named integer type - and any
//     constant declared with one - is silently dropped from the generated code.

// ReaderStatus receives progress updates while a document is being read.
// The phase is one of the STATUS_PHASE_* constants below and dataGroup is the
// LDS1 data-group number (1..16), which is only set for
// STATUS_PHASE_READING_DATA_GROUP and 0 for every other phase. A callback may
// call LastReadError and RejectedDocument to inspect the last completed read.
type ReaderStatus interface {
	Status(phase, dataGroup int)
}

// Phases of a document read, as passed to ReaderStatus.Status.
// Each is defined as the corresponding reader.STATUS_PHASE_* value, so the two
// lists cannot drift apart; see reader/status.go for what each phase means, and
// TestStatusPhaseValues in mobile_test.go for the check that pins the numbers,
// which are part of this package's contract with a host application.
const (
	STATUS_PHASE_CONNECTING              int = reader.STATUS_PHASE_CONNECTING
	STATUS_PHASE_READING_CARD_ACCESS     int = reader.STATUS_PHASE_READING_CARD_ACCESS
	STATUS_PHASE_ACCESS_CONTROL_PACE     int = reader.STATUS_PHASE_ACCESS_CONTROL_PACE
	STATUS_PHASE_ACCESS_CONTROL_BAC      int = reader.STATUS_PHASE_ACCESS_CONTROL_BAC
	STATUS_PHASE_READING_DIR             int = reader.STATUS_PHASE_READING_DIR
	STATUS_PHASE_READING_SECURITY_OBJECT int = reader.STATUS_PHASE_READING_SECURITY_OBJECT
	STATUS_PHASE_READING_COMMON_DATA     int = reader.STATUS_PHASE_READING_COMMON_DATA
	STATUS_PHASE_READING_DATA_GROUP      int = reader.STATUS_PHASE_READING_DATA_GROUP
	STATUS_PHASE_ACTIVE_AUTHENTICATION   int = reader.STATUS_PHASE_ACTIVE_AUTHENTICATION
	STATUS_PHASE_CHIP_AUTHENTICATION     int = reader.STATUS_PHASE_CHIP_AUTHENTICATION
	STATUS_PHASE_VERIFYING_DOCUMENT      int = reader.STATUS_PHASE_VERIFYING_DOCUMENT
	STATUS_PHASE_PASSIVE_AUTHENTICATION  int = reader.STATUS_PHASE_PASSIVE_AUTHENTICATION
	STATUS_PHASE_FINISHED                int = reader.STATUS_PHASE_FINISHED
)

// readerStatusAdapter passes the engine's typed status to the bound ReaderStatus
// as the two ints the binding can carry.
type readerStatusAdapter struct {
	status ReaderStatus
}

var _ reader.ReaderStatus = (*readerStatusAdapter)(nil)

// NB the nil check is here as well as in the engine: the engine always has a
// non-nil ReaderStatus on this path (this adapter), so a host that passed null to
// NewReader would otherwise panic inside the adapter instead.
func (adapter *readerStatusAdapter) Status(status reader.Status) {
	if adapter.status == nil {
		return
	}

	adapter.status.Status(int(status.Phase), status.DataGroup)
}

// MrtdPassword is the credential used for access control: a full MRZ, the MRZ fields BAC
// and PACE use (MRZi), or a CAN.
type MrtdPassword struct {
	password *password.Password
}

// Version returns the gmrtd library version.
func Version() string {
	return version.Version
}

// NewPasswordMrz returns a password from a full MRZ, or an error if it can't be parsed.
func NewPasswordMrz(mrz string) (*MrtdPassword, error) {
	var err error
	var pass *password.Password

	pass, err = password.NewPasswordMrz(mrz)
	if err != nil {
		return nil, err
	}

	return &MrtdPassword{password: pass}, nil
}

// NewPasswordMrzi returns a password from the MRZ fields access control uses: the document
// number, the date of birth and the date of expiry (YYMMDD).
func NewPasswordMrzi(documentNo, dateOfBirth, dateOfExpiry string) (*MrtdPassword, error) {
	var err error
	var pass *password.Password

	pass, err = password.NewPasswordMrzi(documentNo, dateOfBirth, dateOfExpiry)
	if err != nil {
		return nil, err
	}

	return &MrtdPassword{password: pass}, nil
}

// NewPasswordCan returns a password from the Card Access Number printed on the document.
// A CAN can only be used with PACE. The error is always nil.
func NewPasswordCan(can string) (*MrtdPassword, error) {
	return &MrtdPassword{password: password.NewPasswordCan(can)}, nil
}

// Reader drives one document read. Create a Reader per read and configure it
// before calling ReadDocument. Reads and configuration changes are serialized,
// so a Reader that a host app accidentally shares across threads (e.g. gomobile
// bindings called from several Swift or Kotlin dispatch queues) fails safe, with
// calls queueing up, rather than racing on its fields and corrupting the Go heap.
type Reader struct {
	mu sync.Mutex

	status                      ReaderStatus
	transceiver                 Transceiver
	maxRead                     int
	skipPace                    bool
	skipImages                  bool
	allowBacFallbackOnPaceError bool
	requireAuthenticDocument    bool
	allowCompromisedKeys        bool
	aaChallenge                 []byte

	// Keep completed results accessible while ReadDocument holds mu during callbacks.
	resultMu         sync.Mutex
	rejectedDocument *Document
	lastReadError    int
}

// Kinds of ReadDocument failure, as returned by Reader.LastReadError. gomobile
// bindings only carry an error's message, so this is how a host app can tell the
// cases apart (e.g. to ask for the MRZ again, or to suggest scanning the MRZ
// instead of entering the CAN) without matching on error text. The numbers are
// part of this package's contract with a host application.
const (
	// READ_ERROR_NONE: the last read succeeded, or no read has been made.
	READ_ERROR_NONE int = 0
	// READ_ERROR_OTHER: a failure not covered below (e.g. a lost connection or
	// an unreadable file).
	READ_ERROR_OTHER int = 1
	// READ_ERROR_ACCESS_CONTROL_FAILED: PACE or BAC was attempted and failed,
	// most often because the MRZ or CAN does not match the document.
	READ_ERROR_ACCESS_CONTROL_FAILED int = 2
	// READ_ERROR_NO_SECURE_MESSAGING: access control could not run with this
	// password, e.g. a CAN with PACE skipped or unavailable (BAC requires the
	// MRZ). The read stopped before any data was read.
	READ_ERROR_NO_SECURE_MESSAGING int = 3
	// READ_ERROR_DOCUMENT_NOT_AUTHENTIC: RequireAuthenticDocument rejected the
	// document; see RejectedDocument.
	READ_ERROR_DOCUMENT_NOT_AUTHENTIC int = 4
)

// Document is the result of Reader.ReadDocument or Verifier.Verify: the document and its
// session (access control and authentication results), plus, for a read, the APDU log.
type Document struct {
	documentEx *document.DocumentEx
	apduLog    *iso7816.ApduLog
}

// NewReader returns a Reader that exchanges APDUs through transceiver and reports progress
// to status, which may be nil.
func NewReader(status ReaderStatus, transceiver Transceiver) *Reader {
	var out Reader
	out.status = status
	out.transceiver = transceiver
	return &out
}

// sets the APDU Max LE (1..65536) (0 to disable override)
func (r *Reader) SetApduMaxLe(maxRead int) error {
	if maxRead < 0 || maxRead > 65536 {
		return fmt.Errorf("[SetApduMaxLe] maxRead must be 0 or between 1 and 65536")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.maxRead = maxRead
	return nil
}

// SkipPace configures the reader to use BAC even when the chip supports PACE, so it
// needs an MRZ password. PACE-CAM is skipped too, so RequireAuthenticDocument then
// only counts AA and CA; see reader.Reader.SkipPace.
func (r *Reader) SkipPace() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.skipPace = true
}

// SkipImages configures the reader to skip image data groups (DG2, DG7)
func (r *Reader) SkipImages() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.skipImages = true
}

// AllowBacFallbackOnPaceError configures the reader to continue to BAC when
// PACE is attempted and fails. The default is fail-closed. BAC itself always
// fails closed: if it fails, or cannot run because the password is a CAN,
// ReadDocument returns an error.
func (r *Reader) AllowBacFallbackOnPaceError() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.allowBacFallbackOnPaceError = true
}

// RequireAuthenticDocument configures ReadDocument to return an error when the
// data is not trusted (Passive Authentication or Document.Verify failed), or when
// chip authentication (AA, CA or PACE-CAM) was attempted, or DG14 lists PACE-CAM
// and PACE was not skipped, but none verifiably succeeded. One method failing is
// tolerated when another succeeds, and a document offering no chip authentication
// passes when its data is trusted. A method gmrtd cannot perform counts as failed.
// The default is off; see reader.Reader.RequireAuthenticDocument.
//
// The Document is still returned with the error, but gomobile bindings drop a
// result returned alongside an error, so iOS/Android callers should use
// RejectedDocument to get it.
func (r *Reader) RequireAuthenticDocument() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.requireAuthenticDocument = true
}

// AllowCompromisedKeys configures the reader to accept documents signed with a key
// that is known to be compromised. Anyone may have forged such a document, so by
// default Passive Authentication fails. Either way, SummaryJson reports the match
// under passiveAuth.compromisedKeyCheck, where status is COMPROMISED, so a host app
// can offer another form of verification: the holder may have a genuine document.
func (r *Reader) AllowCompromisedKeys() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.allowCompromisedKeys = true
}

// RejectedDocument returns the Document from the most recent completed ReadDocument when
// RequireAuthenticDocument rejected it, so a host app can show why (e.g. the
// trust chain in SummaryJson). It is nil after any other outcome, including a
// read that failed part way through: such a Document is incomplete, so isn't
// exposed here.
//
// The Document is NOT verifiably authentic: present it only as a rejected
// document, never as an accepted one.
func (r *Reader) RejectedDocument() *Document {
	r.resultMu.Lock()
	defer r.resultMu.Unlock()
	return r.rejectedDocument
}

// LastReadError returns the kind of failure of the most recent completed ReadDocument, as
// one of the READ_ERROR_* constants (READ_ERROR_NONE after a successful read).
func (r *Reader) LastReadError() int {
	r.resultMu.Lock()
	defer r.resultMu.Unlock()
	return r.lastReadError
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
//  3. Pass the same value to Verifier.WithAAChallenge when verifying the
//     captured evidence; the verifier will hard-error on a nonce mismatch.
//
// For a verifier that does not trust this app (e.g. a server), a challenge it
// issued is what makes AA count: CA/PACE-CAM evidence from this read does not
// prove chip presence to it (see Verifier).
func (r *Reader) WithAAChallenge(challenge []byte) (*Reader, error) {
	if len(challenge) != 8 {
		return nil, fmt.Errorf("[WithAAChallenge] challenge must be exactly 8 bytes, got %d", len(challenge))
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.aaChallenge = bytes.Clone(challenge)
	return r, nil
}

// ReadDocument reads and verifies the document, using password for access control. atr and
// ats are the card's answer to reset and answer to select, if the platform provides them,
// and may be empty. After a failure, LastReadError classifies the cause and, when
// RequireAuthenticDocument rejected the document, RejectedDocument returns it.
func (r *Reader) ReadDocument(password *MrtdPassword, atr, ats []byte) (doc *Document, err error) {
	// Locked for the whole call: see the Reader docstring above.
	r.mu.Lock()
	defer r.mu.Unlock()

	// Publish both fields after recovery, before another read can start.
	defer func() {
		kind := readErrorKind(doc, err)
		rejected := rejectedDocument(doc, err)
		r.resultMu.Lock()
		r.lastReadError = kind
		r.rejectedDocument = rejected
		r.resultMu.Unlock()
	}()

	// Recover at the public API boundary so an unexpected panic does not
	// propagate through callers such as gomobile. Do not log here; leave
	// logging decisions to the application.
	defer func() {
		if recovered := recover(); recovered != nil {
			doc = nil

			switch v := recovered.(type) {
			case error:
				err = fmt.Errorf("[ReadDocument] panic: %w", v)
			default:
				err = fmt.Errorf("[ReadDocument] panic: %v", v)
			}
		}
	}()

	doc = &Document{}

	nfc := iso7816.NewNfcSession(r.transceiver)

	if r.maxRead > 0 {
		nfc.SetMaxLe(r.maxRead)
	}

	certPool, err := getCscaCertPool()
	if err != nil {
		return nil, fmt.Errorf("[ReadDocument] getCscaCertPool error: %w", err)
	}

	gmrtdReader, err := r.newGmrtdReader(nfc, certPool)
	if err != nil {
		return nil, fmt.Errorf("[ReadDocument] %w", err)
	}

	doc.documentEx, doc.apduLog, err = gmrtdReader.ReadDocument(
		password.password,
		atr,
		ats,
	)
	return doc, err
}

func rejectedDocument(doc *Document, err error) *Document {
	if errors.Is(err, reader.ErrDocumentNotAuthentic) {
		return doc
	}
	return nil
}

// readErrorKind classifies a ReadDocument error. ErrNoSecureMessaging is checked
// before the access-control errors because it can wrap a PACE error that only
// explains why PACE was not usable.
func readErrorKind(doc *Document, err error) int {
	switch {
	case err == nil:
		return READ_ERROR_NONE
	case errors.Is(err, reader.ErrDocumentNotAuthentic):
		return READ_ERROR_DOCUMENT_NOT_AUTHENTIC
	case errors.Is(err, reader.ErrNoSecureMessaging):
		return READ_ERROR_NO_SECURE_MESSAGING
	case accessControlFailed(doc, err):
		return READ_ERROR_ACCESS_CONTROL_FAILED
	}
	return READ_ERROR_OTHER
}

func accessControlFailed(doc *Document, err error) bool {
	if doc == nil || doc.documentEx == nil {
		return false
	}
	session := &doc.documentEx.Session
	return (session.PaceErr != nil && errors.Is(err, session.PaceErr)) ||
		(session.BacErr != nil && errors.Is(err, session.BacErr))
}

// newGmrtdReader builds the underlying reader with this Reader's options applied.
func (r *Reader) newGmrtdReader(nfc *iso7816.NfcSession, certPool cms.CertPool) (*reader.Reader, error) {
	gmrtdReader := reader.NewReader(
		&readerStatusAdapter{status: r.status},
		nfc,
		certPool,
	)

	if r.skipPace {
		gmrtdReader.SkipPace()
	}

	if r.skipImages {
		gmrtdReader.SkipImages()
	}

	if r.allowBacFallbackOnPaceError {
		gmrtdReader.AllowBacFallbackOnPaceError()
	}

	if r.requireAuthenticDocument {
		gmrtdReader.RequireAuthenticDocument()
	}

	if r.allowCompromisedKeys {
		gmrtdReader.AllowCompromisedKeys()
	}

	if r.aaChallenge == nil {
		return gmrtdReader, nil
	}

	gmrtdReader, err := gmrtdReader.WithAAChallenge(r.aaChallenge)
	if err != nil {
		return nil, fmt.Errorf("WithAAChallenge error: %w", err)
	}
	return gmrtdReader, nil
}

// CountryName returns the country name for an MRZ alpha-3 country code.
// Handles ICAO 9303 quirks such as Germany's special code "D" (mapped to "DEU").
func CountryName(mrzAlpha3 string) (string, error) {
	info, err := document.ResolveCountry(mrzAlpha3)
	if err != nil {
		return "", fmt.Errorf("[CountryName] %w", err)
	}

	return info.Name, nil
}

// OidDesc returns the description associated with an OID string (e.g. "0.4.0.127.0.7").
// Returns an empty string if the OID is unknown.
func OidDesc(oidStr string) string {
	return oid.OidDescStr(oidStr)
}

// Verifier is not safe for concurrent use: it is a single-use,
// single-goroutine object for verifying one piece of evidence. mu guards
// aaChallenge/trustedSource (set via WithAAChallenge/WithTrustedSource) and
// serialises Verify - see the Reader docstring above for why this matters for
// gomobile-bound callers.
//
// By default the evidence source is treated as untrusted, so the summary's
// chipAuthenticity only reports AA bound to a WithAAChallenge challenge; see
// verifier.Verifier for why CA/PACE-CAM evidence cannot prove chip presence
// offline.
type Verifier struct {
	mu sync.Mutex

	aaChallenge          []byte
	trustedSource        bool
	allowCompromisedKeys bool
}

// NewVerifier returns a Verifier that verifies against the bundled CSCA master list.
func NewVerifier() *Verifier {
	return &Verifier{}
}

// WithAAChallenge sets a caller-supplied 8-byte challenge to bind against the
// AA evidence nonce during verification. Issue a random challenge for each read
// and accept it only once: AA evidence for a known or reused challenge can be
// replayed from an earlier read. When set and AA evidence is present, Verify
// returns a hard error if the evidence nonce does not match the supplied
// challenge, or if the AA signature itself fails to verify. See
// Reader.WithAAChallenge for the corresponding read-side method.
//
// Unless WithTrustedSource is set, AA bound to this challenge is the only
// replayed evidence counted towards chipAuthenticity: CA/PACE-CAM evidence
// can be produced without the chip by whoever captured it.
func (v *Verifier) WithAAChallenge(challenge []byte) (*Verifier, error) {
	if len(challenge) != 8 {
		return nil, fmt.Errorf("[WithAAChallenge] challenge must be exactly 8 bytes, got %d", len(challenge))
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.aaChallenge = bytes.Clone(challenge)
	return v, nil
}

// Verify verifies a document serialised with Document.DocumentExCbor: it replays the
// captured chip authentication evidence and performs Passive Authentication. See
// WithAAChallenge and WithTrustedSource for which evidence counts towards chip
// authenticity. A panic while verifying data is returned as an error, with no
// document (see verifier.Verifier.Verify).
func (v *Verifier) Verify(data []byte) (doc *Document, err error) {
	// Locked for the whole call: see the Verifier docstring above.
	v.mu.Lock()
	defer v.mu.Unlock()

	certPool, err := getCscaCertPool()
	if err != nil {
		return nil, fmt.Errorf("[Verify] getCscaCertPool error: %w", err)
	}

	gmrtdVerifier, err := v.newGmrtdVerifier(certPool)
	if err != nil {
		return nil, fmt.Errorf("[Verify] %w", err)
	}

	docEx, err := gmrtdVerifier.Verify(data)
	if err != nil {
		return nil, fmt.Errorf("[Verify] verifier error: %w", err)
	}

	return &Document{documentEx: docEx}, nil
}

// newGmrtdVerifier builds the underlying verifier with this Verifier's options applied.
func (v *Verifier) newGmrtdVerifier(certPool cms.CertPool) (*verifier.Verifier, error) {
	gmrtdVerifier := verifier.NewVerifier(certPool)

	if v.trustedSource {
		gmrtdVerifier.WithTrustedSource()
	}

	if v.allowCompromisedKeys {
		gmrtdVerifier.WithCompromisedKeysAllowed()
	}

	if v.aaChallenge != nil {
		if _, err := gmrtdVerifier.WithAAChallenge(v.aaChallenge); err != nil {
			return nil, fmt.Errorf("WithAAChallenge error: %w", err)
		}
	}
	return gmrtdVerifier, nil
}

// WithTrustedSource declares that the evidence was captured by a trusted reader
// (e.g. the caller's own kiosk, or an app whose integrity it has attested), so
// replayed CA, PACE-CAM and AA evidence counts towards chipAuthenticity even
// without an AA challenge. The evidence can't show where it came from or that it
// wasn't changed on the way, so the file itself must be authenticated, for
// example signed by the reader. See verifier.Verifier.WithTrustedSource.
func (v *Verifier) WithTrustedSource() *Verifier {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.trustedSource = true
	return v
}

// WithCompromisedKeysAllowed configures the verifier to accept documents signed with
// a key that is known to be compromised. See Reader.AllowCompromisedKeys.
func (v *Verifier) WithCompromisedKeysAllowed() *Verifier {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.allowCompromisedKeys = true
	return v
}

// NewSampleDocument returns a Document populated with static ICAO 9303
// test-vector data, for use in UI development/testing without needing an
// actual chip read. No ChipAuthResult is populated (evidence intentionally
// left blank). Passive Authentication IS run against the data (matching what
// Reader.ReadDocument/Verifier.Verify do), but since the data groups are
// sourced from different worked examples (see document.SampleDocument), it
// is expected to fail - Session.PassiveAuthResult.Success will be false and
// Session.PassiveAuthErr will be set, giving callers a realistic example of
// a failed-verification result.
func NewSampleDocument() (*Document, error) {
	sampleDoc, err := document.SampleDocument()
	if err != nil {
		return nil, fmt.Errorf("[NewSampleDocument] error: %w", err)
	}

	certPool, err := getCscaCertPool()
	if err != nil {
		return nil, fmt.Errorf("[NewSampleDocument] getCscaCertPool error: %w", err)
	}

	documentEx := &document.DocumentEx{Document: *sampleDoc}

	documentEx.Session.PassiveAuthResult, documentEx.Session.PassiveAuthErr = passiveauth.PassiveAuth(sampleDoc, certPool)

	return &Document{documentEx: documentEx}, nil
}

// DocumentExJson returns the document and its session as JSON.
func (doc *Document) DocumentExJson() (jsonData []byte, err error) {
	if doc.documentEx == nil {
		return nil, fmt.Errorf("[DocumentJson] No document available")
	}

	jsonData, err = json.Marshal(doc.documentEx)

	return jsonData, err
}

// SummaryJson returns the document's current DocumentSummary (see
// document.DocumentEx.Summary) as JSON. It is computed fresh on every call from the
// document/session state, rather than being carried in DocumentExJson's output.
func (doc *Document) SummaryJson() (jsonData []byte, err error) {
	if doc.documentEx == nil {
		return nil, fmt.Errorf("[SummaryJson] No document available")
	}

	jsonData, err = json.Marshal(doc.documentEx.Summary())

	return jsonData, err
}

// DocumentExCbor returns the document and its session as CBOR, the format Verifier.Verify
// accepts.
func (doc *Document) DocumentExCbor() (cborData []byte, err error) {
	if doc.documentEx == nil {
		return nil, fmt.Errorf("[DocumentExCbor] No document available")
	}

	return doc.documentEx.ToCbor()
}

// ApduLogJson returns the APDU trace captured during Reader.ReadDocument, as JSON.
// Not populated by Verifier.Verify, which never talks to a chip - an empty log is
// returned in that case rather than an error.
func (doc *Document) ApduLogJson() (jsonData []byte, err error) {
	apduLog := doc.apduLog
	if apduLog == nil {
		apduLog = iso7816.NewApduLog()
	}

	return json.Marshal(apduLog)
}
