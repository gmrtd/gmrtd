package iso7816

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"

	"github.com/gmrtd/gmrtd/tlv"
	"github.com/gmrtd/gmrtd/utils"
)

// Instruction (INS) bytes of the ISO/IEC 7816-4 commands used by NfcSession.
const (
	INS_MANAGE_SE             = byte(0x22)
	INS_EXTERNAL_AUTHENTICATE = byte(0x82)
	INS_GET_CHALLENGE         = byte(0x84)
	INS_GENERAL_AUTHENTICATE  = byte(0x86)
	INS_INTERNAL_AUTHENTICATE = byte(0x88)
	INS_SELECT                = byte(0xA4)
	INS_READ_BINARY           = byte(0xB0)
	INS_READ_BINARY_ODD       = byte(0xB1)
)

// default to 65,535 maximum file (TLV) size
// - as we always read the first 4 bytes (so max 2 byte length)
const READ_FILE_MAX_TLV_LENGTH = tlv.TlvLength(65535)

// default to 1,000 chunks when reading a file
// - some older passports support <100 byte reads
const READ_FILE_MAX_CHUNKS = 1000

// stepped fallback Le values tried (in order) when the first block read fails
// - skips any value >= the current maxReadAmount, so only strictly smaller sizes are retried
var readFileMaxReadFallbacks = []int{256, 192, 128}

// short (non-extended) Le, encoded on the wire as '00', used when a chip rejects an
// extended-length Le on an authentication command (see doAuthAPDU)
const authShortLe = 256

// ErrExtendedLeRejected is returned (wrapped) by GeneralAuthenticate when the chip answers
// 6700 (wrong length) to an extended Le. The session switches to a short Le for later auth
// commands, but the command itself is NOT retried: some chips (e.g. French ID cards) abort
// the protocol in progress when they reject it, answering a plain resend with 6985. Callers
// must restart the protocol (from MSE:Set AT) instead - see pace.DoPACE / chipauth.
var ErrExtendedLeRejected = errors.New("chip rejected extended Le (6700)")

// firstExtendedOffset is the first file offset that requires extended offset addressing.
// READ BINARY B0 has a 15-bit offset because the high bit of P1 selects short EF addressing.
const firstExtendedOffset = 0x8000

// TODO - review and align with 9303 p10.. 3.6 Command Formats and Parameter Options (LDS1 and LDS2)

// NfcSession sends commands to the chip over a Transceiver, applying secure messaging once
// it has been set, and records every exchange in an ApduLog. It is not safe for concurrent
// use.
type NfcSession struct {
	transceiver          Transceiver
	sm                   SecureMessenger
	readFileMaxTlvLength tlv.TlvLength
	readFileMaxChunks    int
	maxLe                int
	authShortLe          bool // set once the chip has rejected an extended Le on an auth command
	apduLog              *ApduLog
	lastApduLogEntry     *ApduLogEntry
}

// NewNfcSession returns a session over transceiver with no secure messaging, an Le of 256
// and the default file read limits (READ_FILE_MAX_TLV_LENGTH and READ_FILE_MAX_CHUNKS).
func NewNfcSession(transceiver Transceiver) *NfcSession {
	var nfc NfcSession
	nfc.transceiver = transceiver
	nfc.readFileMaxTlvLength = READ_FILE_MAX_TLV_LENGTH
	nfc.readFileMaxChunks = READ_FILE_MAX_CHUNKS
	nfc.maxLe = 256
	nfc.apduLog = NewApduLog()

	return &nfc
}

// SetSecureMessaging sets the secure messaging applied to all later commands. A nil sm sends
// commands unprotected.
func (nfc *NfcSession) SetSecureMessaging(sm SecureMessenger) {
	nfc.sm = sm
}

// SM returns the current secure messaging, or nil if none has been set.
func (nfc *NfcSession) SM() SecureMessenger {
	return nfc.sm
}

// SetMaxLe sets the maximum Le used for READ BINARY chunks and authentication commands.
// Values above 256 require extended length support; the session falls back to smaller
// values if the chip rejects them.
func (nfc *NfcSession) SetMaxLe(value int) {
	nfc.maxLe = value
}

// ApduLog returns the log of all APDUs exchanged in the session.
func (nfc *NfcSession) ApduLog() *ApduLog {
	return nfc.apduLog
}

// LastApdu returns the log entry of the most recent APDU exchange, or nil if none has been
// logged.
func (nfc *NfcSession) LastApdu() *ApduLogEntry {
	return nfc.lastApduLogEntry
}

// GetChallenge sends GET CHALLENGE and returns the chip's random challenge. It returns an
// error if the status is not 9000 or the challenge is not exactly length bytes.
func (nfc *NfcSession) GetChallenge(length int) (out []byte, err error) {
	slog.Debug("GetChallenge", "length", length)

	rapdu, err := nfc.DoAPDU(NewCApdu(0x00, INS_GET_CHALLENGE, 0x00, 0x00, nil, length), "Get Challenge")
	if err != nil {
		return nil, fmt.Errorf("[GetChallenge] DoAPDU error: %w", err)
	}

	if !rapdu.IsSuccess() {
		return nil, fmt.Errorf("[GetChallenge] Status:%x", rapdu.Status)
	}

	if len(rapdu.Data) != length {
		return nil, fmt.Errorf("[GetChallenge] Incorrect length (exp:%d, act:%d)", length, len(rapdu.Data))
	}

	slog.Debug("GetChallenge", "challenge", utils.BytesToHex(rapdu.Data))

	return rapdu.Data, nil
}

// InternalAuthenticate sends INTERNAL AUTHENTICATE with data (as used by Active
// Authentication) and returns the response data. If the chip rejects an extended Le the
// command is resent once with a short Le. It returns an error if the status is not 9000.
func (nfc *NfcSession) InternalAuthenticate(data []byte) (out []byte, err error) {
	var rApdu *RApdu

	rApdu, err = nfc.doAuthAPDU(0, INS_INTERNAL_AUTHENTICATE, data, "Internal Authenticate")
	if errors.Is(err, ErrExtendedLeRejected) {
		// INTERNAL AUTHENTICATE is a single, stateless command, so it can simply be resent
		// (doAuthAPDU now uses a short Le)
		rApdu, err = nfc.doAuthAPDU(0, INS_INTERNAL_AUTHENTICATE, data, "Internal Authenticate")
	}
	if err != nil {
		return nil, fmt.Errorf("[InternalAuthenticate] DoAPDU error: %w", err)
	}

	if !rApdu.IsSuccess() {
		return nil, fmt.Errorf("[InternalAuthenticate] Status:%x", rApdu.Status)
	}

	slog.Debug("InternalAuthenticate", "rApdu", rApdu.String())

	out = bytes.Clone(rApdu.Data)

	return out, nil
}

// ExternalAuthenticate sends EXTERNAL AUTHENTICATE with data and Le le (as used by BAC) and
// returns the response data. It returns an error if the status is not 9000 or the response
// is not exactly le bytes.
func (nfc *NfcSession) ExternalAuthenticate(data []byte, le int) (out []byte, err error) {
	slog.Debug("ExternalAuthenticate", "data", utils.BytesToHex(data), "le", le)

	rapdu, err := nfc.DoAPDU(NewCApdu(0x00, INS_EXTERNAL_AUTHENTICATE, 0x00, 0x00, data, le), "External Authenticate")
	if err != nil {
		return nil, fmt.Errorf("[ExternalAuthenticate] DoAPDU error: %w", err)
	}

	if !rapdu.IsSuccess() {
		return nil, fmt.Errorf("[ExternalAuthenticate] Status:%x", rapdu.Status)
	}

	if len(rapdu.Data) != le {
		return nil, fmt.Errorf("[ExternalAuthenticate] Incorrect length (exp:%d, act:%d)", le, len(rapdu.Data))
	}

	return rapdu.Data, nil
}

// GeneralAuthenticate sends GENERAL AUTHENTICATE with data (as used by PACE and Chip
// Authentication) and returns the response data. commandChaining sets CLA to 0x10 to mark
// all but the last command of a chain. It returns an error if the status is not 9000, and
// an error wrapping ErrExtendedLeRejected if the chip rejects an extended Le.
func (nfc *NfcSession) GeneralAuthenticate(commandChaining bool, data []byte) ([]byte, error) {
	slog.Debug("GeneralAuthenticate", "cmdChaining", commandChaining, "data", utils.BytesToHex(data))

	cla := 0x00
	if commandChaining {
		cla = 0x10
	}

	rApdu, err := nfc.doAuthAPDU(byte(cla), INS_GENERAL_AUTHENTICATE, data, "General Authenticate")
	if err != nil {
		return nil, fmt.Errorf("[GeneralAuthenticate] DoAPDU error: %w", err)
	}

	slog.Debug("GeneralAuthenticate", "status", fmt.Sprintf("%04x", rApdu.Status), "dataLen", len(rApdu.Data))

	if !rApdu.IsSuccess() {
		return nil, fmt.Errorf("[GeneralAuthenticate] DoAPDU bad rApdu status: %x", rApdu.Status)
	}

	return bytes.Clone(rApdu.Data), nil
}

// doAuthAPDU sends an authentication command (P1/P2 = 00) with Le = maxLe. If maxLe has
// been raised to an extended length and the chip answers 6700 (wrong length), the session
// switches to a short Le for all later auth commands and ErrExtendedLeRejected is returned:
// some chips (e.g. French ID cards) reject an extended Le on GENERAL AUTHENTICATE even
// though the responses fit a short Le. The caller decides how to retry (see
// ErrExtendedLeRejected). maxLe itself is left unchanged, as READ BINARY has its own
// fallback (readWithFallback) and the chip may still support extended reads.
//
// NB not used for an always-short Le, as e.g. DH-based PACE responses can exceed 256 bytes.
func (nfc *NfcSession) doAuthAPDU(cla byte, ins byte, data []byte, desc string) (*RApdu, error) {
	le := nfc.maxLe
	if nfc.authShortLe {
		le = min(le, authShortLe)
	}

	rApdu, err := nfc.DoAPDU(NewCApdu(cla, ins, 0x00, 0x00, data, le), desc)
	if err != nil || rApdu.Status != RAPDU_STATUS_WRONG_LENGTH || le <= authShortLe {
		return rApdu, err
	}

	slog.Warn("[doAuthAPDU] extended Le rejected (6700), switching to short Le", "desc", desc, "le", le)
	nfc.authShortLe = true

	return nil, fmt.Errorf("[doAuthAPDU] %s: %w", desc, ErrExtendedLeRejected)
}

// Command names carried by StatusError.Command.
const (
	CmdMseSetAT  = "MSE:Set AT"
	CmdMseSetKAT = "MSE:Set KAT"
)

// StatusError reports a command that reached the chip and was refused with a status word
// other than 9000. It is currently returned by MseSetAT and MseSetKAT. Transport and secure
// messaging failures are not StatusErrors, so callers can use errors.As to tell a refusal
// by the chip apart from a broken exchange.
type StatusError struct {
	Command string // e.g. "MSE:Set AT"
	Status  uint16
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("%s failed (Status:%x)", e.Command, e.Status)
}

// MseSetAT sends MSE:Set AT (MANAGE SECURITY ENVIRONMENT with P2 A4) with the given P1 and
// data, e.g. P1 C1 to select PACE or 41 to select Chip Authentication. It returns a
// *StatusError if the chip answers with a status other than 9000. Send only P2 A4: the error
// names MSE:Set AT (CmdMseSetAT) whatever P2 was sent.
func (nfc *NfcSession) MseSetAT(p1 uint8, p2 uint8, data []byte) error {
	return nfc.mseSet(CmdMseSetAT, "MseSetAT", p1, p2, data)
}

// MseSetKAT sends MSE:Set KAT (P1/P2 41A6), which sets the key agreement template for
// Chip Authentication in 3DES mode. It returns a *StatusError if the chip answers with a
// status other than 9000.
func (nfc *NfcSession) MseSetKAT(data []byte) error {
	return nfc.mseSet(CmdMseSetKAT, "MseSetKAT", 0x41, 0xA6, data)
}

func (nfc *NfcSession) mseSet(command string, caller string, p1 uint8, p2 uint8, data []byte) error {
	cApdu := NewCApdu(0x00, INS_MANAGE_SE, p1, p2, data, 0)

	rApdu, err := nfc.DoAPDU(cApdu, fmt.Sprintf("%s (p1:%02x,p2:%02x)", command, p1, p2))
	if err != nil {
		return fmt.Errorf("[%s] DoAPDU error: %w", caller, err)
	}
	if !rApdu.IsSuccess() {
		return &StatusError{Command: command, Status: rApdu.Status}
	}

	return nil
}

// Select Master-File (MF)
func (nfc *NfcSession) SelectMF() (err error) {
	slog.Debug("SelectMF")

	// some chips only support the implicit form (no data field), others only the
	// explicit form (data field=3F00), so try both in turn
	variants := []struct {
		label string
		data  []byte
	}{
		{"implicit", nil},
		{"explicit", []byte{0x3f, 0x00}},
	}

	var rapdu *RApdu

	for i, variant := range variants {
		rapdu, err = nfc.DoAPDU(NewCApdu(0x00, INS_SELECT, 0x00, 0x0C, variant.data, 0), fmt.Sprintf("Select MF (%s)", variant.label))
		if err != nil {
			// NB a genuine card always returns at least a status word (SW1/SW2), so a DoAPDU
			// error here means the response itself was malformed/missing - i.e. a transport or
			// reader problem, not a chip that dislikes this particular SELECT form. Retrying
			// with the other data field wouldn't fix that, so we abort immediately rather than
			// falling through to the next variant (which we do for a well-formed but
			// unsuccessful status word, below).
			return fmt.Errorf("[SelectMF] DoAPDU error: %w", err)
		}

		if rapdu.IsSuccess() {
			return nil
		}

		if i < len(variants)-1 {
			slog.Warn("SelectMF: form failed, trying next variant", "form", variant.label, "status", fmt.Sprintf("%x", rapdu.Status))
		} else {
			slog.Warn("SelectMF: all forms failed", "form", variant.label, "status", fmt.Sprintf("%x", rapdu.Status))
		}
	}

	return fmt.Errorf("[SelectMF] Invalid status:%x", rapdu.Status)
}

// returns: false if file-not-found, otherwise true
func (nfc *NfcSession) SelectEF(fileId uint16) (selected bool, err error) {
	slog.Debug("SelectEF", "fileId", fileId)

	var capdu *CApdu = NewCApdu(0x00, INS_SELECT, 0x02, 0x0C, utils.UInt16ToBytes(fileId), 0)

	var rApdu *RApdu

	rApdu, err = nfc.DoAPDU(capdu, fmt.Sprintf("Select EF (fileId:%04x)", fileId))
	if err != nil {
		return false, fmt.Errorf("[SelectEF] DoAPDU error: %w", err)
	}

	if !rApdu.IsSuccess() {
		if rApdu.FileNotFound() {
			return false, nil
		} else if rApdu.Status == RAPDU_STATUS_SELECTED_FILE_INVALIDATED {
			// NB we've seen this with a Malaysia passport when selecting card.access before BAC
			return false, nil
		} else {
			return false, fmt.Errorf("[SelectEF] Invalid status:%x", rApdu.Status)
		}
	}

	return true, nil
}

// SelectAid selects the application aid (SELECT with P1 0x04, no response data). It returns
// false and no error if the chip answers 6A82 (not found), and an error for any other
// non-9000 status.
func (nfc *NfcSession) SelectAid(aid []byte) (selected bool, err error) {
	slog.Debug("SelectAid", "aid", utils.BytesToHex(aid))

	rApdu, err := nfc.DoAPDU(NewCApdu(0x00, INS_SELECT, 0x04, 0x0C, aid, 0), fmt.Sprintf("Select AID (%x)", aid))
	if err != nil {
		return false, fmt.Errorf("[SelectAid] DoAPDU error: %w", err)
	}

	if !rApdu.IsSuccess() {
		if rApdu.FileNotFound() {
			return false, nil
		} else {
			return false, fmt.Errorf("[SelectAid] Status:%x, AID:%x", rApdu.Status, aid)
		}
	}

	return true, nil
}

// ReadBinaryFromOffset reads up to length file bytes from the selected EF.
// At offsets of 32,768 bytes and above, it uses extended offset addressing
// (READ BINARY B1 with the offset in DO54, per ICAO Doc 9303-10 §3.6.6).
// B1 can use a short Le even at a large offset.
// It can return a short chunk at the offset boundary or to fit the response in Le.
func (nfc *NfcSession) ReadBinaryFromOffset(offset, length int) ([]byte, error) {
	slog.Debug("ReadBinaryFromOffset", "offset", offset, "length", length)

	capdu, err := nfc.readBinaryCommand(offset, length)
	if err != nil {
		return nil, err
	}

	rapdu, err := nfc.DoAPDU(capdu, fmt.Sprintf("Read Binary (offset:%d, length:%d)", offset, length))
	if err != nil {
		return nil, fmt.Errorf("[ReadBinaryFromOffset] DoAPDU (offset:%d,length:%d) error: %w", offset, length, err)
	}

	if !rapdu.IsSuccess() {
		return nil, fmt.Errorf("[ReadBinaryFromOffset] Invalid status (offset:%d,length:%d):%X", offset, length, rapdu.Status)
	}

	if len(rapdu.Data) > capdu.le {
		return nil, fmt.Errorf("[ReadBinaryFromOffset] More data than requested (act:%d, req:%d)", len(rapdu.Data), capdu.le)
	}
	if capdu.ins == INS_READ_BINARY_ODD {
		return tlv.UnwrapTag(0x53, rapdu.Data)
	}
	return rapdu.Data, nil
}

func (nfc *NfcSession) readBinaryCommand(offset, length int) (*CApdu, error) {
	if offset < 0 || length < 1 || length > 65536 {
		return nil, fmt.Errorf("[ReadBinaryFromOffset] invalid offset %d or length %d", offset, length)
	}
	if offset < firstExtendedOffset {
		// Some chips only allow B0 below the boundary (ICAO Doc 9303-10 §3.6.6).
		le := min(length, firstExtendedOffset-offset)
		return NewCApdu(0, INS_READ_BINARY, byte(offset>>8), byte(offset), nil, le), nil
	}
	if nfc.maxLe < 3 {
		return nil, fmt.Errorf("[ReadBinaryFromOffset] Le %d cannot hold a nonempty DO53", nfc.maxLe)
	}
	// Le includes the DO53 tag and BER length, even for the final partial chunk.
	le := min(length+1+len(tlv.TlvLength(length).Encode()), nfc.maxLe, 65536)
	offsetBytes := bytes.TrimLeft(utils.UInt64ToBytes(uint64(offset)), "\x00")
	commandData := tlv.NewTlvSimpleNode(0x54, offsetBytes).Encode()
	cmd := NewCApdu(0, INS_READ_BINARY_ODD, 0, 0, commandData, le)
	if nfc.sm != nil {
		cmd.le = min(le, maxOddReadPlaintext(calcSmLe(cmd)))
	}
	return cmd, nil
}

// returns: file contents OR nil if file not found
func (nfc *NfcSession) ReadFile(fileId uint16) (fileData []byte, err error) {
	slog.Debug("ReadFile", "fileId", fileId)

	sel, err := nfc.SelectEF(fileId)
	if err != nil {
		return nil, fmt.Errorf("[ReadFile] SelectEF error: %w", err)
	}
	if !sel {
		// file not found
		return nil, nil
	}

	var fileBuf *bytes.Buffer = new(bytes.Buffer)

	// read first 4 bytes from file
	fileHeader, err := nfc.ReadBinaryFromOffset(0, 4)
	if err != nil {
		return nil, fmt.Errorf("[ReadFile] ReadBinaryFromOffset error: %w", err)
	}
	fileBuf.Write(fileHeader)

	totalBytes, err := nfc.readFileTotalLength(fileHeader)
	if err != nil {
		return nil, err
	}

	// read remainder of file
	if fileBuf.Len() < totalBytes {
		if err := nfc.readFileRemainder(fileBuf, totalBytes); err != nil {
			return nil, err
		}
	}
	if fileBuf.Len() != totalBytes {
		return nil, fmt.Errorf("[ReadFile] Data read differs to expected length (exp:%d, act:%d)", totalBytes, fileBuf.Len())
	}
	fileData = fileBuf.Bytes()

	// Length only: file data holds the holder's personal data (DG1 MRZ, DG2 face, DG11...).
	slog.Debug("ReadFile", "fileId", fileId, "length", len(fileData))

	return fileData, nil
}

// determines the total file size (header + body) from the TLV length encoded
// in the file's leading bytes, enforcing readFileMaxTlvLength
func (nfc *NfcSession) readFileTotalLength(fileHeader []byte) (int, error) {
	tmpBuf := bytes.NewBuffer(fileHeader)

	// extract length (of parent tag) to determine file size
	_, tmpTlvLength, err := tlv.ParseTagAndLength(tmpBuf)
	if err != nil {
		return 0, fmt.Errorf("[ReadFile] ParseTagAndLength error: %w", err)
	}

	// abort if file length (TLV) exceeds configured maximum
	if tmpTlvLength > nfc.readFileMaxTlvLength {
		return 0, fmt.Errorf("[ReadFile] TLV length exceeds permitted maximum (len:%1d, max:%1d)", tmpTlvLength, nfc.readFileMaxTlvLength)
	}

	headerLength := len(fileHeader) - tmpBuf.Len()
	return headerLength + int(tmpTlvLength), nil
}

// reads chunks from the file into fileBuf (which already holds the 4-byte
// header) until it holds totalBytes, enforcing readFileMaxChunks
func (nfc *NfcSession) readFileRemainder(fileBuf *bytes.Buffer, totalBytes int) error {
	chunkCnt := 0
	maxReadAmount := nfc.maxLe

	for fileBuf.Len() < totalBytes {
		// limit the maximum number of chunks permitted when reading a file
		if chunkCnt >= nfc.readFileMaxChunks {
			return fmt.Errorf("[ReadFile] Max chunks reached (cnt:%1d)", chunkCnt)
		}
		chunkCnt++

		tmpData, effectiveMax, err := nfc.readFileChunk(fileBuf.Len(), totalBytes-fileBuf.Len(), maxReadAmount)
		if err != nil {
			return err
		}
		if effectiveMax != maxReadAmount {
			maxReadAmount = effectiveMax
			nfc.maxLe = effectiveMax
		}

		// sanity check that we received some data
		// TODO - we've seen issues with jmrtd applet where it returns 0 bytes if we ask for 236 bytes of data...
		//			... may want to try dropping the requested read amount in this scenario.. and retrying
		if len(tmpData) < 1 {
			return fmt.Errorf("[ReadFile] Didn't receive any data")
		}

		fileBuf.Write(tmpData)
	}

	return nil
}

// reads a single chunk at offset, returning the possibly-updated maxReadAmount
// (only the first block gets the fallback treatment - this is where we
// establish the passport's working Le, so later chunks reuse it directly)
func (nfc *NfcSession) readFileChunk(offset, remaining, maxReadAmount int) (data []byte, effectiveMax int, err error) {
	if offset > 4 {
		bytesToRead := min(maxReadAmount, remaining)
		data, err = nfc.ReadBinaryFromOffset(offset, bytesToRead)
		if err != nil {
			return nil, maxReadAmount, fmt.Errorf("[ReadFile] ReadBinaryFromOffset error: %w", err)
		}
		return data, maxReadAmount, nil
	}

	data, effectiveMax, err = nfc.readWithFallback(offset, remaining, maxReadAmount)
	if err != nil {
		return nil, maxReadAmount, fmt.Errorf("[ReadFile] ReadBinaryFromOffset error: %w", err)
	}
	return data, effectiveMax, nil
}

// readWithFallback reads data from offset, falling back to progressively smaller
// Le values (from readFileMaxReadFallbacks) if the read fails. Some passports reject
// READ BINARY when Le exceeds their capability. Returns the data and the effective
// maxReadAmount that worked.
func (nfc *NfcSession) readWithFallback(offset, remaining, maxReadAmount int) ([]byte, int, error) {
	data, err := nfc.ReadBinaryFromOffset(offset, min(maxReadAmount, remaining))
	if err == nil {
		return data, maxReadAmount, nil
	}

	slog.Warn("[ReadFile] read failed, attempting maxReadAmount fallback",
		"maxReadAmount", maxReadAmount, "error", err)

	for _, fallback := range readFileMaxReadFallbacks {
		if fallback >= maxReadAmount {
			continue
		}
		slog.Warn("[ReadFile] retrying with smaller maxReadAmount",
			"from", maxReadAmount, "to", fallback)
		data, err = nfc.ReadBinaryFromOffset(offset, min(fallback, remaining))
		if err == nil {
			slog.Warn("[ReadFile] fallback succeeded", "effectiveMaxReadAmount", fallback)
			return data, fallback, nil
		}
	}

	return nil, maxReadAmount, err
}

// DoAPDU sends cApdu, protected with secure messaging if set, and returns the (unprotected)
// R-APDU, logging the exchange under desc. It returns an error if the response is shorter
// than 2 bytes or secure messaging fails, but not for a non-9000 status, which callers must
// check.
func (nfc *NfcSession) DoAPDU(cApdu *CApdu, desc string) (rApdu *RApdu, err error) {
	var apduLogEntry *ApduLogEntry

	if nfc.sm == nil {
		rApdu, apduLogEntry, err = nfc.doTransceive(cApdu, desc)
	} else {
		apduLogEntry = NewApduLogEntry(desc, cApdu.Encode())

		var encCApdu *CApdu
		if encCApdu, err = nfc.sm.Encode(cApdu); err != nil {
			return nil, fmt.Errorf("[DoAPDU] SM.Encode error: %w", err)
		}

		var encRApdu *RApdu
		var apduLogEntryChild *ApduLogEntry
		encRApdu, apduLogEntryChild, err = nfc.doTransceive(encCApdu, desc)
		if err != nil {
			return nil, fmt.Errorf("[DoAPDU] doTransceive error: %w", err)
		}
		apduLogEntry.SetChild(apduLogEntryChild)

		rApdu, err = nfc.sm.Decode(encRApdu.Encode())
		if err != nil {
			return nil, fmt.Errorf("[DoAPDU] SM.Decode error: %w", err)
		}

		apduLogEntry.Finalise(rApdu.Encode())
	}

	// record the APDU log
	nfc.lastApduLogEntry = apduLogEntry
	nfc.apduLog.Add(apduLogEntry)
	//	nfc.recordApduLog(*apduLog)

	return rApdu, err
}

func (nfc *NfcSession) doTransceive(cApdu *CApdu, desc string) (rApdu *RApdu, apduLogEntry *ApduLogEntry, err error) {
	cApduBytes := cApdu.Encode()

	apduLogEntry = NewApduLogEntry(desc, cApduBytes)

	rApduBytes := nfc.transceiver.Transceive(int(cApdu.cla), int(cApdu.ins), int(cApdu.p1), int(cApdu.p2), cApdu.data, cApdu.le, cApduBytes)

	apduLogEntry.Finalise(rApduBytes)

	rApdu, err = ParseRApdu(rApduBytes)

	return
}
