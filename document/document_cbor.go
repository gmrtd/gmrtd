package document

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"

	cbor "github.com/fxamacker/cbor/v2"
)

// rawDoc is an internal CBOR-serialisable snapshot of a document's raw bytes.
type rawDoc struct {
	CardAccess   []byte `cbor:"cardAccess,omitempty"`
	CardSecurity []byte `cbor:"cardSecurity,omitempty"`
	Dir          []byte `cbor:"dir,omitempty"`
	Com          []byte `cbor:"com,omitempty"`
	Sod          []byte `cbor:"sod,omitempty"`
	Dg1          []byte `cbor:"dg1,omitempty"`
	Dg2          []byte `cbor:"dg2,omitempty"`
	Dg7          []byte `cbor:"dg7,omitempty"`
	Dg11         []byte `cbor:"dg11,omitempty"`
	Dg12         []byte `cbor:"dg12,omitempty"`
	Dg13         []byte `cbor:"dg13,omitempty"`
	Dg14         []byte `cbor:"dg14,omitempty"`
	Dg15         []byte `cbor:"dg15,omitempty"`
	Dg16         []byte `cbor:"dg16,omitempty"`
}

// checkFileSizes returns ErrCBORFileTooLarge, naming the file, if any file exceeds
// MaxCBORFileSize.
func (raw *rawDoc) checkFileSizes() error {
	for _, file := range []struct {
		name string
		data []byte
	}{
		{"EF.CardAccess", raw.CardAccess},
		{"EF.CardSecurity", raw.CardSecurity},
		{"EF.DIR", raw.Dir},
		{"EF.COM", raw.Com},
		{"EF.SOD", raw.Sod},
		{"DG1", raw.Dg1},
		{"DG2", raw.Dg2},
		{"DG7", raw.Dg7},
		{"DG11", raw.Dg11},
		{"DG12", raw.Dg12},
		{"DG13", raw.Dg13},
		{"DG14", raw.Dg14},
		{"DG15", raw.Dg15},
		{"DG16", raw.Dg16},
	} {
		if len(file.data) > MaxCBORFileSize {
			return fmt.Errorf("%s is %d bytes: %w", file.name, len(file.data), ErrCBORFileTooLarge)
		}
	}
	return nil
}

const envelopeMagic = "gmrtd-raw-doc"
const envelopeVersion uint = 1

// MaxCBORSize is the maximum encoded size in bytes of a document or evidence envelope,
// enforced both when exporting (ToCbor) and importing. It leaves room for all supported
// chip files and evidence.
const MaxCBORSize = 8 << 20

// ErrCBORTooLarge indicates that encoded CBOR data exceeds MaxCBORSize.
var ErrCBORTooLarge = errors.New("CBOR data exceeds the 8 MiB limit (MaxCBORSize)")

// MaxCBORFileSize is the maximum size in bytes of each file in a document envelope, enforced
// both when exporting (ToCbor) and importing. It is the most a chip read returns: a tag and
// length of up to 4 bytes, and a value of up to iso7816.READ_FILE_MAX_TLV_LENGTH bytes. A
// larger file cannot have come from a chip, and would only make an untrusted envelope
// costlier to verify.
const MaxCBORFileSize = 4 + 65535

// ErrCBORFileTooLarge indicates that a file in a document envelope exceeds MaxCBORFileSize.
var ErrCBORFileTooLarge = errors.New("file exceeds the 65539-byte limit (MaxCBORFileSize)")

// cborEnvelope is the outer CBOR wrapper that frames a serialised rawDoc.
// The SHA-256 checksum covers the payload bytes exactly, enabling corruption
// detection before the inner document is parsed.
type cborEnvelope struct {
	Magic   string `cbor:"magic"`
	Version uint   `cbor:"version"`
	SHA256  []byte `cbor:"sha256"`
	Payload []byte `cbor:"payload"`
}

// encode marshals the envelope, enforcing MaxCBORSize so that every export can be imported.
func (env *cborEnvelope) encode() ([]byte, error) {
	data, err := cbor.Marshal(env)
	if err == nil && len(data) > MaxCBORSize {
		return nil, ErrCBORTooLarge
	}
	return data, err
}

func (env *cborEnvelope) decode(data []byte) error {
	if len(data) > MaxCBORSize {
		return ErrCBORTooLarge
	}
	return cbor.Unmarshal(data, env)
}

// ToCbor returns a CBOR-encoded binary snapshot of the document containing
// only the RawData bytes for each present file, wrapped in a versioned
// envelope with a SHA-256 integrity checksum. It returns ErrCBORFileTooLarge if a file exceeds
// MaxCBORFileSize, and ErrCBORTooLarge if the result would exceed MaxCBORSize.
func (doc *Document) ToCbor() ([]byte, error) {
	mf := doc.Mf
	raw := rawDoc{}

	if mf.CardAccess != nil {
		raw.CardAccess = mf.CardAccess.GetRawData()
	}
	if mf.CardSecurity != nil {
		raw.CardSecurity = mf.CardSecurity.GetRawData()
	}
	if mf.Dir != nil {
		raw.Dir = mf.Dir.GetRawData()
	}
	if mf.Lds1.Com != nil {
		raw.Com = mf.Lds1.Com.GetRawData()
	}
	if mf.Lds1.Sod != nil {
		raw.Sod = mf.Lds1.Sod.GetRawData()
	}
	if mf.Lds1.Dg1 != nil {
		raw.Dg1 = mf.Lds1.Dg1.GetRawData()
	}
	if mf.Lds1.Dg2 != nil {
		raw.Dg2 = mf.Lds1.Dg2.GetRawData()
	}
	if mf.Lds1.Dg7 != nil {
		raw.Dg7 = mf.Lds1.Dg7.GetRawData()
	}
	if mf.Lds1.Dg11 != nil {
		raw.Dg11 = mf.Lds1.Dg11.GetRawData()
	}
	if mf.Lds1.Dg12 != nil {
		raw.Dg12 = mf.Lds1.Dg12.GetRawData()
	}
	if mf.Lds1.Dg13 != nil {
		raw.Dg13 = mf.Lds1.Dg13.GetRawData()
	}
	if mf.Lds1.Dg14 != nil {
		raw.Dg14 = mf.Lds1.Dg14.GetRawData()
	}
	if mf.Lds1.Dg15 != nil {
		raw.Dg15 = mf.Lds1.Dg15.GetRawData()
	}
	if mf.Lds1.Dg16 != nil {
		raw.Dg16 = mf.Lds1.Dg16.GetRawData()
	}

	if err := raw.checkFileSizes(); err != nil {
		return nil, fmt.Errorf("[ToCbor] %w", err)
	}

	payload, err := cbor.Marshal(raw)
	if err != nil {
		return nil, fmt.Errorf("[ToCbor] cbor.Marshal(rawDoc) error: %w", err)
	}

	digest := sha256.Sum256(payload)
	env := cborEnvelope{
		Magic:   envelopeMagic,
		Version: envelopeVersion,
		SHA256:  digest[:],
		Payload: payload,
	}

	return env.encode()
}

// NewDocumentFromCbor decodes a CBOR blob produced by ToCbor and reconstructs a
// Document by passing each raw byte slice through its normal constructor. It returns
// ErrCBORFileTooLarge, before parsing any file, if a file exceeds MaxCBORFileSize.
func NewDocumentFromCbor(data []byte) (*Document, error) {
	var env cborEnvelope
	if err := env.decode(data); err != nil {
		return nil, fmt.Errorf("[NewDocumentFromCbor] decode envelope: %w", err)
	}

	if env.Magic != envelopeMagic {
		return nil, fmt.Errorf("[NewDocumentFromCbor] unrecognised magic %q (want %q)", env.Magic, envelopeMagic)
	}
	if env.Version > envelopeVersion {
		return nil, fmt.Errorf("[NewDocumentFromCbor] unsupported version %d (max supported: %d)", env.Version, envelopeVersion)
	}

	digest := sha256.Sum256(env.Payload)
	if !bytes.Equal(digest[:], env.SHA256) {
		return nil, fmt.Errorf("[NewDocumentFromCbor] SHA-256 checksum mismatch: payload is corrupt")
	}

	var raw rawDoc
	if err := cbor.Unmarshal(env.Payload, &raw); err != nil {
		return nil, fmt.Errorf("[NewDocumentFromCbor] cbor.Unmarshal(rawDoc) error: %w", err)
	}
	if err := raw.checkFileSizes(); err != nil {
		return nil, fmt.Errorf("[NewDocumentFromCbor] %w", err)
	}

	var doc Document
	var err error

	if doc.Mf.CardAccess, err = NewCardAccess(raw.CardAccess); err != nil {
		return nil, fmt.Errorf("[NewDocumentFromCbor] NewCardAccess error: %w", err)
	}
	if doc.Mf.CardSecurity, err = NewCardSecurity(raw.CardSecurity); err != nil {
		return nil, fmt.Errorf("[NewDocumentFromCbor] NewCardSecurity error: %w", err)
	}
	if doc.Mf.Dir, err = NewEFDIR(raw.Dir); err != nil {
		return nil, fmt.Errorf("[NewDocumentFromCbor] NewEFDIR error: %w", err)
	}
	if doc.Mf.Lds1.Com, err = NewCOM(raw.Com); err != nil {
		return nil, fmt.Errorf("[NewDocumentFromCbor] NewCOM error: %w", err)
	}
	if doc.Mf.Lds1.Sod, err = NewSOD(raw.Sod); err != nil {
		return nil, fmt.Errorf("[NewDocumentFromCbor] NewSOD error: %w", err)
	}
	if doc.Mf.Lds1.Dg1, err = NewDG1(raw.Dg1); err != nil {
		return nil, fmt.Errorf("[NewDocumentFromCbor] NewDG1 error: %w", err)
	}
	if doc.Mf.Lds1.Dg2, err = NewDG2(raw.Dg2); err != nil {
		return nil, fmt.Errorf("[NewDocumentFromCbor] NewDG2 error: %w", err)
	}
	if doc.Mf.Lds1.Dg7, err = NewDG7(raw.Dg7); err != nil {
		return nil, fmt.Errorf("[NewDocumentFromCbor] NewDG7 error: %w", err)
	}
	if doc.Mf.Lds1.Dg11, err = NewDG11(raw.Dg11); err != nil {
		return nil, fmt.Errorf("[NewDocumentFromCbor] NewDG11 error: %w", err)
	}
	if doc.Mf.Lds1.Dg12, err = NewDG12(raw.Dg12); err != nil {
		return nil, fmt.Errorf("[NewDocumentFromCbor] NewDG12 error: %w", err)
	}
	if doc.Mf.Lds1.Dg13, err = NewDG13(raw.Dg13); err != nil {
		return nil, fmt.Errorf("[NewDocumentFromCbor] NewDG13 error: %w", err)
	}
	if doc.Mf.Lds1.Dg14, err = NewDG14(raw.Dg14); err != nil {
		return nil, fmt.Errorf("[NewDocumentFromCbor] NewDG14 error: %w", err)
	}
	if doc.Mf.Lds1.Dg15, err = NewDG15(raw.Dg15); err != nil {
		return nil, fmt.Errorf("[NewDocumentFromCbor] NewDG15 error: %w", err)
	}
	if doc.Mf.Lds1.Dg16, err = NewDG16(raw.Dg16); err != nil {
		return nil, fmt.Errorf("[NewDocumentFromCbor] NewDG16 error: %w", err)
	}

	return &doc, nil
}
