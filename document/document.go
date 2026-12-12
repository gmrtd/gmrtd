// Package document implements data structures for representing the content of the MRTD.
package document

import (
	"fmt"
	"log/slog"

	"github.com/gmrtd/gmrtd/cryptoutils"
	"github.com/gmrtd/gmrtd/utils"
)

// MasterFile holds the files read from the chip's master file and its LDS1 (eMRTD)
// application. A nil field means the file was not read or is absent.
type MasterFile struct {
	CardAccess   *CardAccess   `json:"cardAccess,omitempty"`
	CardSecurity *CardSecurity `json:"cardSecurity,omitempty"` // NB only read for PACE-CAM - read during PACE flow
	Dir          *EFDIR        `json:"dir,omitempty"`          // indicates which applications are present - generally not available
	Lds1         LDS1          `json:"lds1"`
}

// LDS1 holds the files of the LDS1 (eMRTD) application: EF.COM, EF.SOD and the supported
// data groups. A nil field means the file was not read or is absent.
type LDS1 struct {
	Com  *COM  `json:"com,omitempty"`  // largely deprecated by SOD, but used to determine Lds/Unicode Version if older SOD formatis present
	Sod  *SOD  `json:"sod,omitempty"`  // Document Security Object EF.SOD (MANDATORY)
	Dg1  *DG1  `json:"dg1,omitempty"`  // DATA GROUP 1 — Machine Readable Zone Information (MANDATORY)
	Dg2  *DG2  `json:"dg2,omitempty"`  // DATA GROUP 2 — Encoded Identification Features — Face (MANDATORY)
	Dg7  *DG7  `json:"dg7,omitempty"`  // DATA GROUP 7 — Displayed Signature or Usual Mark (OPTIONAL)
	Dg11 *DG11 `json:"dg11,omitempty"` // DATA GROUP 11 — Additional Personal Detail(s) (OPTIONAL)
	Dg12 *DG12 `json:"dg12,omitempty"` // DATA GROUP 12 — Additional Document Detail(s) (OPTIONAL)
	Dg13 *DG13 `json:"dg13,omitempty"` // DATA GROUP 13 — Optional Details(s) (OPTIONAL)
	Dg14 *DG14 `json:"dg14,omitempty"` // DATA GROUP 14 — Security Options (CONDITIONAL)
	Dg15 *DG15 `json:"dg15,omitempty"` // DATA GROUP 15 — Active Authentication Public Key Info (CONDITIONAL)
	Dg16 *DG16 `json:"dg16,omitempty"` // DATA GROUP 16 — Person(s) to Notify (OPTIONAL)
}

// Document is the parsed content of an MRTD, organised by the chip's file structure.
type Document struct {
	Mf MasterFile `json:"mf"`
}

// gets the LDS Version (e.g. '0108') from EF.SOD or EF.COM
// returns empty string if valid cannot be determined
func (doc Document) LdsVersion() string {
	var ldsVer string

	// attempt to get from EF.SOD
	if doc.Mf.Lds1.Sod != nil {
		ldsVer = doc.Mf.Lds1.Sod.ldsVersion()
	}

	// attempt to get from EF.COM (if don't already have)
	if len(ldsVer) < 1 {
		if doc.Mf.Lds1.Com != nil {
			ldsVer = doc.Mf.Lds1.Com.LdsVersion
		}
	}

	return ldsVer
}

// gets the Unicode Version (e.g. '040000') from EF.SOD or EF.COM
// returns empty string if valid cannot be determined
func (doc Document) UnicodeVersion() string {
	var unicodeVer string

	// attempt to get from EF.SOD
	if doc.Mf.Lds1.Sod != nil {
		unicodeVer = doc.Mf.Lds1.Sod.unicodeVersion()
	}

	// attempt to get from EF.COM (if don't already have)
	if len(unicodeVer) < 1 {
		if doc.Mf.Lds1.Com != nil {
			unicodeVer = doc.Mf.Lds1.Com.UnicodeVersion
		}
	}

	return unicodeVer
}

// NewDG parses data as data group dg and stores the result in the document, replacing any
// previous value. Data groups 1, 2, 7 and 11-16 are supported; any other number returns
// an error. If data is empty or fails to parse, the data group is set to nil.
func (doc *Document) NewDG(dg int, data []byte) (err error) {
	switch dg {
	case 1:
		doc.Mf.Lds1.Dg1, err = NewDG1(data)
	case 2:
		doc.Mf.Lds1.Dg2, err = NewDG2(data)
	case 7:
		doc.Mf.Lds1.Dg7, err = NewDG7(data)
	case 11:
		doc.Mf.Lds1.Dg11, err = NewDG11(data)
	case 12:
		doc.Mf.Lds1.Dg12, err = NewDG12(data)
	case 13:
		doc.Mf.Lds1.Dg13, err = NewDG13(data)
	case 14:
		doc.Mf.Lds1.Dg14, err = NewDG14(data)
	case 15:
		doc.Mf.Lds1.Dg15, err = NewDG15(data)
	case 16:
		doc.Mf.Lds1.Dg16, err = NewDG16(data)
	default:
		err = fmt.Errorf("[NewDG] unsupported DG (DG:%d)", dg)
	}

	return err
}

var dgHashableIds []int = []int{1, 2, 7, 11, 12, 13, 14, 15, 16}

// DgHashes returns the hash of each present data group, keyed by data group number,
// computed with the hash algorithm in EF.SOD. Absent data groups are omitted. It returns
// an error if a data group is present but EF.SOD is not, or if hashing fails.
func (doc *Document) DgHashes() (map[int][]byte, error) {
	dgHashes := make(map[int][]byte)

	// evaluate for each hashable DG
	for _, dgId := range dgHashableIds {
		hash, err := doc.DgHash(dgId)
		if err != nil {
			return nil, fmt.Errorf("[DgHashes] DgHash (dg:%1d) error: %w", dgId, err)
		}

		// record if we got a hash (e.g. DG is actually present)
		if len(hash) > 0 {
			dgHashes[dgId] = hash
		}
	}

	for dgId, dgHash := range dgHashes {
		slog.Debug("doc.DgHashes", "dgId", dgId, "hash", utils.BytesToHex(dgHash))
	}

	return dgHashes, nil
}

// dgRawDataAccessors maps DG number to a function returning that DG's raw
// bytes (or nil if the DG is absent). A map of small accessors keeps each
// nil-check isolated instead of nesting 9 of them inside one switch.
var dgRawDataAccessors = map[int]func(*LDS1) []byte{
	1: func(l *LDS1) []byte {
		if l.Dg1 == nil {
			return nil
		}
		return l.Dg1.RawData
	},
	2: func(l *LDS1) []byte {
		if l.Dg2 == nil {
			return nil
		}
		return l.Dg2.RawData
	},
	7: func(l *LDS1) []byte {
		if l.Dg7 == nil {
			return nil
		}
		return l.Dg7.RawData
	},
	11: func(l *LDS1) []byte {
		if l.Dg11 == nil {
			return nil
		}
		return l.Dg11.RawData
	},
	12: func(l *LDS1) []byte {
		if l.Dg12 == nil {
			return nil
		}
		return l.Dg12.RawData
	},
	13: func(l *LDS1) []byte {
		if l.Dg13 == nil {
			return nil
		}
		return l.Dg13.RawData
	},
	14: func(l *LDS1) []byte {
		if l.Dg14 == nil {
			return nil
		}
		return l.Dg14.RawData
	},
	15: func(l *LDS1) []byte {
		if l.Dg15 == nil {
			return nil
		}
		return l.Dg15.RawData
	},
	16: func(l *LDS1) []byte {
		if l.Dg16 == nil {
			return nil
		}
		return l.Dg16.RawData
	},
}

// returns raw DG bytes, or nil if the DG is not present
func (lds1 *LDS1) dgRawData(dgNumber int) ([]byte, error) {
	accessor, ok := dgRawDataAccessors[dgNumber]
	if !ok {
		// NB hard error to catch cases where a new DG is added but not wired up properly
		return nil, fmt.Errorf("[dgRawData] unsupported DG (DG:%d)", dgNumber)
	}
	return accessor(lds1), nil
}

// returns: hash for DG, or nil if not present
// NB SoD must be defined, as it will be used to determine the hash algorithm
func (doc *Document) DgHash(dgNumber int) ([]byte, error) {
	dgBytes, err := doc.Mf.Lds1.dgRawData(dgNumber)
	if err != nil {
		return nil, fmt.Errorf("[DgHash] dgRawData error: %w", err)
	}

	if len(dgBytes) < 1 {
		return nil, nil
	}

	if doc.Mf.Lds1.Sod == nil {
		return nil, fmt.Errorf("[DgHash] SoD is required")
	}

	dgHash, err := cryptoutils.CryptoHashByOid(doc.Mf.Lds1.Sod.LdsSecurityObject.HashAlgorithm.Algorithm, dgBytes)
	if err != nil {
		return nil, fmt.Errorf("[DgHash] CryptoHashByOid error: %w", err)
	}

	return dgHash, nil

}

func (doc *Document) verifyCardAccess() error {
	if doc.Mf.CardAccess == nil {
		return nil
	}

	var source string
	var infos *SecurityInfos
	switch {
	case doc.Mf.Lds1.Dg14 != nil:
		source, infos = "DG14", doc.Mf.Lds1.Dg14.SecInfos
	case doc.Mf.CardSecurity != nil:
		source, infos = "EF.CardSecurity", doc.Mf.CardSecurity.SecurityInfos
	default:
		return nil
	}
	if infos == nil || doc.Mf.CardAccess.SecurityInfos == nil {
		return fmt.Errorf("[doc.Verify] missing SecurityInfos comparing EF.CardAccess with %s", source)
	}
	if err := infos.Contains(doc.Mf.CardAccess.SecurityInfos); err != nil {
		return fmt.Errorf("[doc.Verify] CardAccess SecInfos are not present within %s: %w", source, err)
	}
	return nil
}

// dgRequiredIfListed are the data groups that must be present when EF.SOD lists them: those
// gmrtd reads, other than DG1 (always required) and the images DG2 and DG7, which a reader may
// skip (see reader.Reader.SkipImages).
var dgRequiredIfListed = []int{11, 12, 13, 14, 15, 16}

func (doc *Document) verifyListedDataGroups() error {
	for _, dg := range dgRequiredIfListed {
		if !doc.Mf.Lds1.Sod.HasDgHash(dg) {
			continue
		}
		data, err := doc.Mf.Lds1.dgRawData(dg)
		if err != nil {
			return fmt.Errorf("(doc.Verify) %w", err)
		}
		if len(data) == 0 {
			return fmt.Errorf("(doc.Verify) DG%d file missing but referenced by SOD", dg)
		}
	}
	return nil
}

// Verify checks that the document's files are structurally complete and
// internally consistent. It does NOT perform Passive-Authentication - it
// doesn't validate the SOD signature/cert chain, nor compute or compare any
// DG hashes; see the passiveauth package for that.
//
// Specifically, Verify checks that:
//   - EF.SOD and DG1 are present (mandatory files). NB EF.COM and DG2 are
//     NOT required: EF.COM is largely superseded by SOD and may be absent
//     from imported/LDS2-only documents, and callers may choose to skip
//     reading DG2 (the face image).
//   - every data group that EF.SOD lists is present, apart from the images (DG2,
//     DG7), which callers may choose not to read, and the data groups gmrtd does
//     not read (e.g. DG3). Passive Authentication only checks the data groups that
//     are present, so this is what catches one withheld by the chip or removed later.
//   - DG14 contains the SecurityInfos advertised in EF.CardAccess when both files
//     are present. If DG14 is absent, EF.CardSecurity supplies the comparison when available.
//
// Callers should treat a non-nil error as informational rather than
// necessarily fatal: both Reader.ReadDocument and Verifier.Verify record the
// result on Session.DocumentVerifyErr (which also gates
// DocumentSummary.DataTrusted) instead of aborting outright.
func (doc *Document) Verify() error {
	// verify that the mandatory files (DG1,SOD) are present
	// NB EF.COM is not required - it's largely deprecated by SOD and may be absent from
	//    imported/LDS2-only documents (live NFC reads always have it, as ReadFile would
	//    already have failed the read otherwise)
	// NB we don't require DG2 as caller may choose to skip reading the image
	if (doc.Mf.Lds1.Dg1 == nil) || (doc.Mf.Lds1.Sod == nil) {
		return fmt.Errorf("(doc.Verify) One or more mandatory files are missing (SOD,DG1)")
	}

	if err := doc.verifyListedDataGroups(); err != nil {
		return err
	}

	if err := doc.verifyCardAccess(); err != nil {
		return err
	}

	if (doc.Mf.Dir != nil) && (doc.Mf.Lds1.Dg14 != nil) {
		// TODO - verify that EF.DIR is present in DG14 (has this always been a requirement?)

		// TODO - looks like this could be a misunderstanding.. and maybe we should be checking CardSecurity also
		//
		// 9303p11 s4.2.3
		// The inspection system MUST verify the authenticity of the contents of EF.Car
	}

	// TODO - any other validation required?
	// 			- review 9303p11... 4.2 Chip Access Procedure

	return nil
}

// should be 8-byte (YYYYMMDD) encoded, but we're seen passports with 4-byte BCD encoding
func parseDateYYYYMMDD(data []byte) string {
	var out string

	if len(data) == 4 {
		out = fmt.Sprintf("%x", data)
	} else {
		out = string(data)
	}

	return out
}

// should be 14-byte (YYYYMMDDHHMISS) encoded, but we expects passports with 7-byte BCD encoding
func parseDatetimeYYYYMMDDHHMISS(data []byte) string {
	var out string

	if len(data) == 7 {
		out = fmt.Sprintf("%x", data)
	} else {
		out = string(data)
	}

	return out
}
