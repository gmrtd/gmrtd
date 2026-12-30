package compromisedkeys

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"math/big"
	"sync"

	"github.com/gmrtd/gmrtd/cms"
)

type indexedEntry struct {
	entry  *Entry
	issuer *cms.RDNSequence
}

// List is a list of compromised keys. It is safe for concurrent use.
type List struct {
	updated     string
	byPublicKey map[string]*Entry
	bySerial    map[string][]indexedEntry
}

//go:embed compromised_keys.json
var defaultListJSON []byte

var defaultList = sync.OnceValues(func() (*List, error) { return parseList(defaultListJSON) })

// Default returns the built-in list.
func Default() (*List, error) {
	return defaultList()
}

type listFile struct {
	Updated string  `json:"updated"`
	Entries []Entry `json:"entries"`
}

func parseListFile(data []byte) (*listFile, error) {
	var file listFile
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&file); err != nil {
		return nil, fmt.Errorf("[parseListFile] %w", err)
	}
	return &file, nil
}

func parseList(data []byte) (*List, error) {
	file, err := parseListFile(data)
	if err != nil {
		return nil, fmt.Errorf("[parseList] %w", err)
	}

	list := &List{
		updated:     file.Updated,
		byPublicKey: make(map[string]*Entry, len(file.Entries)),
		bySerial:    make(map[string][]indexedEntry, len(file.Entries)),
	}
	for i := range file.Entries {
		entry := &file.Entries[i]
		serial, ok := new(big.Int).SetString(entry.SerialNumber, 16)
		if !ok {
			return nil, fmt.Errorf("[parseList] entry %d: invalid serial number %q", i, entry.SerialNumber)
		}
		issuer, err := cms.ParseRDNSequence(entry.IssuerDer)
		if err != nil {
			return nil, fmt.Errorf("[parseList] entry %d: invalid issuer: %w", i, err)
		}
		list.byPublicKey[entry.PublicKeySha256] = entry
		list.bySerial[serial.String()] = append(list.bySerial[serial.String()], indexedEntry{entry, issuer})
	}
	return list, nil
}
