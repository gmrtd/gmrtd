package verifier

import (
	"os"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/gmrtd/gmrtd/cms"
)

// FuzzVerify drives the whole offline pipeline (Document.Verify, Passive Authentication, and
// CA/PACE-CAM/AA evidence replay) from a single untrusted .gmrtd file. A mutated file almost
// always just fails a checksum, so the fuzzer mutates the document and evidence payloads, and
// the harness wraps each in its envelope with a matching checksum. The GBR and ca-cam seeds
// pass Passive Authentication against the pool, so mutations reach the later stages. It calls
// verify rather than Verify, which would recover a panic.
func FuzzVerify(f *testing.F) {
	pool, err := cms.DefaultMasterList()
	if err != nil {
		f.Fatalf("DefaultMasterList error: %s", err)
	}
	pool.AddCertPool(ukCscaPool(f))
	_, _, evidencePool := readEvidenceFixture(f)
	pool.AddCertPool(evidencePool)

	gbr := splitVerifiableDoc(f, readTestdata(f, "GBR-099250692.gmrtd"))
	docEx, err := NewVerifier(pool).verify(gbr.build(f, gbr.docPayload, gbr.evidencePayload))
	if err != nil || !docEx.Session.PassiveAuthResult.Success {
		f.Fatalf("rebuilt GBR seed must pass Passive Authentication, got error %v", err)
	}

	for _, seed := range []verifiableDoc{
		gbr,
		splitVerifiableDoc(f, readTestdata(f, "ca-cam.gmrtd")),
		splitVerifiableDoc(f, readTestdata(f, "rsa-aa.gmrtd")),
		splitVerifiableDoc(f, buildVerifiableDocWithAA(f, testAANonce, testAASig)),
	} {
		f.Add(seed.docPayload, seed.evidencePayload, false)
		f.Add(seed.docPayload, seed.evidencePayload, true)
	}
	f.Add([]byte(nil), []byte(nil), false)

	f.Fuzz(func(t *testing.T, docPayload, evidencePayload []byte, trustedSource bool) {
		v := NewVerifier(pool)
		if trustedSource {
			v = v.WithTrustedSource()
		}
		docEx, err := v.verify(gbr.build(t, docPayload, evidencePayload))
		if err != nil {
			return
		}
		_ = docEx.Summary()
	})
}

// verifiableDoc is a DocumentEx.ToCbor export taken apart: its three envelopes, and the
// payloads of the document and evidence envelopes that the outer one holds.
type verifiableDoc struct {
	outer, doc, evidence        envelope
	docPayload, evidencePayload []byte
}

func splitVerifiableDoc(tb testing.TB, data []byte) verifiableDoc {
	tb.Helper()
	var d verifiableDoc
	var payload []byte
	d.outer, payload = splitEnvelope(tb, data)
	var inner map[string][]byte
	if err := cbor.Unmarshal(payload, &inner); err != nil {
		tb.Fatal(err)
	}
	d.doc, d.docPayload = splitEnvelope(tb, inner["document"])
	d.evidence, d.evidencePayload = splitEnvelope(tb, inner["chipAuthEvidence"])
	return d
}

// build wraps the payloads in d's envelopes, with matching checksums.
func (d verifiableDoc) build(tb testing.TB, docPayload, evidencePayload []byte) []byte {
	tb.Helper()
	return d.outer.wrap(tb, marshalCbor(tb, map[string][]byte{
		"document":         d.doc.wrap(tb, docPayload),
		"chipAuthEvidence": d.evidence.wrap(tb, evidencePayload),
	}))
}

func readTestdata(tb testing.TB, name string) []byte {
	tb.Helper()
	data, err := os.ReadFile("testdata/" + name)
	if err != nil {
		tb.Fatal(err)
	}
	return data
}
