// Package verifier provides offline verification of machine-readable travel documents (MRTDs)
// by replaying serialised chip authentication evidence and performing passive authentication
// against a CSCA certificate pool.
//
// Replayed evidence cannot prove a chip was present unless the reader that captured it is
// trusted: CA and PACE-CAM evidence can be produced by anyone holding the terminal's ephemeral
// private key, and AA evidence can be replayed from an earlier read. By default the verifier
// treats the source as untrusted, so DocumentEx.Summary().ChipAuthenticity only reports AA bound
// to a challenge supplied via Verifier.WithAAChallenge. Callers can opt in with
// Verifier.WithTrustedSource when the file comes, unaltered, from a reader they control.
package verifier

import (
	"bytes"
	"fmt"
	"sync"

	"github.com/gmrtd/gmrtd/activeauth"
	"github.com/gmrtd/gmrtd/chipauth"
	"github.com/gmrtd/gmrtd/cms"
	"github.com/gmrtd/gmrtd/document"
	"github.com/gmrtd/gmrtd/pace"
	"github.com/gmrtd/gmrtd/passiveauth"
)

// Verifier is not safe for concurrent use: it is a single-use, single-goroutine
// object for verifying one piece of evidence. mu guards aaChallenge (set via
// WithAAChallenge) and serialises Verify, so a Verifier that is accidentally
// shared and called from multiple goroutines fails safe (calls queue up)
// rather than corrupting the Go heap.
type Verifier struct {
	mu sync.Mutex

	cscaCertPool         cms.CertPool
	aaChallenge          []byte
	trustedSource        bool
	allowCompromisedKeys bool
}

// NewVerifier returns a Verifier that performs Passive Authentication against cscaCertPool.
func NewVerifier(cscaCertPool cms.CertPool) *Verifier {
	return &Verifier{cscaCertPool: cscaCertPool}
}

// WithAAChallenge sets the 8-byte challenge the caller issued for the read, to bind
// against the AA evidence nonce. Issue a random challenge for each read and accept it
// only once: AA evidence for a known or reused challenge can be replayed from an
// earlier read. When set and AA evidence is present, Verify returns a hard error if the
// evidence nonce does not match the supplied challenge, or if the AA signature itself
// fails to verify.
func (v *Verifier) WithAAChallenge(challenge []byte) (*Verifier, error) {
	if len(challenge) != 8 {
		return nil, fmt.Errorf("[WithAAChallenge] challenge must be exactly 8 bytes, got %d", len(challenge))
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.aaChallenge = bytes.Clone(challenge)
	return v, nil
}

// WithTrustedSource declares that the evidence was captured by a trusted reader (e.g. the
// caller's own kiosk, or an app whose integrity it has attested), so replayed CA, PACE-CAM and
// AA evidence counts towards chip authenticity even without an AA challenge. Do not use it for
// evidence from readers outside the caller's control, such as a public mobile app: a modified
// client can produce CA/PACE-CAM evidence without the chip, or replay earlier AA evidence.
// The evidence can't show where it came from or that it wasn't changed on the way, so the
// file itself must be authenticated, for example signed by the reader or bound to the app's
// attestation.
func (v *Verifier) WithTrustedSource() *Verifier {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.trustedSource = true
	return v
}

// WithCompromisedKeysAllowed configures the verifier to accept documents signed with a key that is
// known to be compromised (see package compromisedkeys). Anyone may have forged such a
// document, so by default Passive Authentication fails with
// passiveauth.ErrCertificateCompromised. The match is reported either way, in
// PassiveAuthSummary.CompromisedKeyCheck, which the caller should then act on.
func (v *Verifier) WithCompromisedKeysAllowed() *Verifier {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.allowCompromisedKeys = true
	return v
}

// Verify parses a serialised document (see DocumentEx.ToCbor), replays its chip authentication
// evidence, and performs passive authentication and Document.Verify.
//
// When WithAAChallenge is set and AA evidence is present, Verify returns an error if the
// nonce differs from the challenge or the AA evidence fails verification. Other verification
// outcomes are recorded in DocumentEx.Session. Use DocumentEx.Summary() for the overall verdict.
//
// Session.Offline records how the evidence may be trusted (see document.OfflineVerification):
// unless WithTrustedSource is set, Summary().ChipAuthenticity only counts AA bound to a
// WithAAChallenge challenge, not CA/PACE-CAM evidence or unbound AA.
//
// A panic while parsing or verifying data is returned as an error, with no document.
func (v *Verifier) Verify(data []byte) (docEx *document.DocumentEx, err error) {
	// Locked for the whole call: see the Verifier docstring above.
	v.mu.Lock()
	defer v.mu.Unlock()

	// data is untrusted, and the caller may be a server or a gomobile app, which a panic
	// would bring down: e.g. under GODEBUG=fips140=only, the standard library panics on
	// brainpool ECDSA and on SHA-1.
	defer func() {
		if recovered := recover(); recovered != nil {
			docEx = nil

			switch x := recovered.(type) {
			case error:
				err = fmt.Errorf("[Verify] panic: %w", x)
			default:
				err = fmt.Errorf("[Verify] panic: %v", x)
			}
		}
	}()

	return v.verify(data)
}

// verify is Verify without the lock or panic recovery, which FuzzVerify calls so that a
// panic still fails fuzzing.
func (v *Verifier) verify(data []byte) (*document.DocumentEx, error) {
	doc, caBundle, err := document.UnmarshalVerifiableDoc(data)
	if err != nil {
		return nil, fmt.Errorf("[Verify] UnmarshalVerifiableDoc error: %w", err)
	}

	var docEx document.DocumentEx
	docEx.Document = *doc

	if caBundle.PaceCam != nil {
		docEx.Session.PaceCamResult, docEx.Session.PaceErr = pace.VerifyEvidence(doc, caBundle.PaceCam)
	}
	if caBundle.ChipAuth != nil {
		docEx.Session.ChipAuthResult, docEx.Session.ChipAuthErr = chipauth.VerifyEvidence(doc, caBundle.ChipAuth)
	}
	if caBundle.ActiveAuth != nil {
		docEx.Session.ActiveAuthResult, docEx.Session.ActiveAuthErr = activeauth.VerifyEvidence(doc, caBundle.ActiveAuth)
	}

	docEx.Session.Offline = &document.OfflineVerification{TrustedSource: v.trustedSource}

	if v.aaChallenge != nil && caBundle.ActiveAuth != nil {
		if !bytes.Equal(caBundle.ActiveAuth.Nonce, v.aaChallenge) {
			return nil, fmt.Errorf("[Verify] AA nonce mismatch: evidence nonce does not match supplied challenge")
		}
		if err := docEx.Session.ActiveAuthErr; err != nil {
			return nil, fmt.Errorf("[Verify] AA challenge verification failed: %w", err)
		}
		docEx.Session.Offline.AAChallengeBound = true
	}

	docEx.Session.PassiveAuthResult, docEx.Session.PassiveAuthErr = passiveauth.PassiveAuthWithConfig(
		doc, v.cscaCertPool, passiveauth.Config{AllowCompromisedKeys: v.allowCompromisedKeys})

	docEx.Session.DocumentVerifyErr = doc.Verify()

	return &docEx, nil
}
