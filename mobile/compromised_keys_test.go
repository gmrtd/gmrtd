package mobile

import (
	"math/big"
	"strings"
	"testing"

	"github.com/gmrtd/gmrtd/cms"
	"github.com/gmrtd/gmrtd/document"
	"github.com/gmrtd/gmrtd/internal/testchip"
	"github.com/gmrtd/gmrtd/internal/testsigner"
	"github.com/gmrtd/gmrtd/iso7816"
	"github.com/gmrtd/gmrtd/password"
	"github.com/gmrtd/gmrtd/reader"
)

// TestAllowCompromisedKeys reads a document signed with a compromised key, and verifies its
// export, with and without the option.
func TestAllowCompromisedKeys(t *testing.T) {
	key := testsigner.ClosePrimesKey(t)
	signer := testsigner.Issue(t, testsigner.Options{
		Issuer: testsigner.Name(t, "UT", "Test CSCA"), Serial: big.NewInt(7), PublicKey: &key.PublicKey})
	var pool cms.GenericCertPool
	if err := pool.Add(signer.CSCA); err != nil {
		t.Fatal(err)
	}
	pass, err := password.NewPasswordMrzi("123456", "100101", "301225")
	if err != nil {
		t.Fatal(err)
	}
	files := &testchip.Files{ByID: map[uint16][]byte{reader.MRTDFileIdEFSOD: signer.SOD(t, key, nil)}}

	for name, allow := range map[string]bool{"rejected by default": false, "allowed": true} {
		t.Run(name, func(t *testing.T) {
			r, v := NewReader(nil, nil), NewVerifier()
			if allow {
				r.AllowCompromisedKeys()
				v.WithCompromisedKeysAllowed()
			}

			gmrtdReader, err := r.newGmrtdReader(iso7816.NewNfcSession(testchip.NewBAC(t, pass, files)), &pool)
			if err != nil {
				t.Fatal(err)
			}
			docEx, _, err := gmrtdReader.ReadDocument(pass, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			checkPassiveAuthSuccess(t, "read", docEx, allow)

			export, err := docEx.ToCbor()
			if err != nil {
				t.Fatal(err)
			}
			gmrtdVerifier, err := v.newGmrtdVerifier(&pool)
			if err != nil {
				t.Fatal(err)
			}
			verified, err := gmrtdVerifier.Verify(export)
			if err != nil {
				t.Fatal(err)
			}
			checkPassiveAuthSuccess(t, "verification", verified, allow)
		})
	}
}

func checkPassiveAuthSuccess(t *testing.T, step string, docEx *document.DocumentEx, want bool) {
	t.Helper()
	result := docEx.Session.PassiveAuthResult
	if result == nil || result.Success != want || result.CompromisedKeyCheck == nil {
		t.Errorf("%s: unexpected Passive Authentication result: %+v, %v", step, result, docEx.Session.PassiveAuthErr)
	}
}

func TestVerifierInvalidAAChallenge(t *testing.T) {
	v := &Verifier{aaChallenge: []byte{1}}
	if doc, err := v.Verify(nil); err == nil || !strings.Contains(err.Error(), "WithAAChallenge error") {
		t.Errorf("expected a challenge error, got %v, %v", doc, err)
	}
}
