package reader

import (
	"errors"
	"math/big"
	"testing"

	"github.com/gmrtd/gmrtd/cms"
	"github.com/gmrtd/gmrtd/document"
	"github.com/gmrtd/gmrtd/internal/testsigner"
	"github.com/gmrtd/gmrtd/passiveauth"
	"github.com/gmrtd/gmrtd/password"
)

func TestCompromisedKeys(t *testing.T) {
	key := testsigner.ClosePrimesKey(t)
	signer := testsigner.Issue(t, testsigner.Options{
		Issuer: testsigner.Name(t, "UT", "Test CSCA"), Serial: big.NewInt(7), PublicKey: &key.PublicKey})
	var pool cms.GenericCertPool
	if err := pool.Add(signer.CSCA); err != nil {
		t.Fatal(err)
	}
	sod, err := document.NewSOD(signer.SOD(t, key, nil))
	if err != nil {
		t.Fatal(err)
	}

	for name, allow := range map[string]bool{"rejected by default": false, "allowed": true} {
		t.Run(name, func(t *testing.T) {
			reader := NewReader(nil, nil, &pool)
			reader.RequireAuthenticDocument()
			if allow {
				reader.AllowCompromisedKeys()
			}
			state := NewReaderState(nil, nil, password.NewPasswordNil())
			state.docEx.Document.Mf.Lds1.Sod = sod

			err := runSteps(reader, state, performPassiveAuthentication, checkAuthenticDocument)
			if allow != (err == nil) {
				t.Fatalf("unexpected error: %v", err)
			}
			if !allow && (!errors.Is(err, ErrDocumentNotAuthentic) || !errors.Is(err, passiveauth.ErrCertificateCompromised)) {
				t.Errorf("the error does not give the cause: %v", err)
			}
			if got := state.docEx.Summary().DataTrusted; got != allow {
				t.Errorf("DataTrusted is %t, want %t", got, allow)
			}
		})
	}
}
