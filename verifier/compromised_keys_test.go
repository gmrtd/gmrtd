package verifier

import (
	"errors"
	"math/big"
	"testing"

	"github.com/gmrtd/gmrtd/cms"
	"github.com/gmrtd/gmrtd/compromisedkeys"
	"github.com/gmrtd/gmrtd/document"
	"github.com/gmrtd/gmrtd/internal/testsigner"
	"github.com/gmrtd/gmrtd/passiveauth"
)

func TestVerifyCompromisedKeys(t *testing.T) {
	key := testsigner.ClosePrimesKey(t)
	signer := testsigner.Issue(t, testsigner.Options{
		Issuer: testsigner.Name(t, "UT", "Test CSCA"), Serial: big.NewInt(7), PublicKey: &key.PublicKey})
	var pool cms.GenericCertPool
	if err := pool.Add(signer.CSCA); err != nil {
		t.Fatal(err)
	}
	var docEx document.DocumentEx
	var err error
	if docEx.Document.Mf.Lds1.Sod, err = document.NewSOD(signer.SOD(t, key, nil)); err != nil {
		t.Fatal(err)
	}
	export, err := docEx.ToCbor()
	if err != nil {
		t.Fatal(err)
	}

	for name, allow := range map[string]bool{"rejected by default": false, "allowed": true} {
		t.Run(name, func(t *testing.T) {
			v := NewVerifier(&pool)
			if allow {
				v = v.WithCompromisedKeysAllowed()
			}
			verified, err := v.Verify(export)
			if err != nil {
				t.Fatal(err)
			}
			session := &verified.Session
			if session.PassiveAuthResult.Success != allow || errors.Is(session.PassiveAuthErr, passiveauth.ErrCertificateCompromised) == allow {
				t.Errorf("unexpected result: %+v, %v", session.PassiveAuthResult, session.PassiveAuthErr)
			}
			check := verified.Summary().PassiveAuth.CompromisedKeyCheck
			if check == nil || check.Status != compromisedkeys.STATUS_COMPROMISED {
				t.Errorf("the summary does not report the match: %+v", check)
			}
		})
	}
}
