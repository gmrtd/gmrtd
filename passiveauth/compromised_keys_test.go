package passiveauth

import (
	"crypto/rsa"
	"errors"
	"math/big"
	"testing"

	"github.com/gmrtd/gmrtd/cms"
	"github.com/gmrtd/gmrtd/compromisedkeys"
	"github.com/gmrtd/gmrtd/document"
	"github.com/gmrtd/gmrtd/internal/testsigner"
)

func issue(t *testing.T, pool *cms.GenericCertPool, key *rsa.PrivateKey) *testsigner.Signer {
	t.Helper()
	signer := testsigner.Issue(t, testsigner.Options{
		Issuer: testsigner.Name(t, "UT", "Test CSCA"), Serial: big.NewInt(7), PublicKey: &key.PublicKey})
	if err := pool.Add(signer.CSCA); err != nil {
		t.Fatal(err)
	}
	return signer
}

func TestPassiveAuthCompromisedKeys(t *testing.T) {
	strong, weak := testsigner.StrongKey(t), testsigner.ClosePrimesKey(t)

	testCases := []struct {
		name            string
		sodKey          *rsa.PrivateKey
		cardSecurityKey *rsa.PrivateKey // nil for no EF.CardSecurity
		wantStatus      compromisedkeys.Status
	}{
		{"no compromised key", strong, strong, compromisedkeys.STATUS_NOT_LISTED},
		{"EF.SOD signer", weak, nil, compromisedkeys.STATUS_COMPROMISED},
		{"EF.CardSecurity signer", strong, weak, compromisedkeys.STATUS_COMPROMISED},
		{"both signers", weak, weak, compromisedkeys.STATUS_COMPROMISED},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var pool cms.GenericCertPool
			var doc document.Document
			var err error
			if doc.Mf.Lds1.Sod, err = document.NewSOD(issue(t, &pool, tc.sodKey).SOD(t, tc.sodKey, nil)); err != nil {
				t.Fatal(err)
			}
			if tc.cardSecurityKey != nil {
				doc.Mf.CardSecurity = issue(t, &pool, tc.cardSecurityKey).CardSecurity(t, tc.cardSecurityKey)
			}
			compromised := tc.wantStatus == compromisedkeys.STATUS_COMPROMISED

			result, err := PassiveAuth(&doc, &pool)
			if errors.Is(err, ErrCertificateCompromised) != compromised || (err != nil) != compromised {
				t.Errorf("unexpected error: %v", err)
			}
			checkCompromisedResult(t, result, !compromised, tc.wantStatus)

			result, err = PassiveAuthWithConfig(&doc, &pool, Config{AllowCompromisedKeys: true})
			if err != nil {
				t.Errorf("unexpected error with compromised keys allowed: %v", err)
			}
			checkCompromisedResult(t, result, true, tc.wantStatus)
		})
	}
}

func checkCompromisedResult(t *testing.T, result *document.PassiveAuthResult, wantSuccess bool, wantStatus compromisedkeys.Status) {
	t.Helper()
	if result.Success != wantSuccess {
		t.Errorf("success is %t, want %t", result.Success, wantSuccess)
	}
	if result.CompromisedKeyCheck == nil || result.CompromisedKeyCheck.Status != wantStatus {
		t.Errorf("check is %+v, want status %s", result.CompromisedKeyCheck, wantStatus)
	}
}

// An EF.CardSecurity that does not verify must not hide the match for EF.SOD, and allowing
// compromised keys must not allow anything else.
func TestPassiveAuthCompromisedKeyWithInvalidCardSecurity(t *testing.T) {
	weak := testsigner.ClosePrimesKey(t)
	var pool, untrusted cms.GenericCertPool
	var doc document.Document
	var err error
	if doc.Mf.Lds1.Sod, err = document.NewSOD(issue(t, &pool, weak).SOD(t, weak, nil)); err != nil {
		t.Fatal(err)
	}
	doc.Mf.CardSecurity = issue(t, &untrusted, weak).CardSecurity(t, weak)

	result, err := PassiveAuthWithConfig(&doc, &pool, Config{AllowCompromisedKeys: true})
	if err == nil || errors.Is(err, ErrCertificateCompromised) {
		t.Errorf("expected EF.CardSecurity to fail verification, got %v", err)
	}
	checkCompromisedResult(t, result, false, compromisedkeys.STATUS_COMPROMISED)
}

// Before the chain verifies, a certificate is only what the chip supplied.
func TestPassiveAuthCompromisedKeyUnverifiedChain(t *testing.T) {
	weak := testsigner.ClosePrimesKey(t)
	var pool, untrusted cms.GenericCertPool
	issue(t, &pool, weak)
	var doc document.Document
	var err error
	if doc.Mf.Lds1.Sod, err = document.NewSOD(issue(t, &untrusted, weak).SOD(t, weak, nil)); err != nil {
		t.Fatal(err)
	}

	result, err := PassiveAuth(&doc, &pool)
	if err == nil || errors.Is(err, ErrCertificateCompromised) || result.CompromisedKeyCheck != nil {
		t.Errorf("unexpected result for an untrusted signer: %+v, %v", result, err)
	}
}
