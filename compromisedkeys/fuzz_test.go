package compromisedkeys_test

import (
	"math/big"
	"testing"

	"github.com/gmrtd/gmrtd/compromisedkeys"
	"github.com/gmrtd/gmrtd/internal/testsigner"
)

// FuzzCheck passes certificates to Check directly. In a read they have already been verified
// against a CSCA, but the key and the issuer name are still the issuer's data.
func FuzzCheck(f *testing.F) {
	list := defaultList(f)
	issuer := testsigner.Name(f, "CN", "CSCA")
	signer := testsigner.Issue(f, testsigner.Options{Issuer: issuer, Serial: serialNumber(f, listedSerial), PublicKey: &testsigner.ClosePrimesKey(f).PublicKey})
	listed := testsigner.Issue(f, testsigner.Options{Issuer: issuer, Serial: big.NewInt(7), PublicKey: listedKey(f)})
	f.Add(signer.Cert)
	f.Add(signer.CSCA)
	f.Add(listed.Cert)

	f.Fuzz(func(t *testing.T, der []byte) {
		result, err := list.Check([][]byte{der})
		if err != nil {
			return
		}
		if (result.Status == compromisedkeys.STATUS_NOT_LISTED) != (len(result.Matches) == 0) {
			t.Errorf("status %s with %d matches", result.Status, len(result.Matches))
		}
	})
}
