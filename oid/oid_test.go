package oid

import (
	"bytes"
	"encoding/asn1"
	"testing"

	"github.com/gmrtd/gmrtd/utils"
)

func TestIsLdsSecurityObject(t *testing.T) {
	for _, tc := range []struct {
		id   asn1.ObjectIdentifier
		want bool
	}{
		{OidLdsSecurityObject, true},
		{OidLdsSecurityObjectLegacy, true},
		{OidLdsSecurityObjectSdu, true},
		{OidIdData, false},
		{OidSecurityObject, false},
	} {
		if got := IsLdsSecurityObject(tc.id); got != tc.want {
			t.Errorf("IsLdsSecurityObject(%s) = %t, want %t", tc.id, got, tc.want)
		}
	}
}

func TestOidHasPrefix(t *testing.T) {
	testCases := []struct {
		oid       asn1.ObjectIdentifier
		prefixOid asn1.ObjectIdentifier
		hasPrefix bool
	}{
		{
			// FALSE: oid matches prefixOid
			oid:       asn1.ObjectIdentifier{1, 2, 3, 4},
			prefixOid: asn1.ObjectIdentifier{1, 2, 3, 4},
			hasPrefix: false,
		},
		{
			// FALSE: oid shorter than prefixOid
			oid:       asn1.ObjectIdentifier{1, 2, 3},
			prefixOid: asn1.ObjectIdentifier{1, 2, 3, 4},
			hasPrefix: false,
		},
		{
			// TRUE: oid longer than prefixOid
			oid:       asn1.ObjectIdentifier{1, 2, 3, 4, 5},
			prefixOid: asn1.ObjectIdentifier{1, 2, 3, 4},
			hasPrefix: true,
		},
	}
	for _, tc := range testCases {
		hasPrefix := OidHasPrefix(tc.oid, tc.prefixOid)

		if hasPrefix != tc.hasPrefix {
			t.Errorf("OidHasPrefix result differs to expected (exp:%t, act:%t)", tc.hasPrefix, hasPrefix)
		}
	}
}

func TestOidBytes(t *testing.T) {
	var oid asn1.ObjectIdentifier = asn1.ObjectIdentifier{1, 2, 3, 4}

	var expBytes []byte = utils.HexToBytes("2a0304")

	actBytes := OidBytes(oid)

	if !bytes.Equal(expBytes, actBytes) {
		t.Errorf("OID bytes differ to expected (exp:%x, act:%x)", expBytes, actBytes)
	}
}

func TestOidBytesErr(t *testing.T) {
	// No need to check whether `recover()` is nil. Just turn off the panic.
	defer func() { _ = recover() }()

	var badOid asn1.ObjectIdentifier = nil

	tmpBytes := OidBytes(badOid)

	if len(tmpBytes) > 0 {
		t.Errorf("didn't expect any data for error case")
	}

	// Never reaches here if panic
	t.Errorf("expected panic, but didn't get")
}

func TestDecodeAsn1objectId(t *testing.T) {
	oidBytes := utils.HexToBytes("04007F00070202040202")

	expOidStr := "0.4.0.127.0.7.2.2.4.2.2"

	actOid := DecodeAsn1objectId(oidBytes)

	if actOid.String() != expOidStr {
		t.Errorf("ASN1 OID decode failure (Exp:%s, Act:%s)", expOidStr, actOid.String())
	}
}

func TestOidDesc(t *testing.T) {
	testCases := []struct {
		oid     asn1.ObjectIdentifier
		expDesc string
	}{
		{OidPaceEcdhGmAesCbcCmac128, "id-PACE-ECDH-GM-AES-CBC-CMAC-128"},
		{OidHashAlgorithmSHA256, "sha256"},
		{OidCountryName, "countryName"},
		{OidRsaEncryption, "rsaEncryption"},
		{OidEcdsaPlainSHA1, "ecdsa-plain-SHA1"},
		{OidEcdsaPlainSHA224, "ecdsa-plain-SHA224"},
		{OidEcdsaPlainSHA256, "ecdsa-plain-SHA256"},
		{OidEcdsaPlainSHA384, "ecdsa-plain-SHA384"},
		{OidEcdsaPlainSHA512, "ecdsa-plain-SHA512"},
		{OidEcdsaPlainRIPEMD160, "ecdsa-plain-RIPEMD160"},
		{asn1.ObjectIdentifier{9, 9, 9}, ""},
	}
	for _, tc := range testCases {
		actDesc := OidDesc(tc.oid)

		if actDesc != tc.expDesc {
			t.Errorf("OidDesc result differs (oid:%s, exp:%q, act:%q)", tc.oid, tc.expDesc, actDesc)
		}
	}
}

func TestOidDescStr(t *testing.T) {
	testCases := []struct {
		oidStr  string
		expDesc string
	}{
		{OidPaceEcdhGmAesCbcCmac128.String(), "id-PACE-ECDH-GM-AES-CBC-CMAC-128"},
		{OidHashAlgorithmSHA256.String(), "sha256"},
		{OidCountryName.String(), "countryName"},
		{OidRsaEncryption.String(), "rsaEncryption"},
		{"0.4.0.127.0.7.1.1.4.1.5", "ecdsa-plain-SHA512"},
		{"9.9.9", ""},
	}
	for _, tc := range testCases {
		actDesc := OidDescStr(tc.oidStr)

		if actDesc != tc.expDesc {
			t.Errorf("OidDescStr result differs (oidStr:%s, exp:%q, act:%q)", tc.oidStr, tc.expDesc, actDesc)
		}
	}
}

func TestDecodeAsn1objectIdErr(t *testing.T) {
	// No need to check whether `recover()` is nil. Just turn off the panic.
	defer func() { _ = recover() }()

	oidBytes := []byte{}

	actOid := DecodeAsn1objectId(oidBytes)

	if len(actOid) > 0 {
		t.Errorf("didn't expect any data for error case")
	}

	// Never reaches here if panic
	t.Errorf("expected panic, but didn't get")
}
