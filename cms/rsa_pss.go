package cms

import (
	"bytes"
	"crypto/rsa"
	"encoding/asn1"
	"fmt"
	"math"
	"math/big"

	"github.com/gmrtd/gmrtd/oid"
)

func parsePSSParameters(parser Asn1Parser, der []byte) (asn1.ObjectIdentifier, *rsa.PSSOptions, error) {
	var params RsaSsaPssParams
	if err := parsePSSSequence(parser, der, &params); err != nil {
		return nil, nil, err
	}
	hash := params.HashAlgorithm
	if hash.Algorithm == nil {
		hash.Algorithm = oid.OidHashAlgorithmSHA1
	}
	if !supportedPSSHash(hash) {
		return nil, nil, fmt.Errorf("unsupported RSA-PSS hash algorithm %s", hash.Algorithm)
	}

	if err := validatePSSMask(parser, params.MaskGenAlgorithm, hash.Algorithm); err != nil {
		return nil, nil, err
	}
	if params.TrailerField != nil && params.TrailerField.Cmp(big.NewInt(1)) != 0 {
		return nil, nil, fmt.Errorf("unsupported RSA-PSS trailer field")
	}

	saltLength := 20 // RFC 4055 default, independent of the digest size.
	if salt := params.SaltLength; salt != nil {
		// Zero selects salt auto-detection in crypto/rsa. Only pass an exact length.
		if salt.Sign() <= 0 || !salt.IsInt64() || salt.Int64() > math.MaxInt {
			return nil, nil, fmt.Errorf("unsupported RSA-PSS salt length")
		}
		saltLength = int(salt.Int64())
	}
	return hash.Algorithm, &rsa.PSSOptions{SaltLength: saltLength}, nil
}

func validatePSSMask(parser Asn1Parser, mgf AlgorithmIdentifier, hash asn1.ObjectIdentifier) error {
	mgfHash := AlgorithmIdentifier{Algorithm: oid.OidHashAlgorithmSHA1}
	if mgf.Algorithm != nil {
		if !mgf.Algorithm.Equal(oid.OidMgf1) {
			return fmt.Errorf("unsupported RSA-PSS mask generation algorithm %s", mgf.Algorithm)
		}
		if err := parsePSSSequence(parser, mgf.Parameters.FullBytes, &mgfHash); err != nil {
			return err
		}
	}
	// crypto/rsa always uses the message hash for MGF1.
	if !mgfHash.Algorithm.Equal(hash) || !nullOrAbsent(mgfHash.Parameters) {
		return fmt.Errorf("unsupported RSA-PSS MGF1 hash (must match the message hash)")
	}
	return nil
}

func supportedPSSHash(hash AlgorithmIdentifier) bool {
	id := hash.Algorithm
	return nullOrAbsent(hash.Parameters) && (id.Equal(oid.OidHashAlgorithmSHA1) ||
		id.Equal(oid.OidHashAlgorithmSHA224) || id.Equal(oid.OidHashAlgorithmSHA256) ||
		id.Equal(oid.OidHashAlgorithmSHA384) || id.Equal(oid.OidHashAlgorithmSHA512))
}

func nullOrAbsent(params asn1.RawValue) bool {
	return len(params.FullBytes) == 0 || bytes.Equal(params.FullBytes, asn1.NullBytes)
}

func parsePSSSequence[T any](parser Asn1Parser, der []byte, out *T) error {
	if err := parser.ParseAsn1(der, false, out); err != nil {
		return fmt.Errorf("invalid RSA-PSS parameters: %w", err)
	}
	// encoding/asn1 silently skips extra fields inside a SEQUENCE or explicit tag.
	encoded, err := asn1.Marshal(*out)
	if err != nil || !bytes.Equal(encoded, der) {
		return fmt.Errorf("invalid RSA-PSS parameter encoding")
	}
	return nil
}
