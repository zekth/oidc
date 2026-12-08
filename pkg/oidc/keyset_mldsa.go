//go:build go1.27

package oidc

import (
	"crypto/mldsa"

	jose "github.com/go-jose/go-jose/v4"
)

// mldsaKeyMatchesAlg reports whether key is an ML-DSA public key for the requested algorithm.
//
// An AKP JWK carries no "crv", so the parameter set of the key is the only thing
// that identifies the algorithm. A key of another parameter set must not match.
func mldsaKeyMatchesAlg(key any, alg string) bool {
	publicKey, ok := key.(*mldsa.PublicKey)
	if !ok {
		return false
	}
	// A nil or zero value key panics on Parameters(), so reject it here.
	if publicKey == nil || *publicKey == (mldsa.PublicKey{}) {
		return false
	}
	params, ok := mldsaParamsForAlg(jose.SignatureAlgorithm(alg))
	return ok && params == publicKey.Parameters()
}

func mldsaParamsForAlg(alg jose.SignatureAlgorithm) (mldsa.Parameters, bool) {
	switch alg {
	case jose.MLDSA44:
		return mldsa.MLDSA44(), true
	case jose.MLDSA65:
		return mldsa.MLDSA65(), true
	case jose.MLDSA87:
		return mldsa.MLDSA87(), true
	default:
		return mldsa.Parameters{}, false
	}
}
