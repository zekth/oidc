//go:build !go1.27

package oidc

// mldsaKeyMatchesAlg always reports false before Go 1.27,
// because crypto/mldsa does not exist there and so no ML-DSA key can be held.
func mldsaKeyMatchesAlg(_ any, _ string) bool {
	return false
}
