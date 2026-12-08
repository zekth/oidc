package oidc

import (
	"testing"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestToJoseSignatureAlgorithmsDefault(t *testing.T) {
	// The default list must not change: ML-DSA stays opt-in for every caller.
	got := toJoseSignatureAlgorithms(nil)
	assert.Equal(t, []jose.SignatureAlgorithm{jose.RS256, jose.ES256, jose.PS256}, got)
	assert.NotContains(t, got, jose.MLDSA44)
	assert.NotContains(t, got, jose.MLDSA65)
	assert.NotContains(t, got, jose.MLDSA87)
}

func TestToJoseSignatureAlgorithmsGiven(t *testing.T) {
	got := toJoseSignatureAlgorithms([]string{string(jose.MLDSA44), string(jose.RS256)})
	require.Len(t, got, 2)
	assert.Equal(t, jose.MLDSA44, got[0])
	assert.Equal(t, jose.RS256, got[1])
}
