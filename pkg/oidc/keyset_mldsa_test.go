//go:build go1.27

package oidc

import (
	"crypto/mldsa"
	"testing"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAlgToKeyTypeMLDSA(t *testing.T) {
	key44, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	key65, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)

	tests := []struct {
		name string
		key  any
		alg  string
		want bool
	}{
		{
			name: "ML-DSA-44 key for ML-DSA-44",
			key:  key44.PublicKey(),
			alg:  string(jose.MLDSA44),
			want: true,
		},
		{
			name: "ML-DSA-65 key for ML-DSA-65",
			key:  key65.PublicKey(),
			alg:  string(jose.MLDSA65),
			want: true,
		},
		{
			// The parameter set is the only thing that identifies an ML-DSA algorithm.
			name: "ML-DSA-44 key for ML-DSA-65",
			key:  key44.PublicKey(),
			alg:  string(jose.MLDSA65),
			want: false,
		},
		{
			name: "ML-DSA-44 key for EdDSA",
			key:  key44.PublicKey(),
			alg:  string(jose.EdDSA),
			want: false,
		},
		{
			name: "zero value key",
			key:  &mldsa.PublicKey{},
			alg:  string(jose.MLDSA44),
			want: false,
		},
		{
			name: "nil key for ML-DSA-44",
			key:  (*mldsa.PublicKey)(nil),
			alg:  string(jose.MLDSA44),
			want: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, algToKeyType(tt.key, tt.alg))
		})
	}
}

func TestFindMatchingKeyMLDSA(t *testing.T) {
	key44, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	key65, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)

	keys := []jose.JSONWebKey{
		{KeyID: "44", Use: KeyUseSignature, Key: key44.PublicKey()},
		{KeyID: "65", Use: KeyUseSignature, Key: key65.PublicKey()},
	}

	key, err := FindMatchingKey("65", KeyUseSignature, string(jose.MLDSA65), keys...)
	require.NoError(t, err)
	assert.Equal(t, "65", key.KeyID)

	// A kid naming an ML-DSA-44 key must not match an ML-DSA-65 assertion.
	_, err = FindMatchingKey("44", KeyUseSignature, string(jose.MLDSA65), keys...)
	assert.ErrorIs(t, err, ErrKeyNone)
}
