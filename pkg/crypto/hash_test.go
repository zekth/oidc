package crypto_test

import (
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/base64"
	"testing"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	zcrypto "github.com/zitadel/oidc/v3/pkg/crypto"
)

func TestGetHashAlgorithm(t *testing.T) {
	tests := []struct {
		name      string
		algorithm jose.SignatureAlgorithm
		want      int
		wantErr   error
	}{
		{
			name:      "RS256",
			algorithm: jose.RS256,
			want:      sha256.Size,
		},
		{
			name:      "ES384",
			algorithm: jose.ES384,
			want:      sha512.Size384,
		},
		{
			name:      "EdDSA",
			algorithm: jose.EdDSA,
			want:      sha512.Size,
		},
		{
			// ML-DSA needs an XOF, so GetHashAlgorithm must not hand out a fixed hash.
			name:      "ML-DSA-44",
			algorithm: jose.MLDSA44,
			wantErr:   zcrypto.ErrUnsupportedAlgorithm,
		},
		{
			name:      "ML-DSA-65",
			algorithm: jose.MLDSA65,
			wantErr:   zcrypto.ErrUnsupportedAlgorithm,
		},
		{
			name:      "ML-DSA-87",
			algorithm: jose.MLDSA87,
			wantErr:   zcrypto.ErrUnsupportedAlgorithm,
		},
		{
			// An algorithm outside both tables must stay unsupported.
			name:      "bogus",
			algorithm: jose.SignatureAlgorithm("bogus"),
			wantErr:   zcrypto.ErrUnsupportedAlgorithm,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := zcrypto.GetHashAlgorithm(tt.algorithm)
			assert.ErrorIs(t, err, tt.wantErr)
			if tt.wantErr != nil {
				assert.Nil(t, got)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got.Size())
		})
	}
}

func TestGetXOFHashAlgorithm(t *testing.T) {
	for _, algorithm := range []jose.SignatureAlgorithm{jose.MLDSA44, jose.MLDSA65, jose.MLDSA87} {
		t.Run(string(algorithm), func(t *testing.T) {
			xof, outLen, ok := zcrypto.GetXOFHashAlgorithm(algorithm)
			require.True(t, ok)
			assert.NotNil(t, xof)
			// The OIDC Token Hash Algorithm Implementer's Guide names a 64 byte output.
			assert.Equal(t, 64, outLen)
		})
	}

	t.Run("fixed hash algorithms", func(t *testing.T) {
		for _, algorithm := range []jose.SignatureAlgorithm{jose.RS256, jose.ES384, jose.EdDSA} {
			xof, outLen, ok := zcrypto.GetXOFHashAlgorithm(algorithm)
			assert.False(t, ok, algorithm)
			assert.Nil(t, xof)
			assert.Zero(t, outLen)
		}
	})

	t.Run("bogus", func(t *testing.T) {
		xof, outLen, ok := zcrypto.GetXOFHashAlgorithm(jose.SignatureAlgorithm("bogus"))
		assert.False(t, ok)
		assert.Nil(t, xof)
		assert.Zero(t, outLen)
	})
}

func TestHashStringXOFMLDSA(t *testing.T) {
	const accessToken = "an-access-token-value"

	// Derived independently of the code under test: SHAKE256 with a 64 byte output, then
	// the left-most half that OIDC Core 3.1.3.6 keeps.
	want := base64.RawURLEncoding.EncodeToString(sha3.SumSHAKE256([]byte(accessToken), 64)[:32])
	assert.Equal(t, "5KIy0GtWuM1dFAVBO_j-KFyI-A2XrLl2rLkLCh4eEoE", want)
	require.Len(t, want, 43)

	for _, algorithm := range []jose.SignatureAlgorithm{jose.MLDSA44, jose.MLDSA65, jose.MLDSA87} {
		t.Run(string(algorithm), func(t *testing.T) {
			xof, outLen, ok := zcrypto.GetXOFHashAlgorithm(algorithm)
			require.True(t, ok)

			got := zcrypto.HashStringXOF(xof, outLen, accessToken, true)
			assert.Equal(t, want, got)
			assert.Len(t, got, 43)

			// A SHA-512 fallback has the same 43 characters, so compare the value too.
			digest := sha512.Sum512([]byte(accessToken))
			assert.NotEqual(t, base64.RawURLEncoding.EncodeToString(digest[:sha512.Size/2]), got)
		})
	}

	t.Run("whole output", func(t *testing.T) {
		xof, outLen, ok := zcrypto.GetXOFHashAlgorithm(jose.MLDSA44)
		require.True(t, ok)

		// firstHalf false encodes all 64 bytes: 64 bytes are 86 base64url characters.
		got := zcrypto.HashStringXOF(xof, outLen, accessToken, false)
		assert.Equal(t, base64.RawURLEncoding.EncodeToString(sha3.SumSHAKE256([]byte(accessToken), 64)), got)
		assert.Len(t, got, 86)
	})

	t.Run("nil xof returns the input", func(t *testing.T) {
		assert.Equal(t, accessToken, zcrypto.HashStringXOF(nil, 0, accessToken, true))
	})
}

func TestHashStringExistingAlgorithmsUnchanged(t *testing.T) {
	// These are the at_hash values the OIDC Token Hash Algorithm Implementer's Guide lists
	// for this exact access token, so they pin the existing algorithms against the spec.
	const accessToken = "YmJiZTAwYmYtMzgyOC00NzhkLTkyOTItNjJjNDM3MGYzOWIy9sFhvH8K_x8UIHj1osisS57f5DduL"

	assert.Equal(t, "xsZZrUssMXjL3FBlzoSh2g", zcrypto.HashString(sha256.New(), accessToken, true))
	assert.Equal(t, "p2LHG4H-8pYDc0hyVOo3iIHvZJUqe9tbj3jESOuXbkY", zcrypto.HashString(sha512.New(), accessToken, true))
}
