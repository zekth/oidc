//go:build go1.27

package op_test

import (
	"context"
	"crypto/mldsa"
	"encoding/json"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/zitadel/oidc/v3/example/server/storage"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

const providerJWTProfileIssuer = "https://provider-mldsa.local"

// mldsaAssertionStorage serves one ML-DSA public key and delegates the rest to the
// example storage, so a full Provider can be built without a database.
type mldsaAssertionStorage struct {
	op.Storage
	key jose.JSONWebKey
}

func (s *mldsaAssertionStorage) GetKeyByIDAndClientID(_ context.Context, _, _ string) (*jose.JSONWebKey, error) {
	return &s.key, nil
}

func newProviderJWTProfileStorage(t *testing.T, publicKey *mldsa.PublicKey) op.Storage {
	t.Helper()

	return &mldsaAssertionStorage{
		Storage: storage.NewStorage(storage.NewUserStore(providerJWTProfileIssuer)),
		key: jose.JSONWebKey{
			Key:       publicKey,
			KeyID:     "mldsa",
			Algorithm: string(jose.MLDSA44),
		},
	}
}

func newProviderJWTProfileAssertion(t *testing.T, privateKey *mldsa.PrivateKey) string {
	t.Helper()

	request := &oidc.JWTTokenRequest{
		Issuer:    "mldsa-client",
		Subject:   "mldsa-client",
		Audience:  oidc.Audience{providerJWTProfileIssuer},
		IssuedAt:  oidc.FromTime(time.Now()),
		ExpiresAt: oidc.FromTime(time.Now().Add(time.Minute)),
	}
	payload, err := json.Marshal(request)
	require.NoError(t, err)

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.MLDSA44, Key: privateKey}, nil)
	require.NoError(t, err)
	object, err := signer.Sign(payload)
	require.NoError(t, err)
	assertion, err := object.CompactSerialize()
	require.NoError(t, err)
	return assertion
}

func newProviderWithJWTProfileOpts(t *testing.T, st op.Storage, opts ...op.Option) *op.Provider {
	t.Helper()

	provider, err := op.NewProvider(
		&op.Config{
			CryptoKey:               [32]byte{1, 2, 3},
			AuthMethodPrivateKeyJWT: true,
		},
		st,
		op.StaticIssuer(providerJWTProfileIssuer),
		append([]op.Option{op.WithAllowInsecure()}, opts...)...,
	)
	require.NoError(t, err)
	return provider
}

// TestJWTProfileVerifierOpts proves the Provider option reaches the verifier that the
// Provider builds itself, which is the one every JWT Profile grant uses.
func TestJWTProfileVerifierOpts(t *testing.T) {
	privateKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	otherKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)

	st := newProviderJWTProfileStorage(t, privateKey.PublicKey())
	mldsaAssertion := newProviderJWTProfileAssertion(t, privateKey)
	wrongKeyAssertion := newProviderJWTProfileAssertion(t, otherKey)

	ctx := op.ContextWithIssuer(context.Background(), providerJWTProfileIssuer)

	allowMLDSA := op.WithJWTProfileVerifierOpts(
		op.WithSupportedJWTProfileSigningAlgorithms(
			string(jose.RS256), string(jose.ES256), string(jose.PS256),
			string(jose.MLDSA44), string(jose.MLDSA65), string(jose.MLDSA87),
		),
	)

	t.Run("without the option the Provider rejects ML-DSA", func(t *testing.T) {
		provider := newProviderWithJWTProfileOpts(t, st)

		_, err := op.VerifyJWTAssertion(ctx, mldsaAssertion, provider.JWTProfileVerifier(ctx))
		assert.ErrorIs(t, err, oidc.ErrSignatureUnsupportedAlg)
	})

	t.Run("with the option the Provider accepts ML-DSA", func(t *testing.T) {
		provider := newProviderWithJWTProfileOpts(t, st, allowMLDSA)

		request, err := op.VerifyJWTAssertion(ctx, mldsaAssertion, provider.JWTProfileVerifier(ctx))
		require.NoError(t, err)
		assert.Equal(t, "mldsa-client", request.Issuer)
	})

	t.Run("with the option a signature from another key is still rejected", func(t *testing.T) {
		provider := newProviderWithJWTProfileOpts(t, st, allowMLDSA)

		_, err := op.VerifyJWTAssertion(ctx, wrongKeyAssertion, provider.JWTProfileVerifier(ctx))
		assert.ErrorIs(t, err, oidc.ErrSignatureInvalid)
	})
}
