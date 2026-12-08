package op_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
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

const providerRS256Issuer = "https://provider-rs256.local"

// rs256AssertionStorage serves one RSA public key and delegates the rest to the
// example storage, so a full Provider can be built without a database.
type rs256AssertionStorage struct {
	op.Storage
	key jose.JSONWebKey
}

func (s *rs256AssertionStorage) GetKeyByIDAndClientID(_ context.Context, _, _ string) (*jose.JSONWebKey, error) {
	return &s.key, nil
}

func newRS256ProviderStorage(t *testing.T, privateKey *rsa.PrivateKey) op.Storage {
	t.Helper()

	return &rs256AssertionStorage{
		Storage: storage.NewStorage(storage.NewUserStore(providerRS256Issuer)),
		key: jose.JSONWebKey{
			Key:       &privateKey.PublicKey,
			KeyID:     "rs256",
			Algorithm: string(jose.RS256),
		},
	}
}

func newRS256Assertion(t *testing.T, privateKey *rsa.PrivateKey) string {
	t.Helper()

	request := &oidc.JWTTokenRequest{
		Issuer:    "rs256-client",
		Subject:   "rs256-client",
		Audience:  oidc.Audience{providerRS256Issuer},
		IssuedAt:  oidc.FromTime(time.Now()),
		ExpiresAt: oidc.FromTime(time.Now().Add(time.Minute)),
	}
	payload, err := json.Marshal(request)
	require.NoError(t, err)

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: privateKey}, nil)
	require.NoError(t, err)
	object, err := signer.Sign(payload)
	require.NoError(t, err)
	assertion, err := object.CompactSerialize()
	require.NoError(t, err)
	return assertion
}

func newRS256Provider(t *testing.T, st op.Storage, opts ...op.Option) *op.Provider {
	t.Helper()

	provider, err := op.NewProvider(
		&op.Config{
			CryptoKey:               [32]byte{1, 2, 3},
			AuthMethodPrivateKeyJWT: true,
		},
		st,
		op.StaticIssuer(providerRS256Issuer),
		append([]op.Option{op.WithAllowInsecure()}, opts...)...,
	)
	require.NoError(t, err)
	return provider
}

// TestJWTProfileVerifierOptsDefault proves the Provider keeps the previous allow-list
// when no option is given.
func TestJWTProfileVerifierOptsDefault(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	st := newRS256ProviderStorage(t, privateKey)
	provider := newRS256Provider(t, st)

	ctx := op.ContextWithIssuer(context.Background(), providerRS256Issuer)
	verifier := provider.JWTProfileVerifier(ctx)

	// A nil list is what toJoseSignatureAlgorithms turns into RS256, ES256 and PS256.
	assert.Nil(t, verifier.SupportedSignAlgs)
	// The clock tolerance stays as it was.
	assert.Equal(t, time.Hour, verifier.MaxAgeIAT)
	assert.Equal(t, time.Second, verifier.Offset)
}

// TestJWTProfileVerifierOptsRS256 proves an RS256 assertion still verifies with and
// without the option.
func TestJWTProfileVerifierOptsRS256(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	st := newRS256ProviderStorage(t, privateKey)
	assertion := newRS256Assertion(t, privateKey)

	ctx := op.ContextWithIssuer(context.Background(), providerRS256Issuer)

	tests := []struct {
		name string
		opts []op.Option
	}{
		{
			name: "without the option",
		},
		{
			name: "with the option",
			opts: []op.Option{
				op.WithJWTProfileVerifierOpts(
					op.WithSupportedJWTProfileSigningAlgorithms(
						string(jose.RS256), string(jose.ES256), string(jose.PS256),
						string(jose.MLDSA44), string(jose.MLDSA65), string(jose.MLDSA87),
					),
				),
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			provider := newRS256Provider(t, st, tt.opts...)

			request, err := op.VerifyJWTAssertion(ctx, assertion, provider.JWTProfileVerifier(ctx))
			require.NoError(t, err)
			assert.Equal(t, "rs256-client", request.Issuer)
		})
	}
}
