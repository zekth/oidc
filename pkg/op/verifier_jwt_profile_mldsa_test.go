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

	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

const (
	mldsaClientID = "mldsa-client"
	mldsaIssuer   = "https://mldsa.local"
)

// mldsaKeyStorage returns one fixed ML-DSA public key.
type mldsaKeyStorage struct {
	key jose.JSONWebKey
}

func (s mldsaKeyStorage) GetKeyByIDAndClientID(_ context.Context, _, _ string) (*jose.JSONWebKey, error) {
	return &s.key, nil
}

func newMLDSAAssertion(t *testing.T, privateKey *mldsa.PrivateKey) string {
	t.Helper()

	request := &oidc.JWTTokenRequest{
		Issuer:    mldsaClientID,
		Subject:   mldsaClientID,
		Audience:  oidc.Audience{mldsaIssuer},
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

func TestJWTProfileVerifierMLDSA(t *testing.T) {
	privateKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	otherKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)

	storage := mldsaKeyStorage{key: jose.JSONWebKey{
		Key:       privateKey.PublicKey(),
		KeyID:     "mldsa",
		Algorithm: string(jose.MLDSA44),
	}}

	assertion := newMLDSAAssertion(t, privateKey)
	wrongKeyAssertion := newMLDSAAssertion(t, otherKey)

	t.Run("default list rejects ML-DSA", func(t *testing.T) {
		verifier := op.NewJWTProfileVerifier(storage, mldsaIssuer, time.Minute, 0)
		_, err := op.VerifyJWTAssertion(context.Background(), assertion, verifier)
		assert.ErrorIs(t, err, oidc.ErrSignatureUnsupportedAlg)
	})

	t.Run("option accepts ML-DSA", func(t *testing.T) {
		verifier := op.NewJWTProfileVerifier(storage, mldsaIssuer, time.Minute, 0,
			op.WithSupportedJWTProfileSigningAlgorithms(string(jose.MLDSA44)),
		)
		request, err := op.VerifyJWTAssertion(context.Background(), assertion, verifier)
		require.NoError(t, err)
		assert.Equal(t, mldsaClientID, request.Issuer)
	})

	t.Run("option rejects a signature from another key", func(t *testing.T) {
		verifier := op.NewJWTProfileVerifier(storage, mldsaIssuer, time.Minute, 0,
			op.WithSupportedJWTProfileSigningAlgorithms(string(jose.MLDSA44)),
		)
		_, err := op.VerifyJWTAssertion(context.Background(), wrongKeyAssertion, verifier)
		assert.ErrorIs(t, err, oidc.ErrSignatureInvalid)
	})
}
