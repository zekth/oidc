package crypto

import (
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/base64"
	"errors"
	"fmt"
	"hash"
	"io"

	jose "github.com/go-jose/go-jose/v4"
)

var ErrUnsupportedAlgorithm = errors.New("unsupported signing algorithm")

func GetHashAlgorithm(sigAlgorithm jose.SignatureAlgorithm) (hash.Hash, error) {
	switch sigAlgorithm {
	case jose.RS256, jose.ES256, jose.PS256:
		return sha256.New(), nil
	case jose.RS384, jose.ES384, jose.PS384:
		return sha512.New384(), nil
	case jose.RS512, jose.ES512, jose.PS512:
		return sha512.New(), nil

	// There is no published spec for this yet, but we have confirmation it will get published.
	// There is consensus here: https://bitbucket.org/openid/connect/issues/1125/_hash-algorithm-for-eddsa-id-tokens
	// Currently Go and go-jose only supports the ed25519 curve key for EdDSA, so we can safely assume sha512 here.
	// It is unlikely ed448 will ever be supported: https://github.com/golang/go/issues/29390
	case jose.EdDSA:
		return sha512.New(), nil

	// An algorithm that needs an XOF has no hash.Hash, so use GetXOFHashAlgorithm instead.
	default:
		return nil, fmt.Errorf("%w: %q", ErrUnsupportedAlgorithm, sigAlgorithm)
	}
}

// GetXOFHashAlgorithm returns the extendable-output function and its output length in bytes
// for a signature algorithm that JWA defines with an XOF rather than a fixed hash.
//
// ok is false for every algorithm that GetHashAlgorithm accepts.
func GetXOFHashAlgorithm(sigAlgorithm jose.SignatureAlgorithm) (xof func() hash.XOF, outLen int, ok bool) {
	// The OIDC Token Hash Algorithm Implementer's Guide assigns SHAKE256 with a 64 byte
	// output to ML-DSA. OIDC Core 3.1.3.6 keeps the left-most half, which is the first
	// 32 bytes, so the caller asks for 64 bytes and encodes only the first 32.
	// The hash depends on the algorithm family, not on the ML-DSA parameter set.
	switch sigAlgorithm {
	case jose.MLDSA44, jose.MLDSA65, jose.MLDSA87:
		return func() hash.XOF { return sha3.NewSHAKE256() }, 64, true
	default:
		return nil, 0, false
	}
}

func HashString(hash hash.Hash, s string, firstHalf bool) string {
	if hash == nil {
		return s
	}
	//nolint:errcheck
	hash.Write([]byte(s))
	size := hash.Size()
	if firstHalf {
		size = size / 2
	}
	sum := hash.Sum(nil)[:size]
	return base64.RawURLEncoding.EncodeToString(sum)
}

// HashStringXOF is the GetXOFHashAlgorithm counterpart of HashString.
// It writes s into a new XOF and base64url-encodes the first half or all of outLen bytes.
func HashStringXOF(xof func() hash.XOF, outLen int, s string, firstHalf bool) string {
	if xof == nil {
		return s
	}
	h := xof()
	//nolint:errcheck
	h.Write([]byte(s))
	if firstHalf {
		outLen = outLen / 2
	}
	sum := make([]byte, outLen)
	//nolint:errcheck // SHAKE produces outLen bytes for any outLen.
	io.ReadFull(h, sum)
	return base64.RawURLEncoding.EncodeToString(sum)
}
