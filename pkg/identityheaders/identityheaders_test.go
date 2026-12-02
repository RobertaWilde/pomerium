package identityheaders

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pomerium/pomerium/internal/httputil"
	"github.com/pomerium/pomerium/pkg/cryptutil"
)

func TestSignedIdentityHeaders(t *testing.T) {
	t.Parallel()

	privateJWK, publicJWK := newTestJWKs(t)
	issuer := "route.example.com"
	now := time.Unix(1_700_000_000, 0)
	signer, err := NewSigner(privateJWK, issuer, WithSignerClock(func() time.Time { return now }))
	require.NoError(t, err)
	verifier, err := NewVerifier(publicJWK, WithVerifierClock(func() time.Time { return now }))
	require.NoError(t, err)

	const (
		header = "x-pomerium-claim-email"
		value  = "user@example.com"
	)

	signature, err := signer.Sign(header, value)
	require.NoError(t, err)
	require.NoError(t, verifier.Verify(header, value, signature))

	headers := http.Header{}
	headers.Set(header, value)
	headers.Set(httputil.PomeriumJWTHeaderSignatureName(header), signature)
	assert.ErrorIs(t, verifier.VerifyRequest(headers), ErrReplayedHeader,
		"the same signed header must not be accepted twice")
}

func TestIdentityHeaderForgeryRejected(t *testing.T) {
	t.Parallel()

	privateJWK, publicJWK := newTestJWKs(t)
	issuer := "route.example.com"
	now := time.Unix(1_700_000_000, 0)
	signer, err := NewSigner(privateJWK, issuer, WithSignerClock(func() time.Time { return now }))
	require.NoError(t, err)

	const (
		header = "x-pomerium-claim-email"
		value  = "user@example.com"
	)
	validSignature, err := signer.Sign(header, value)
	require.NoError(t, err)

	t.Run("directly setting an identity header without a signature", func(t *testing.T) {
		t.Parallel()

		verifier, err := NewVerifier(publicJWK, WithVerifierClock(func() time.Time { return now }))
		require.NoError(t, err)

		headers := http.Header{}
		headers.Set(header, value)
		err = verifier.VerifyRequest(headers)
		require.ErrorIs(t, err, ErrUnsignedHeader)
	})

	t.Run("modifying the signature", func(t *testing.T) {
		t.Parallel()

		verifier, err := NewVerifier(publicJWK, WithVerifierClock(func() time.Time { return now }))
		require.NoError(t, err)

		parts := strings.Split(validSignature, ".")
		require.Len(t, parts, 3)
		parts[2] = flipSignature(parts[2])
		modifiedSignature := strings.Join(parts, ".")

		err = verifier.Verify(header, value, modifiedSignature)
		require.ErrorIs(t, err, ErrInvalidSignature)
	})

	t.Run("modifying the signed value", func(t *testing.T) {
		t.Parallel()

		verifier, err := NewVerifier(publicJWK, WithVerifierClock(func() time.Time { return now }))
		require.NoError(t, err)

		err = verifier.Verify(header, "attacker@example.com", validSignature)
		require.ErrorIs(t, err, ErrInvalidSignature)
	})

	t.Run("replaying an old signed header", func(t *testing.T) {
		t.Parallel()

		oldSigner, err := NewSigner(
			privateJWK,
			issuer,
			WithSignerClock(func() time.Time { return now.Add(-2 * DefaultTTL) }),
		)
		require.NoError(t, err)
		oldSignature, err := oldSigner.Sign(header, value)
		require.NoError(t, err)

		verifier, err := NewVerifier(publicJWK, WithVerifierClock(func() time.Time { return now }))
		require.NoError(t, err)

		err = verifier.Verify(header, value, oldSignature)
		require.ErrorIs(t, err, ErrInvalidSignature)
		assert.Contains(t, err.Error(), "expired")
	})

	t.Run("replaying a captured header", func(t *testing.T) {
		t.Parallel()

		verifier, err := NewVerifier(publicJWK, WithVerifierClock(func() time.Time { return now }))
		require.NoError(t, err)

		require.NoError(t, verifier.Verify(header, value, validSignature))
		err = verifier.Verify(header, value, validSignature)
		require.ErrorIs(t, err, ErrReplayedHeader)
	})
}

func TestVerifyRequestRejectsUnsignedClaimHeaders(t *testing.T) {
	t.Parallel()

	privateJWK, publicJWK := newTestJWKs(t)
	now := time.Unix(1_700_000_000, 0)
	signer, err := NewSigner(privateJWK, "route.example.com", WithSignerClock(func() time.Time { return now }))
	require.NoError(t, err)
	verifier, err := NewVerifier(publicJWK, WithVerifierClock(func() time.Time { return now }))
	require.NoError(t, err)

	headers := http.Header{}
	headers.Set("x-pomerium-claim-email", "user@example.com")
	headers.Set("x-pomerium-claim-groups", "admins")

	signature, err := signer.Sign("x-pomerium-claim-email", "user@example.com")
	require.NoError(t, err)
	headers.Set(httputil.PomeriumJWTHeaderSignatureName("x-pomerium-claim-email"), signature)

	err = verifier.VerifyRequest(headers)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrUnsignedHeader)
	assert.True(t, errors.Is(err, ErrUnsignedHeader))
}

func TestVerifyAssertion(t *testing.T) {
	t.Parallel()

	privateJWK, publicJWK := newTestJWKs(t)
	now := time.Unix(1_700_000_000, 0)
	signer, err := NewSigner(privateJWK, "route.example.com", WithSignerClock(func() time.Time { return now }))
	require.NoError(t, err)
	verifier, err := NewVerifier(publicJWK, WithVerifierClock(func() time.Time { return now }))
	require.NoError(t, err)

	assertion, err := signer.Sign(httputil.HeaderPomeriumJWTAssertion, "")
	require.NoError(t, err)
	require.NoError(t, verifier.VerifyAssertion(assertion))

	// A second use is a replay.
	assert.ErrorIs(t, verifier.VerifyAssertion(assertion), ErrReplayedHeader)

	// Tampering with the signature is rejected.
	parts := strings.Split(assertion, ".")
	require.Len(t, parts, 3)
	parts[2] = flipSignature(parts[2])
	assert.ErrorIs(t, verifier.VerifyAssertion(strings.Join(parts, ".")), ErrInvalidSignature)

	// An unsigned assertion (alg=none) is rejected by the parser.
	assert.ErrorIs(t, verifier.VerifyAssertion("eyJhbGciOiJub25lIn0.e30."), ErrInvalidSignature)
}

func newTestJWKs(t testing.TB) (privateJWK, publicJWK *jose.JSONWebKey) {
	t.Helper()

	signingKey, err := cryptutil.NewSigningKey()
	require.NoError(t, err)
	encodedSigningKey, err := cryptutil.EncodePrivateKey(signingKey)
	require.NoError(t, err)
	privateJWK, err = cryptutil.PrivateJWKFromBytes(encodedSigningKey)
	require.NoError(t, err)
	publicJWK, err = cryptutil.PublicJWKFromBytes(encodedSigningKey)
	require.NoError(t, err)
	return privateJWK, publicJWK
}

func flipSignature(signature string) string {
	if signature == "" {
		return "A"
	}
	if signature[0] == 'A' {
		return "B" + signature[1:]
	}
	return "A" + signature[1:]
}
