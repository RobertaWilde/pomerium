// Package identityheaders signs and verifies the identity headers that Pomerium
// passes to upstream applications.
//
// Every generated X-Pomerium-Claim-* header has a companion
// X-Pomerium-Claim-*-Sig header containing a compact JWT. The JWT is signed
// with the same key published by Pomerium's JWKS endpoint and binds the header
// name, value, issuance time, expiry, and a unique jti. Consumers should verify
// the signature and freshness before trusting the corresponding claim header.
package identityheaders

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/google/uuid"

	"github.com/pomerium/pomerium/internal/httputil"
	"github.com/pomerium/pomerium/pkg/cryptutil"
)

const (
	// DefaultTTL is how long a signed identity header is valid.
	DefaultTTL = 5 * time.Minute
)

// ErrUnsignedHeader is returned when an identity header has no signature.
var ErrUnsignedHeader = errors.New("identity header is not signed")

// ErrInvalidSignature is returned when a signed identity header does not verify.
var ErrInvalidSignature = errors.New("identity header signature is invalid")

// ErrReplayedHeader is returned when a signed identity header has already been used.
var ErrReplayedHeader = errors.New("identity header has already been used")

// Claims are the claims included in a per-header identity signature.
type Claims struct {
	Header string `json:"hdr"`
	Value  string `json:"val"`
	jwt.Claims
}

// Signer signs identity headers with an existing Pomerium signing key.
type Signer struct {
	signer jose.Signer
	issuer string
	now    func() time.Time
	ttl    time.Duration
}

// SignerOption customizes a Signer.
type SignerOption func(*Signer)

// WithSignerClock overrides the clock used to timestamp signatures.
func WithSignerClock(now func() time.Time) SignerOption {
	return func(s *Signer) {
		s.now = now
	}
}

// WithSignerTTL overrides how long generated signatures are valid.
func WithSignerTTL(ttl time.Duration) SignerOption {
	return func(s *Signer) {
		s.ttl = ttl
	}
}

// NewSigner creates a signer from a private signing key.
func NewSigner(key *jose.JSONWebKey, issuer string, options ...SignerOption) (*Signer, error) {
	if key == nil || key.Key == nil {
		return nil, errors.New("missing signing key")
	}

	alg := jose.SignatureAlgorithm(key.Algorithm)
	if alg == "" {
		var err error
		alg, err = cryptutil.SignatureAlgorithmForKey(key.Key)
		if err != nil {
			return nil, err
		}
	}

	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: alg, Key: key.Key},
		new(jose.SignerOptions).
			WithType("JWT").
			WithHeader("kid", key.KeyID).
			WithHeader("alg", string(alg)),
	)
	if err != nil {
		return nil, err
	}

	s := &Signer{
		signer: signer,
		issuer: issuer,
		now:    time.Now,
		ttl:    DefaultTTL,
	}
	for _, option := range options {
		option(s)
	}
	return s, nil
}

// Sign signs a single identity header name/value pair.
func (s *Signer) Sign(headerName, value string) (string, error) {
	now := s.now()
	claims := Claims{
		Header: normalizeHeaderName(headerName),
		Value:  value,
		Claims: jwt.Claims{
			Issuer:   s.issuer,
			Audience: jwt.Audience{s.issuer},
			IssuedAt: jwt.NewNumericDate(now),
			Expiry:   jwt.NewNumericDate(now.Add(s.ttl)),
			ID:       uuid.NewString(),
		},
	}
	return jwt.Signed(s.signer).Claims(claims).Serialize()
}

// SignHeaders adds a signature header for each identity header in headers.
// Only headers in identityHeaderNames are signed. Existing signature headers
// are left untouched; callers should clear them first when handling input from
// an untrusted request.
func (s *Signer) SignHeaders(headers http.Header, identityHeaderNames []string) error {
	for _, headerName := range identityHeaderNames {
		value := headers.Get(headerName)
		signature, err := s.Sign(headerName, value)
		if err != nil {
			return fmt.Errorf("sign %s: %w", headerName, err)
		}
		headers.Set(httputil.PomeriumJWTHeaderSignatureName(headerName), signature)
	}
	return nil
}

// Verifier verifies signed identity headers with a Pomerium public key.
// Reuse a single Verifier per process so its replay cache can reject reused
// signatures.
type Verifier struct {
	key    *jose.JSONWebKey
	now    func() time.Time
	ttl    time.Duration
	replay *replayCache
}

// VerifierOption customizes a Verifier.
type VerifierOption func(*Verifier)

// WithVerifierClock overrides the clock used to verify signatures.
func WithVerifierClock(now func() time.Time) VerifierOption {
	return func(v *Verifier) {
		v.now = now
	}
}

// WithVerifierTTL sets the maximum accepted age of a signature.
func WithVerifierTTL(ttl time.Duration) VerifierOption {
	return func(v *Verifier) {
		v.ttl = ttl
	}
}

// NewVerifier creates a verifier from a signing key. The key may be private or
// public; only the public part is retained.
func NewVerifier(key *jose.JSONWebKey, options ...VerifierOption) (*Verifier, error) {
	if key == nil || key.Key == nil {
		return nil, errors.New("missing verification key")
	}

	publicKey := key.Public()
	v := &Verifier{
		key:    &publicKey,
		now:    time.Now,
		ttl:    DefaultTTL,
		replay: newReplayCache(),
	}
	for _, option := range options {
		option(v)
	}
	return v, nil
}

// Verify verifies one signed identity header.
func (v *Verifier) Verify(headerName, value, signature string) error {
	if signature == "" {
		return ErrUnsignedHeader
	}

	claims, err := v.parse(signature)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidSignature, err)
	}
	if claims.Header != normalizeHeaderName(headerName) || claims.Value != value {
		return fmt.Errorf("%w: signed header does not match the request header", ErrInvalidSignature)
	}

	now := v.now()
	if claims.Expiry == nil || claims.IssuedAt == nil {
		return fmt.Errorf("%w: missing exp or iat claim", ErrInvalidSignature)
	}
	if err := claims.ValidateWithLeeway(jwt.Expected{Time: now}, 0); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidSignature, err)
	}
	if now.Sub(claims.IssuedAt.Time()) > v.ttl {
		return fmt.Errorf("%w: signature is older than the accepted TTL", ErrInvalidSignature)
	}
	if claims.ID == "" {
		return fmt.Errorf("%w: missing jti claim", ErrInvalidSignature)
	}
	if !v.replay.add(claims.ID, claims.Expiry.Time(), now) {
		return ErrReplayedHeader
	}
	return nil
}

// VerifyHeader verifies the signature associated with a single identity header.
func (v *Verifier) VerifyHeader(headers http.Header, headerName string) error {
	return v.Verify(
		headerName,
		headers.Get(headerName),
		headers.Get(httputil.PomeriumJWTHeaderSignatureName(headerName)),
	)
}

// VerifyRequest verifies the identity headers in a request. Every claim header
// must have a valid signature from Pomerium. The signed JWT assertion, when
// present, is also verified so an unsigned assertion cannot be accepted.
func (v *Verifier) VerifyRequest(headers http.Header) error {
	var errs []error

	for _, headerName := range identityHeaderNames(headers) {
		if isAssertionHeader(headerName) {
			continue
		}
		if err := v.VerifyHeader(headers, headerName); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", headerName, err))
		}
	}

	for _, headerName := range []string{
		httputil.HeaderPomeriumJWTAssertion,
		httputil.HeaderPomeriumJWTAssertionFor,
	} {
		if value := headers.Get(headerName); value != "" {
			if err := v.VerifyAssertion(value); err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", headerName, err))
			}
		}
	}

	return errors.Join(errs...)
}

// VerifyAssertion verifies a Pomerium JWT assertion, including its expiry and
// replay state.
func (v *Verifier) VerifyAssertion(rawJWT string) error {
	claims, err := v.parse(rawJWT)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidSignature, err)
	}
	if claims.Header != "" && !isAssertionHeader(claims.Header) {
		return fmt.Errorf("%w: not a JWT assertion", ErrInvalidSignature)
	}
	if claims.Header != "" && claims.Value != "" {
		return fmt.Errorf("%w: not a JWT assertion", ErrInvalidSignature)
	}

	now := v.now()
	if claims.Expiry == nil || claims.IssuedAt == nil {
		return fmt.Errorf("%w: missing exp or iat claim", ErrInvalidSignature)
	}
	if err := claims.ValidateWithLeeway(jwt.Expected{Time: now}, 0); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidSignature, err)
	}
	if now.Sub(claims.IssuedAt.Time()) > v.ttl {
		return fmt.Errorf("%w: assertion is older than the accepted TTL", ErrInvalidSignature)
	}
	if claims.ID == "" {
		return fmt.Errorf("%w: missing jti claim", ErrInvalidSignature)
	}
	if !v.replay.add(claims.ID, claims.Expiry.Time(), now) {
		return ErrReplayedHeader
	}
	return nil
}

func (v *Verifier) parse(rawJWT string) (*Claims, error) {
	token, err := jwt.ParseSigned(rawJWT, cryptutil.SigningKeyAlgorithms)
	if err != nil {
		return nil, err
	}
	var claims Claims
	if err := token.Claims(v.key, &claims); err != nil {
		return nil, err
	}
	return &claims, nil
}

func identityHeaderNames(headers http.Header) []string {
	var names []string
	for name := range headers {
		lower := normalizeHeaderName(name)
		if strings.HasPrefix(lower, httputil.HeaderPomeriumClaimPrefix) &&
			!strings.HasSuffix(lower, "-sig") {
			names = append(names, name)
		}
	}
	return names
}

func isAssertionHeader(name string) bool {
	lower := normalizeHeaderName(name)
	return lower == httputil.HeaderPomeriumJWTAssertion ||
		lower == httputil.HeaderPomeriumJWTAssertionFor
}

func normalizeHeaderName(name string) string {
	return strings.ToLower(strings.TrimSpace(name))
}

type replayCache struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

func newReplayCache() *replayCache {
	return &replayCache{seen: make(map[string]time.Time)}
}

func (c *replayCache) add(id string, expires, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()

	for key, expiry := range c.seen {
		if now.After(expiry) {
			delete(c.seen, key)
		}
	}
	if _, ok := c.seen[id]; ok {
		return false
	}
	c.seen[id] = expires
	return true
}
