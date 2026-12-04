package recoverycode

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"strings"
)

const (
	// DefaultBatchSize is the number of codes issued in a standard batch.
	DefaultBatchSize = 10
	// MaxBatchSize caps a single batch so the 10k-code performance budget and
	// memory use stay bounded.
	MaxBatchSize = 100_000

	// codeAlphabet excludes ambiguous characters (0/O, 1/I/L) for printed
	// codes. Its length (32) divides 256, so rejection-free byte mapping is
	// unbiased.
	codeAlphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"

	codeGroups    = 3
	codeGroupLen  = 4
	codeRawLength = codeGroups * codeGroupLen // 12 random alphabet symbols
)

// GenerateCode returns a human-readable recovery code of the form
// "XXXX-XXXX-XXXX" using cryptographically secure randomness from randReader
// (crypto/rand.Reader when nil).
func GenerateCode(randReader io.Reader) (string, error) {
	if randReader == nil {
		randReader = rand.Reader
	}
	raw := make([]byte, codeRawLength)
	if _, err := io.ReadFull(randReader, raw); err != nil {
		return "", fmt.Errorf("recoverycode: read random bytes: %w", err)
	}
	var b strings.Builder
	b.Grow(codeRawLength + codeGroups - 1)
	for i, v := range raw {
		if i > 0 && i%codeGroupLen == 0 {
			b.WriteByte('-')
		}
		b.WriteByte(codeAlphabet[int(v)%len(codeAlphabet)])
	}
	return b.String(), nil
}

// NormalizeCode canonicalizes a user-entered code: upper case and removal of
// whitespace and separator characters. It is applied before hashing so
// "k7mq 2p9x 4tre", "K7MQ-2P9X-4TRE" and "k7mq2p9x4tre" compare equal.
func NormalizeCode(code string) string {
	code = strings.ToUpper(strings.TrimSpace(code))
	var b strings.Builder
	b.Grow(len(code))
	for _, r := range code {
		switch r {
		case '-', '_', ' ', '\t', '\n', '\r', '.':
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// HashCode returns the hex HMAC-SHA256 digest of the normalized code keyed
// with the server pepper. The pepper is Pomerium's server-side shared secret
// (analogous to the WebAuthn SharedKey); an empty pepper is allowed for
// isolated tests. Plaintext codes are never stored.
func HashCode(pepper []byte, normalizedCode string) string {
	mac := hmac.New(sha256.New, pepper)
	_, _ = mac.Write([]byte(normalizedCode))
	return hex.EncodeToString(mac.Sum(nil))
}

// CodeSuffix returns the last suffixLength characters of a formatted code's
// normalized form for non-secret display hints.
func CodeSuffix(code string, suffixLength int) string {
	normalized := NormalizeCode(code)
	if suffixLength <= 0 || len(normalized) <= suffixLength {
		return normalized
	}
	return normalized[len(normalized)-suffixLength:]
}

// newID returns a random identifier with the given prefix, e.g. "bat_9f...".
func newID(prefix string) string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand failure is catastrophic for a security feature; fall
		// back to a time-based suffix rather than returning an empty ID.
		return fmt.Sprintf("%s_%d", prefix, nowUnixNano())
	}
	return prefix + "_" + hex.EncodeToString(b[:])
}

// validateBatchSize clamps/validates the requested batch size.
func validateBatchSize(size int) (int, error) {
	if size == 0 {
		return DefaultBatchSize, nil
	}
	if size < 1 {
		return 0, fmt.Errorf("%w: batch size must be positive", ErrInvalidArgument)
	}
	if size > MaxBatchSize {
		return 0, fmt.Errorf("%w: batch size %d exceeds maximum %d", ErrInvalidArgument, size, MaxBatchSize)
	}
	return size, nil
}
