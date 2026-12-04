package recoverycode

import (
	"errors"
	"time"
)

// Status is the lifecycle status of a single recovery-code ledger row.
type Status string

const (
	// StatusUnused means the code has never been redeemed and is still usable
	// while its batch is active and unexpired.
	StatusUnused Status = "unused"
	// StatusUsed means the code was redeemed exactly once; UsedAt is set.
	StatusUsed Status = "used"
	// StatusRevoked means the code was invalidated without use, typically
	// because its batch was superseded by a rotated or reissued batch.
	StatusRevoked Status = "revoked"
	// StatusExpired means the code became invalid because its batch expired.
	StatusExpired Status = "expired"
)

// BatchStatus is the lifecycle status of a code batch.
type BatchStatus string

const (
	// BatchActive is the current, usable batch for a user.
	BatchActive BatchStatus = "active"
	// BatchRotated was superseded by a newer batch after a redemption
	// triggered whole-batch rotation or an explicit reissue.
	BatchRotated BatchStatus = "rotated"
	// BatchExpired reached its ExpiresAt before all codes were consumed.
	BatchExpired BatchStatus = "expired"
	// BatchRevoked was invalidated administratively.
	BatchRevoked BatchStatus = "revoked"
)

// Outcome describes the result of a redemption attempt.
type Outcome string

const (
	// OutcomeRedeemed means this call performed the one-time consumption of
	// the code (unused -> used) and, under the default policy, rotated the
	// batch.
	OutcomeRedeemed Outcome = "redeemed"
	// OutcomeAlreadyRedeemed means the presented code was already consumed by
	// an earlier or concurrent redemption; the operation is an idempotent
	// replay and had no additional effect.
	OutcomeAlreadyRedeemed Outcome = "already_redeemed"
)

// Sentinel errors returned by the Manager. Callers should use errors.Is.
var (
	// ErrInvalidCode is returned when the presented code is malformed or
	// does not match any code in the user's ledger.
	ErrInvalidCode = errors.New("recoverycode: invalid recovery code")
	// ErrCodeAlreadyUsed is provided for callers that prefer a strict error
	// for replay attempts; Redeem itself reports replays via
	// RedeemResult.Outcome for idempotency.
	ErrCodeAlreadyUsed = errors.New("recoverycode: recovery code has already been redeemed")
	// ErrBatchExpired is returned when redemption targets an expired batch.
	ErrBatchExpired = errors.New("recoverycode: recovery code batch has expired")
	// ErrNoActiveBatch is returned when a user has never been issued a batch.
	ErrNoActiveBatch = errors.New("recoverycode: no active recovery code batch")
	// ErrCodesExhausted is returned when the user has batches but none with
	// usable codes (all rotated, expired or consumed).
	ErrCodesExhausted = errors.New("recoverycode: no remaining recovery codes")
	// ErrInvalidArgument is returned for invalid request parameters.
	ErrInvalidArgument = errors.New("recoverycode: invalid argument")
	// ErrNotFound is returned by Store implementations when a record is absent.
	ErrNotFound = errors.New("recoverycode: record not found")
)

// CodeRecord is one row of the recovery-code ledger table: the batch the code
// belongs to, the code identity/hash, the redemption timestamp and the
// status.
type CodeRecord struct {
	// ID is the immutable row identifier.
	ID string `json:"id"`
	// UserID is the Pomerium user the row belongs to.
	UserID string `json:"user_id"`
	// BatchID is the batch (批次) this code belongs to.
	BatchID string `json:"batch_id"`
	// CodeID is the stable, non-secret identifier of the code within its
	// batch (e.g. "c0001").
	CodeID string `json:"code_id"`
	// CodeHash is the hex HMAC-SHA256 digest of the normalized code keyed
	// with the server pepper. The plaintext code is never stored.
	CodeHash string `json:"code_hash"`
	// CodeSuffix is the last four characters of the plaintext code, used for
	// display hints only.
	CodeSuffix string `json:"code_suffix,omitempty"`
	// CreatedAt is when the row (and code) was generated.
	CreatedAt time.Time `json:"created_at"`
	// UsedAt is the 使用时刻: the instant the code was redeemed. It is zero
	// until the row transitions to StatusUsed.
	UsedAt time.Time `json:"used_at,omitempty"`
	// Status is the 状态 of the row.
	Status Status `json:"status"`
}

// Batch groups a set of recovery codes and tracks the batch lifecycle.
type Batch struct {
	// ID is the batch identifier.
	ID string `json:"id"`
	// UserID is the Pomerium user the batch was issued to.
	UserID string `json:"user_id"`
	// Size is the number of codes generated in the batch.
	Size int `json:"size"`
	// CreatedAt is the batch issuance time.
	CreatedAt time.Time `json:"created_at"`
	// ExpiresAt is the batch expiry time; the zero value means no expiry.
	ExpiresAt time.Time `json:"expires_at,omitempty"`
	// RotatedAt is when the batch was superseded by a newer batch.
	RotatedAt time.Time `json:"rotated_at,omitempty"`
	// Status is the batch status.
	Status BatchStatus `json:"status"`
}

// RedeemResult is the deterministic outcome of a Manager.Redeem call.
type RedeemResult struct {
	// Outcome distinguishes a fresh redemption from an idempotent replay.
	Outcome Outcome `json:"outcome"`
	// Redeemed is true when this call consumed the code for the first time.
	Redeemed bool `json:"redeemed"`
	// AlreadyUsed is true when this call was an idempotent replay of a used
	// code.
	AlreadyUsed bool `json:"already_used"`
	// UserID identifies the user.
	UserID string `json:"user_id"`
	// CodeID is the ledger row's code identifier.
	CodeID string `json:"code_id"`
	// BatchID is the batch that owned the presented code.
	BatchID string `json:"batch_id"`
	// UsedAt is the original redemption timestamp (stable across replays).
	UsedAt time.Time `json:"used_at"`
	// Rotated is true when this fresh redemption triggered whole-batch
	// rotation.
	Rotated bool `json:"rotated"`
	// OldBatchID is the rotated batch ID when Rotated is true.
	OldBatchID string `json:"old_batch_id,omitempty"`
	// NewBatch is the replacement batch when rotation ran.
	NewBatch *Batch `json:"new_batch,omitempty"`
	// NewCodes are the plaintext codes of the replacement batch. They are
	// returned exactly once and must be shown to the user / printed.
	NewCodes []string `json:"new_codes,omitempty"`
	// Remaining is the number of usable codes in the user's current active
	// batch after the operation.
	Remaining int `json:"remaining"`
}

// OK reports whether the redemption request was processed idempotently
// (either a fresh consumption or a recognized replay).
func (r *RedeemResult) OK() bool {
	return r != nil && (r.Outcome == OutcomeRedeemed || r.Outcome == OutcomeAlreadyRedeemed)
}

// UserStats is the remaining-code accounting for a user.
type UserStats struct {
	// UserID is the user the accounting belongs to.
	UserID string `json:"user_id"`
	// ActiveBatchID is the current active batch, if any.
	ActiveBatchID string `json:"active_batch_id,omitempty"`
	// ActiveStatus is the status of the active batch.
	ActiveStatus BatchStatus `json:"active_status,omitempty"`
	// BatchCount is the total number of batches issued to the user.
	BatchCount int `json:"batch_count"`
	// TotalCodes is the total number of code rows across all batches.
	TotalCodes int `json:"total_codes"`
	// UsedCodes is the number of redeemed code rows.
	UsedCodes int `json:"used_codes"`
	// RemainingCodes is the number of unused codes in the active batch.
	RemainingCodes int `json:"remaining_codes"`
	// RevokedCodes is the number of codes invalidated by rotation or reissue.
	RevokedCodes int `json:"revoked_codes"`
	// ExpiredCodes is the number of codes invalidated by batch expiry.
	ExpiredCodes int `json:"expired_codes"`
	// ExpiredBatches is the number of expired batches.
	ExpiredBatches int `json:"expired_batches"`
	// LowRemaining reports whether RemainingCodes is at or below the threshold.
	LowRemaining bool `json:"low_remaining"`
	// AlertThreshold is the configured low-remaining threshold.
	AlertThreshold int `json:"alert_threshold"`
}

// Clock is injectable so expiry and usage timestamps are deterministic in
// tests.
type Clock interface {
	Now() time.Time
}

// SystemClock returns the wall clock.
type SystemClock struct{}

// Now implements Clock.
func (SystemClock) Now() time.Time { return time.Now() }

// FuncClock adapts a function to a Clock.
type FuncClock func() time.Time

// Now implements Clock.
func (f FuncClock) Now() time.Time { return f() }
