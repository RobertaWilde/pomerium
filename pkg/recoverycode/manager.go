package recoverycode

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"
)

// RotationPolicy controls what happens after a successful fresh redemption.
type RotationPolicy int

const (
	// RotateOnRedeem is the required default: consuming one code immediately
	// retires the whole batch and issues a fresh replacement batch.
	RotateOnRedeem RotationPolicy = iota
	// RotateManually only marks the code used; batches are drained one code
	// at a time and rotation happens via an explicit IssueBatch call. This
	// policy is useful for operators that want conventional multi-use
	// batches and for exercising exhaustion/low-count alerts.
	RotateManually
)

// Option configures a Manager.
type Option func(*Manager)

// WithPepper sets the server-side secret mixed into code hashes.
func WithPepper(pepper []byte) Option {
	return func(m *Manager) { m.pepper = append([]byte(nil), pepper...) }
}

// WithClock injects the clock used for timestamps and expiry checks.
func WithClock(clock Clock) Option {
	return func(m *Manager) {
		if clock != nil {
			m.clock = clock
		}
	}
}

// WithRandom injects the random reader used for code generation (testing).
func WithRandom(reader io.Reader) Option {
	return func(m *Manager) {
		if reader != nil {
			m.random = reader
		}
	}
}

// WithBatchSize sets the number of codes per batch (default DefaultBatchSize).
func WithBatchSize(size int) Option {
	return func(m *Manager) { m.batchSize = size }
}

// WithBatchTTL sets batch lifetime. A non-positive duration means batches do
// not expire by time.
func WithBatchTTL(ttl time.Duration) Option {
	return func(m *Manager) { m.batchTTL = ttl }
}

// WithLowRemainingThreshold sets the remaining-code alert threshold. Zero or
// negative disables low-remaining alerts.
func WithLowRemainingThreshold(threshold int) Option {
	return func(m *Manager) { m.threshold = threshold }
}

// WithRotationPolicy selects the post-redemption rotation behavior.
func WithRotationPolicy(policy RotationPolicy) Option {
	return func(m *Manager) { m.policy = policy }
}

// WithMetrics sets the metrics sink.
func WithMetrics(metrics Metrics) Option {
	return func(m *Manager) {
		if metrics != nil {
			m.metrics = metrics
		}
	}
}

// WithAlerter sets the alert sink.
func WithAlerter(alerter Alerter) Option {
	return func(m *Manager) {
		if alerter != nil {
			m.alerter = alerter
		}
	}
}

// Manager orchestrates the recovery-code ledger: batch issuance, one-time
// idempotent redemption, whole-batch rotation, remaining counts and alerts.
//
// A Manager is safe for concurrent use. All mutating operations are
// serialized by an internal mutex so the multi-row redeem-and-rotate commit
// is linearizable even when callers share a Store.
type Manager struct {
	store Store

	mu sync.Mutex

	pepper    []byte
	clock     Clock
	random    io.Reader
	batchSize int
	batchTTL  time.Duration
	threshold int
	policy    RotationPolicy
	metrics   Metrics
	alerter   Alerter
}

// NewManager creates a Manager backed by store. A nil store uses a fresh
// MemoryStore ledger.
func NewManager(store Store, opts ...Option) *Manager {
	if store == nil {
		store = NewMemoryStore()
	}
	m := &Manager{
		store:     store,
		clock:     SystemClock{},
		random:    nil, // crypto/rand.Reader is used by GenerateCode when nil
		batchSize: DefaultBatchSize,
		batchTTL:  90 * 24 * time.Hour,
		threshold: 3,
		policy:    RotateOnRedeem,
		metrics:   NopMetrics{},
		alerter:   AlertFunc(nil),
	}
	for _, opt := range opts {
		opt(m)
	}
	if m.batchSize < 1 {
		m.batchSize = DefaultBatchSize
	}
	return m
}

// Store exposes the underlying ledger (mainly for tests and adapters).
func (m *Manager) Store() Store { return m.store }

func nowUnixNano() int64 { return time.Now().UnixNano() }

func (m *Manager) now() time.Time { return m.clock.Now().UTC() }

// generateBatch builds an unpersisted batch and its code rows plus the
// plaintext codes. Generation is pure aside from randomness, so callers can
// generate the replacement batch before committing the redemption state.
func (m *Manager) generateBatch(userID string, now time.Time) (*Batch, []string, []*CodeRecord, error) {
	size, err := validateBatchSize(m.batchSize)
	if err != nil {
		return nil, nil, nil, err
	}
	batch := &Batch{
		ID:        newID("bat"),
		UserID:    userID,
		Size:      size,
		CreatedAt: now,
		Status:    BatchActive,
	}
	if m.batchTTL > 0 {
		batch.ExpiresAt = now.Add(m.batchTTL)
	}

	codes := make([]string, 0, size)
	rows := make([]*CodeRecord, 0, size)
	seen := make(map[string]struct{}, size)
	for len(rows) < size {
		code, err := GenerateCode(m.random)
		if err != nil {
			return nil, nil, nil, err
		}
		normalized := NormalizeCode(code)
		if _, dup := seen[normalized]; dup {
			continue
		}
		seen[normalized] = struct{}{}
		idx := len(rows) + 1
		rows = append(rows, &CodeRecord{
			ID:         newID("code"),
			UserID:     userID,
			BatchID:    batch.ID,
			CodeID:     fmt.Sprintf("c%04d", idx),
			CodeHash:   HashCode(m.pepper, normalized),
			CodeSuffix: CodeSuffix(code, 4),
			CreatedAt:  now,
			Status:     StatusUnused,
		})
		codes = append(codes, code)
	}
	return batch, codes, rows, nil
}

// commitBatch persists a batch and its rows.
func (m *Manager) commitBatch(ctx context.Context, batch *Batch, rows []*CodeRecord) error {
	if err := m.store.UpsertBatch(ctx, batch); err != nil {
		return err
	}
	return m.store.InsertCodeRows(ctx, rows)
}

// IssueBatch creates a new batch for userID and returns the batch and the
// plaintext codes. Any existing active batch is immediately superseded
// (rotated) and its unused codes revoked. The plaintext codes are returned
// only here; callers must show/print them once and never log them.
//
// This is the explicit "reissue" entry point (used after a redemption-driven
// rotation as well as for administrator-initiated regeneration).
func (m *Manager) IssueBatch(ctx context.Context, userID string) (*Batch, []string, error) {
	if strings.TrimSpace(userID) == "" {
		return nil, nil, fmt.Errorf("%w: user_id is required", ErrInvalidArgument)
	}
	if _, err := validateBatchSize(m.batchSize); err != nil {
		return nil, nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.now()
	if active, err := m.store.ActiveBatch(ctx, userID); err == nil {
		if err := m.retireBatchLocked(ctx, active.ID, now, BatchRotated); err != nil {
			return nil, nil, err
		}
	} else if !errors.Is(err, ErrNotFound) {
		return nil, nil, err
	}

	batch, codes, rows, err := m.generateBatch(userID, now)
	if err != nil {
		return nil, nil, err
	}
	if err := m.commitBatch(ctx, batch, rows); err != nil {
		return nil, nil, err
	}
	m.metrics.IncBatchIssued(userID, batch.Size)
	m.metrics.SetRemainingCodeCount(userID, batch.Size)
	m.emitLowRemaining(ctx, userID, batch.ID, batch.Size, now)
	return batch, codes, nil
}

// retireBatchLocked marks a batch with status and revokes its unused rows.
// The caller must hold m.mu.
func (m *Manager) retireBatchLocked(ctx context.Context, batchID string, now time.Time, status BatchStatus) error {
	if err := m.store.SetBatchStatus(ctx, batchID, status, now); err != nil {
		return err
	}
	rowStatus := StatusRevoked
	if status == BatchExpired {
		rowStatus = StatusExpired
	}
	if _, err := m.store.RevokeUnusedCodes(ctx, batchID, rowStatus, now); err != nil {
		return err
	}
	return nil
}

// Redeem validates and consumes a recovery code for userID.
//
// It is the single redemption entry point used by the MFA flow. A fresh
// valid code is consumed once (CAS transition + UsedAt) and, under
// RotateOnRedeem, immediately rotates the whole batch and returns the new
// batch's plaintext codes in RedeemResult.NewCodes. Presenting an
// already-used code returns OutcomeAlreadyRedeemed with nil error and no
// additional effects, making repeated/concurrent redemption idempotent.
func (m *Manager) Redeem(ctx context.Context, userID, code string) (*RedeemResult, error) {
	if strings.TrimSpace(userID) == "" {
		return nil, fmt.Errorf("%w: user_id is required", ErrInvalidArgument)
	}
	normalized := NormalizeCode(code)
	if normalized == "" {
		return nil, fmt.Errorf("%w: empty code", ErrInvalidCode)
	}
	if _, err := validateBatchSize(m.batchSize); err != nil {
		return nil, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()

	active, err := m.store.ActiveBatch(ctx, userID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			batches, listErr := m.store.ListBatches(ctx, userID)
			if listErr == nil && len(batches) > 0 {
				m.alert(ctx, AlertEvent{
					Kind: AlertCodesExhausted, UserID: userID, Remaining: 0,
					Threshold: m.threshold, At: now, Detail: "no active batch",
				})
				return nil, fmt.Errorf("%w: user %q has no active batch", ErrCodesExhausted, userID)
			}
			return nil, fmt.Errorf("%w: user %q has never been issued a batch", ErrNoActiveBatch, userID)
		}
		return nil, err
	}

	if !active.ExpiresAt.IsZero() && now.After(active.ExpiresAt) {
		if retireErr := m.retireBatchLocked(ctx, active.ID, now, BatchExpired); retireErr != nil {
			return nil, retireErr
		}
		m.metrics.IncBatchExpired(userID)
		m.alert(ctx, AlertEvent{
			Kind: AlertBatchExpired, UserID: userID, BatchID: active.ID,
			Remaining: 0, Threshold: m.threshold, At: now,
			Detail: "batch expired at " + active.ExpiresAt.Format(time.RFC3339),
		})
		return nil, fmt.Errorf("%w: batch %s expired at %s", ErrBatchExpired, active.ID, active.ExpiresAt.Format(time.RFC3339))
	}

	row, err := m.store.FindCodeByHash(ctx, userID, HashCode(m.pepper, normalized))
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, fmt.Errorf("%w: no matching code", ErrInvalidCode)
		}
		return nil, err
	}

	switch row.Status {
	case StatusUsed:
		return m.idempotentReplay(ctx, userID, row, now)
	case StatusRevoked, StatusExpired:
		return nil, fmt.Errorf("%w: code belongs to a %s batch", ErrInvalidCode, row.Status)
	case StatusUnused:
		// continue with CAS redemption
	default:
		return nil, fmt.Errorf("%w: code in unexpected status %q", ErrInvalidCode, row.Status)
	}

	if row.BatchID != active.ID {
		// Defensive: an unused row outside the active batch means ledger
		// invariant was violated; refuse rather than consume across batches.
		return nil, fmt.Errorf("%w: code batch %s is not the active batch %s", ErrInvalidCode, row.BatchID, active.ID)
	}

	won, updated, err := m.store.CASRedeemCode(ctx, row.ID, now)
	if err != nil {
		return nil, err
	}
	if !won {
		// Another Store-level caller consumed the row first; treat as replay.
		return m.idempotentReplay(ctx, userID, updated, now)
	}

	m.metrics.IncRedemption(userID)
	result := &RedeemResult{
		Outcome:  OutcomeRedeemed,
		Redeemed: true,
		UserID:   userID,
		CodeID:   updated.CodeID,
		BatchID:  active.ID,
		UsedAt:   now,
	}

	// Remaining usable codes in the retired batch right after this consume.
	leftInOld, _ := m.store.CountCodes(ctx, active.ID, StatusUnused)

	if m.policy == RotateOnRedeem {
		// Generate the replacement before committing the retirement so a random
		// failure leaves the active batch untouched.
		newBatch, newCodes, newRows, genErr := m.generateBatch(userID, now)
		if genErr != nil {
			return nil, genErr
		}
		if err := m.retireBatchLocked(ctx, active.ID, now, BatchRotated); err != nil {
			return nil, err
		}
		if err := m.commitBatch(ctx, newBatch, newRows); err != nil {
			return nil, err
		}
		result.Rotated = true
		result.OldBatchID = active.ID
		result.NewBatch = newBatch
		result.NewCodes = newCodes
		result.Remaining = newBatch.Size
		m.metrics.IncBatchIssued(userID, newBatch.Size)
		m.metrics.SetRemainingCodeCount(userID, newBatch.Size)
		m.emitLowRemaining(ctx, userID, active.ID, leftInOld, now)
		m.emitLowRemaining(ctx, userID, newBatch.ID, newBatch.Size, now)
	} else {
		result.Remaining = leftInOld
		m.metrics.SetRemainingCodeCount(userID, leftInOld)
		m.emitLowRemaining(ctx, userID, active.ID, leftInOld, now)
	}
	return result, nil
}

// idempotentReplay builds the stable AlreadyRedeemed result for a consumed
// code and emits the replay alert/metrics. It never mutates the ledger.
func (m *Manager) idempotentReplay(ctx context.Context, userID string, row *CodeRecord, now time.Time) (*RedeemResult, error) {
	m.metrics.IncReplay(userID)
	m.alert(ctx, AlertEvent{
		Kind: AlertReplayDetected, UserID: userID, BatchID: row.BatchID,
		Remaining: -1, Threshold: m.threshold, At: now,
		Detail: "code " + row.CodeID + " already redeemed at " + row.UsedAt.Format(time.RFC3339),
	})
	remaining, _ := m.store.CountRemaining(ctx, userID)
	m.metrics.SetRemainingCodeCount(userID, remaining)
	return &RedeemResult{
		Outcome:     OutcomeAlreadyRedeemed,
		AlreadyUsed: true,
		UserID:      userID,
		CodeID:      row.CodeID,
		BatchID:     row.BatchID,
		UsedAt:      row.UsedAt,
		Remaining:   remaining,
	}, nil
}

// VerifyRecoveryCode is the compatibility seam with Pomerium's existing MFA
// (WebAuthn) flow. It performs the idempotent redemption and reports whether
// this call established a fresh factor verification. The MFA handler should
// grant the step-up only when Verification.Authenticated is true; replays of
// consumed codes are reported but do not authenticate.
func (m *Manager) VerifyRecoveryCode(ctx context.Context, userID, code string) (*Verification, error) {
	result, err := m.Redeem(ctx, userID, code)
	if err != nil {
		return &Verification{Authenticated: false, Error: err}, err
	}
	return &Verification{
		Authenticated: result.Outcome == OutcomeRedeemed,
		Outcome:       result.Outcome,
		Result:        result,
	}, nil
}

// Verification is the MFA-facing result of a recovery-code check.
type Verification struct {
	// Authenticated is true only for a fresh, first-time redemption.
	Authenticated bool
	// Outcome is the ledger outcome.
	Outcome Outcome
	// Result is the full redemption result (includes the rotated batch codes).
	Result *RedeemResult
	// Error carries the rejection reason when Authenticated is false.
	Error error
}

// Remaining returns the number of usable (unused, active, unexpired) codes
// for the user.
func (m *Manager) Remaining(ctx context.Context, userID string) (int, error) {
	return m.store.CountRemaining(ctx, userID)
}

// Stats returns remaining-code accounting and the low-count flag.
func (m *Manager) Stats(ctx context.Context, userID string) (*UserStats, error) {
	return m.store.Stats(ctx, userID, m.threshold)
}

// Alerts returns the configured alerter (used by adapters/tests).
func (m *Manager) Alerts() Alerter { return m.alerter }

func (m *Manager) alert(ctx context.Context, event AlertEvent) {
	if m.alerter == nil {
		return
	}
	func() {
		defer func() {
			// A misbehaving alert sink must never break redemption.
			_ = recover()
		}()
		m.alerter.Alert(ctx, event)
	}()
}

func (m *Manager) emitLowRemaining(ctx context.Context, userID, batchID string, remaining int, now time.Time) {
	if m.threshold <= 0 || remaining > m.threshold {
		return
	}
	m.alert(ctx, AlertEvent{
		Kind: AlertLowRemaining, UserID: userID, BatchID: batchID,
		Remaining: remaining, Threshold: m.threshold, At: now,
	})
}
