package recoverycode

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

// AlertKind enumerates recovery-code alert events.
type AlertKind string

const (
	// AlertLowRemaining fires when the usable-code count drops to or below
	// the configured threshold.
	AlertLowRemaining AlertKind = "low_remaining"
	// AlertBatchExpired fires when redemption hits an expired batch.
	AlertBatchExpired AlertKind = "batch_expired"
	// AlertReplayDetected fires when an already-used code is presented again
	// (a potential replay / shared printed sheet signal).
	AlertReplayDetected AlertKind = "replay_detected"
	// AlertCodesExhausted fires when no active batch with usable codes exists.
	AlertCodesExhausted AlertKind = "codes_exhausted"
)

// AlertEvent is a single alertable state transition.
type AlertEvent struct {
	Kind      AlertKind `json:"kind"`
	UserID    string    `json:"user_id"`
	BatchID   string    `json:"batch_id,omitempty"`
	Remaining int       `json:"remaining"`
	Threshold int       `json:"threshold"`
	At        time.Time `json:"at"`
	Detail    string    `json:"detail,omitempty"`
}

// Alerter receives recovery-code alerts. Implementations may forward events to
// Pomerium's metrics/alerting pipeline, logs or an external webhook.
type Alerter interface {
	Alert(ctx context.Context, event AlertEvent)
}

// AlertFunc adapts a function to an Alerter.
type AlertFunc func(ctx context.Context, event AlertEvent)

// Alert implements Alerter.
func (f AlertFunc) Alert(ctx context.Context, event AlertEvent) {
	if f != nil {
		f(ctx, event)
	}
}

// LogAlerter emits alerts through slog.
type LogAlerter struct {
	Logger *slog.Logger
}

// Alert implements Alerter.
func (a LogAlerter) Alert(_ context.Context, event AlertEvent) {
	logger := a.Logger
	if logger == nil {
		logger = slog.Default()
	}
	logger.Warn("recovery code alert",
		slog.String("alert", string(event.Kind)),
		slog.String("user_id", event.UserID),
		slog.String("batch_id", event.BatchID),
		slog.Int("remaining", event.Remaining),
		slog.Int("threshold", event.Threshold),
		slog.String("detail", event.Detail),
	)
}

// Metrics is the metrics seam. The core package stays dependency-free; the
// Pomerium metrics adapter (or tests) implements this interface over the
// project's Prometheus registry.
type Metrics interface {
	// IncBatchIssued records a newly generated batch.
	IncBatchIssued(userID string, size int)
	// IncRedemption records a fresh one-time redemption.
	IncRedemption(userID string)
	// IncReplay records an idempotent replay of an already-used code.
	IncReplay(userID string)
	// IncBatchExpired records an expired-batch rejection.
	IncBatchExpired(userID string)
	// SetRemainingCodeCount sets the current usable-code gauge for a user.
	SetRemainingCodeCount(userID string, remaining int)
}

// NopMetrics discards all metrics.
type NopMetrics struct{}

// IncBatchIssued implements Metrics.
func (NopMetrics) IncBatchIssued(string, int) {}

// IncRedemption implements Metrics.
func (NopMetrics) IncRedemption(string) {}

// IncReplay implements Metrics.
func (NopMetrics) IncReplay(string) {}

// IncBatchExpired implements Metrics.
func (NopMetrics) IncBatchExpired(string) {}

// SetRemainingCodeCount implements Metrics.
func (NopMetrics) SetRemainingCodeCount(string, int) {}

// MemoryMetrics is a concurrency-safe Metrics implementation for tests and
// single-process deployments.
type MemoryMetrics struct {
	mu sync.Mutex

	BatchesIssued int
	CodesIssued   int
	Redemptions   int
	Replays       int
	Expired       int
	Remaining     map[string]int
}

// NewMemoryMetrics creates an empty MemoryMetrics.
func NewMemoryMetrics() *MemoryMetrics {
	return &MemoryMetrics{Remaining: make(map[string]int)}
}

// IncBatchIssued implements Metrics.
func (m *MemoryMetrics) IncBatchIssued(_ string, size int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.BatchesIssued++
	m.CodesIssued += size
}

// IncRedemption implements Metrics.
func (m *MemoryMetrics) IncRedemption(_ string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Redemptions++
}

// IncReplay implements Metrics.
func (m *MemoryMetrics) IncReplay(_ string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Replays++
}

// IncBatchExpired implements Metrics.
func (m *MemoryMetrics) IncBatchExpired(_ string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Expired++
}

// SetRemainingCodeCount implements Metrics.
func (m *MemoryMetrics) SetRemainingCodeCount(userID string, remaining int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Remaining[userID] = remaining
}

// Snapshot returns copies of the counters.
func (m *MemoryMetrics) Snapshot() (batches, codes, redemptions, replays, expired int, remaining map[string]int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	remaining = make(map[string]int, len(m.Remaining))
	for user, count := range m.Remaining {
		remaining[user] = count
	}
	return m.BatchesIssued, m.CodesIssued, m.Redemptions, m.Replays, m.Expired, remaining
}

// RecordingAlerter collects alert events for tests.
type RecordingAlerter struct {
	mu     sync.Mutex
	Events []AlertEvent
}

// Alert implements Alerter.
func (a *RecordingAlerter) Alert(_ context.Context, event AlertEvent) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.Events = append(a.Events, event)
}

// Snapshot returns a copy of recorded events.
func (a *RecordingAlerter) Snapshot() []AlertEvent {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]AlertEvent, len(a.Events))
	copy(out, a.Events)
	return out
}

// ByKind returns events of the given kind.
func (a *RecordingAlerter) ByKind(kind AlertKind) []AlertEvent {
	all := a.Snapshot()
	var out []AlertEvent
	for _, event := range all {
		if event.Kind == kind {
			out = append(out, event)
		}
	}
	return out
}
