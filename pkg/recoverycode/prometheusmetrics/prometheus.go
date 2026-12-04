// Package prometheusmetrics adapts the recoverycode.Metrics and
// recoverycode.Alerter seams to Prometheus. It is a separate subpackage so
// the core recoverycode package stays standard-library only and testable
// offline.
package prometheusmetrics

import (
	"context"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/pomerium/pomerium/pkg/recoverycode"
)

// Metric names exposed by the recovery-code subsystem.
const (
	// MetricBatchesIssuedTotal counts issued batches (including rotations and reissues).
	MetricBatchesIssuedTotal = "recovery_code_batches_issued_total"
	// MetricCodesIssuedTotal counts generated codes across batches.
	MetricCodesIssuedTotal = "recovery_codes_issued_total"
	// MetricRedemptionsTotal counts fresh one-time redemptions.
	MetricRedemptionsTotal = "recovery_code_redemptions_total"
	// MetricReplaysTotal counts idempotent replays of already-used codes.
	MetricReplaysTotal = "recovery_code_replays_total"
	// MetricBatchExpiredTotal counts expired-batch rejection attempts.
	MetricBatchExpiredTotal = "recovery_code_batch_expired_total"
	// MetricRemainingCodes gauges usable codes per user.
	MetricRemainingCodes = "recovery_codes_remaining"
	// MetricAlertsTotal counts alerts by kind.
	MetricAlertsTotal = "recovery_code_alerts_total"
)

// Metrics implements recoverycode.Metrics with Prometheus instruments.
type Metrics struct {
	batchesIssued prometheus.Counter
	codesIssued   prometheus.Counter
	redemptions   prometheus.Counter
	replays       prometheus.Counter
	batchExpired  prometheus.Counter
	remaining     *prometheus.GaugeVec
}

// NewMetrics creates and registers the recovery-code metrics on reg. A nil
// registerer uses prometheus.DefaultRegisterer.
func NewMetrics(reg prometheus.Registerer) *Metrics {
	if reg == nil {
		reg = prometheus.DefaultRegisterer
	}
	m := &Metrics{
		batchesIssued: prometheus.NewCounter(prometheus.CounterOpts{
			Name: MetricBatchesIssuedTotal,
			Help: "Total number of recovery-code batches issued (including rotations and reissues).",
		}),
		codesIssued: prometheus.NewCounter(prometheus.CounterOpts{
			Name: MetricCodesIssuedTotal,
			Help: "Total number of recovery codes generated across all batches.",
		}),
		redemptions: prometheus.NewCounter(prometheus.CounterOpts{
			Name: MetricRedemptionsTotal,
			Help: "Total number of fresh, one-time recovery-code redemptions.",
		}),
		replays: prometheus.NewCounter(prometheus.CounterOpts{
			Name: MetricReplaysTotal,
			Help: "Total number of idempotent replays of already-redeemed recovery codes.",
		}),
		batchExpired: prometheus.NewCounter(prometheus.CounterOpts{
			Name: MetricBatchExpiredTotal,
			Help: "Total number of redemption attempts rejected because the batch expired.",
		}),
		remaining: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: MetricRemainingCodes,
			Help: "Number of usable recovery codes in the user's active batch.",
		}, []string{"user_id"}),
	}
	reg.MustRegister(
		m.batchesIssued,
		m.codesIssued,
		m.redemptions,
		m.replays,
		m.batchExpired,
		m.remaining,
	)
	return m
}

// IncBatchIssued implements recoverycode.Metrics.
func (m *Metrics) IncBatchIssued(_ string, size int) {
	m.batchesIssued.Inc()
	m.codesIssued.Add(float64(size))
}

// IncRedemption implements recoverycode.Metrics.
func (m *Metrics) IncRedemption(_ string) { m.redemptions.Inc() }

// IncReplay implements recoverycode.Metrics.
func (m *Metrics) IncReplay(_ string) { m.replays.Inc() }

// IncBatchExpired implements recoverycode.Metrics.
func (m *Metrics) IncBatchExpired(_ string) { m.batchExpired.Inc() }

// SetRemainingCodeCount implements recoverycode.Metrics.
func (m *Metrics) SetRemainingCodeCount(userID string, remaining int) {
	m.remaining.WithLabelValues(userID).Set(float64(remaining))
}

// Alerter implements recoverycode.Alerter and counts alerts by kind. It can
// optionally delegate every event to an inner alerter (for example
// recoverycode.LogAlerter or a webhook sink).
type Alerter struct {
	alerts *prometheus.CounterVec
	inner  recoverycode.Alerter
}

// NewAlerter creates a Prometheus alert counter. inner may be nil.
func NewAlerter(reg prometheus.Registerer, inner recoverycode.Alerter) *Alerter {
	if reg == nil {
		reg = prometheus.DefaultRegisterer
	}
	a := &Alerter{
		alerts: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: MetricAlertsTotal,
			Help: "Total recovery-code alerts by kind (low_remaining, batch_expired, replay_detected, codes_exhausted).",
		}, []string{"kind"}),
		inner: inner,
	}
	reg.MustRegister(a.alerts)
	return a
}

// Alert implements recoverycode.Alerter.
func (a *Alerter) Alert(ctx context.Context, event recoverycode.AlertEvent) {
	a.alerts.WithLabelValues(string(event.Kind)).Inc()
	if a.inner != nil {
		a.inner.Alert(ctx, event)
	}
}
