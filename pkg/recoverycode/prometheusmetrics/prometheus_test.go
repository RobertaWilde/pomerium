package prometheusmetrics

import (
	"context"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/pomerium/pomerium/pkg/recoverycode"
)

func TestMetricsAndAlerter_EndToEnd(t *testing.T) {
	t.Parallel()
	reg := prometheus.NewRegistry()
	metrics := NewMetrics(reg)
	alerts := NewAlerter(reg, nil)

	m := recoverycode.NewManager(
		recoverycode.NewMemoryStore(),
		recoverycode.WithBatchSize(3),
		recoverycode.WithMetrics(metrics),
		recoverycode.WithAlerter(alerts),
		recoverycode.WithLowRemainingThreshold(5),
	)
	ctx := context.Background()

	_, codes, err := m.IssueBatch(ctx, "prom-user")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Redeem(ctx, "prom-user", codes[0]); err != nil {
		t.Fatal(err)
	}
	// Idempotent replay of the consumed code.
	if _, err := m.Redeem(ctx, "prom-user", codes[0]); err != nil {
		t.Fatal(err)
	}

	if got := testutil.ToFloat64(metrics.batchesIssued); got != 2 {
		t.Fatalf("batches_issued = %v, want 2 (initial + rotation)", got)
	}
	if got := testutil.ToFloat64(metrics.codesIssued); got != 6 {
		t.Fatalf("codes_issued = %v, want 6", got)
	}
	if got := testutil.ToFloat64(metrics.redemptions); got != 1 {
		t.Fatalf("redemptions = %v, want 1", got)
	}
	if got := testutil.ToFloat64(metrics.replays); got != 1 {
		t.Fatalf("replays = %v, want 1", got)
	}
	if got := testutil.ToFloat64(metrics.remaining.WithLabelValues("prom-user")); got != 3 {
		t.Fatalf("remaining gauge = %v, want 3", got)
	}
	// Issue with threshold 5 and size 3 emits low_remaining at issuance and
	// again for the retired batch (2 left) and the new batch (3).
	if got := testutil.ToFloat64(alerts.alerts.WithLabelValues(string(recoverycode.AlertLowRemaining))); got < 2 {
		t.Fatalf("low_remaining alerts = %v, want at least 2", got)
	}
	if got := testutil.ToFloat64(alerts.alerts.WithLabelValues(string(recoverycode.AlertReplayDetected))); got != 1 {
		t.Fatalf("replay alerts = %v, want 1", got)
	}

	// All instruments must be collectable without errors.
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}
	if len(mfs) == 0 {
		t.Fatal("no metric families gathered")
	}
}

func TestNewMetrics_DefaultRegisterer(t *testing.T) {
	// Constructing with nil must bind to the default registerer without
	// panicking (names are unique within this test process because other
	// tests use private registries).
	m := NewMetrics(nil)
	if m == nil {
		t.Fatal("nil metrics")
	}
	a := NewAlerter(nil, nil)
	_ = a
}
