package recoverycode

import (
	"context"
	"testing"
	"time"
)

// perfBudget is the required performance threshold: redemption and reissue at
// the 10,000-code scale must complete within 100ms.
const perfBudget = 100 * time.Millisecond

const perfBatchSize = 10_000

// TestPerformance_IssueBatch10k_Under100ms measures generation, hashing and
// table insertion of a 10,000-code batch ("重发" scale).
func TestPerformance_IssueBatch10k_Under100ms(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping performance threshold test in -short mode")
	}
	ctx := context.Background()
	for run := 0; run < 3; run++ {
		store := NewMemoryStore()
		m := NewManager(store, WithBatchSize(perfBatchSize))

		start := time.Now()
		batch, codes, err := m.IssueBatch(ctx, "perf-issue")
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("IssueBatch: %v", err)
		}
		if batch.Size != perfBatchSize || len(codes) != perfBatchSize {
			t.Fatalf("batch size = %d codes = %d, want %d", batch.Size, len(codes), perfBatchSize)
		}
		if rows := store.Rows(); len(rows) != perfBatchSize {
			t.Fatalf("table rows = %d, want %d", len(rows), perfBatchSize)
		}
		t.Logf("IssueBatch(%d) run %d: %v", perfBatchSize, run+1, elapsed)
		if !raceDetectorEnabled && elapsed > perfBudget {
			t.Fatalf("IssueBatch(%d) took %v, exceeds budget %v", perfBatchSize, elapsed, perfBudget)
		}
	}
}

// TestPerformance_RedeemAndReissue10k_Under100ms measures one redemption
// against a 10k-code ledger followed by whole-batch rotation that generates
// and persists a fresh 10k-code batch: the exact "1 万码的核销与重发" budget.
func TestPerformance_RedeemAndReissue10k_Under100ms(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping performance threshold test in -short mode")
	}
	ctx := context.Background()
	store := NewMemoryStore()
	m := NewManager(store, WithBatchSize(perfBatchSize))
	_, codes, err := m.IssueBatch(ctx, "perf-redeem")
	if err != nil {
		t.Fatal(err)
	}

	current := codes
	for run := 0; run < 3; run++ {
		start := time.Now()
		result, err := m.Redeem(ctx, "perf-redeem", current[0])
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("Redeem run %d: %v", run+1, err)
		}
		if result.Outcome != OutcomeRedeemed || !result.Rotated {
			t.Fatalf("run %d unexpected result: %+v", run+1, result)
		}
		if len(result.NewCodes) != perfBatchSize {
			t.Fatalf("reissued codes = %d, want %d", len(result.NewCodes), perfBatchSize)
		}
		t.Logf("Redeem+reissue(%d) run %d: %v", perfBatchSize, run+1, elapsed)
		if !raceDetectorEnabled && elapsed > perfBudget {
			t.Fatalf("Redeem+reissue(%d) took %v, exceeds budget %v", perfBatchSize, elapsed, perfBudget)
		}
		current = result.NewCodes
	}
}

// TestPerformance_Drain10kRedemptions measures redeeming every code in a
// 10k batch under the manual policy (pure one-time write-off, no reissue).
func TestPerformance_Drain10kRedemptions(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping performance threshold test in -short mode")
	}
	ctx := context.Background()
	store := NewMemoryStore()
	m := NewManager(store, WithBatchSize(perfBatchSize), WithRotationPolicy(RotateManually), WithLowRemainingThreshold(0))
	_, codes, err := m.IssueBatch(ctx, "perf-drain")
	if err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	for i, code := range codes {
		res, err := m.Redeem(ctx, "perf-drain", code)
		if err != nil {
			t.Fatalf("redeem code %d: %v", i, err)
		}
		if res.Outcome != OutcomeRedeemed {
			t.Fatalf("code %d outcome = %s", i, res.Outcome)
		}
	}
	elapsed := time.Since(start)
	remaining, _ := m.Remaining(ctx, "perf-drain")
	if remaining != 0 {
		t.Fatalf("remaining = %d, want 0", remaining)
	}
	t.Logf("Drain %d redemptions: %v", perfBatchSize, elapsed)
	if !raceDetectorEnabled && elapsed > perfBudget {
		t.Fatalf("Drain %d redemptions took %v, exceeds budget %v", perfBatchSize, elapsed, perfBudget)
	}
}

func BenchmarkIssueBatch10k(b *testing.B) {
	ctx := context.Background()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		m := NewManager(NewMemoryStore(), WithBatchSize(perfBatchSize))
		_, codes, err := m.IssueBatch(ctx, "bench")
		if err != nil {
			b.Fatal(err)
		}
		if len(codes) != perfBatchSize {
			b.Fatalf("codes = %d", len(codes))
		}
	}
}

func BenchmarkRedeemRotateReissue10k(b *testing.B) {
	ctx := context.Background()
	m := NewManager(NewMemoryStore(), WithBatchSize(perfBatchSize))
	_, codes, err := m.IssueBatch(ctx, "bench")
	if err != nil {
		b.Fatal(err)
	}
	current := codes
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		result, err := m.Redeem(ctx, "bench", current[0])
		if err != nil {
			b.Fatal(err)
		}
		current = result.NewCodes
	}
}

func BenchmarkRedeemDrainManual10k(b *testing.B) {
	ctx := context.Background()
	m := NewManager(NewMemoryStore(), WithBatchSize(perfBatchSize), WithRotationPolicy(RotateManually), WithLowRemainingThreshold(0))
	_, codes, err := m.IssueBatch(ctx, "bench")
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		code := codes[i%perfBatchSize]
		if _, err := m.Redeem(ctx, "bench", code); err != nil {
			b.Fatal(err)
		}
	}
}
