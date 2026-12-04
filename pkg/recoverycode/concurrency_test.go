package recoverycode

import (
	"context"
	"sync"
	"testing"
)

// TestBoundary_ConcurrentRedeemSameCode_Two is the literal boundary: the same
// code redeemed by two concurrent requests. Exactly one consumes it and
// rotates; the other is an idempotent AlreadyRedeemed replay.
func TestBoundary_ConcurrentRedeemSameCode_Two(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := NewMemoryStore()
	m := NewManager(store, WithBatchSize(8), WithAlerter(&RecordingAlerter{}))
	_, codes, err := m.IssueBatch(ctx, "concurrent-user")
	if err != nil {
		t.Fatal(err)
	}
	code := codes[0]

	start := make(chan struct{})
	var wg sync.WaitGroup
	results := make([]*RedeemResult, 2)
	errs := make([]error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			results[i], errs[i] = m.Redeem(ctx, "concurrent-user", code)
		}(i)
	}
	close(start)
	wg.Wait()

	var redeemed, already int
	for i, err := range errs {
		if err != nil {
			t.Fatalf("goroutine %d returned error: %v", i, err)
		}
		switch results[i].Outcome {
		case OutcomeRedeemed:
			redeemed++
			if !results[i].Rotated || results[i].NewBatch == nil || len(results[i].NewCodes) != 8 {
				t.Fatalf("winner result missing rotation payload: %+v", results[i])
			}
		case OutcomeAlreadyRedeemed:
			already++
		default:
			t.Fatalf("goroutine %d unexpected outcome %q", i, results[i].Outcome)
		}
	}
	if redeemed != 1 || already != 1 {
		t.Fatalf("outcomes: redeemed=%d already=%d, want 1/1", redeemed, already)
	}

	assertSingleConsumption(t, store, code, 2)
}

// TestBoundary_ConcurrentRedeemSameCode_Many hammers one code from many
// goroutines to stress serialization and the row CAS.
func TestBoundary_ConcurrentRedeemSameCode_Many(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	const goroutines = 64
	store := NewMemoryStore()
	metrics := NewMemoryMetrics()
	m := NewManager(store, WithBatchSize(10), WithMetrics(metrics))
	_, codes, err := m.IssueBatch(ctx, "hammer-user")
	if err != nil {
		t.Fatal(err)
	}
	code := codes[len(codes)-1]

	start := make(chan struct{})
	var wg sync.WaitGroup
	var mu sync.Mutex
	var redeemed, already, failures int
	usedAtValues := map[string]struct{}{}
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			res, err := m.Redeem(ctx, "hammer-user", code)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				failures++
				return
			}
			switch res.Outcome {
			case OutcomeRedeemed:
				redeemed++
				usedAtValues[res.UsedAt.Format("2006-01-02T15:04:05.000000000Z")] = struct{}{}
			case OutcomeAlreadyRedeemed:
				already++
			}
		}()
	}
	close(start)
	wg.Wait()

	if failures != 0 {
		t.Fatalf("concurrent redemptions produced %d errors", failures)
	}
	if redeemed != 1 {
		t.Fatalf("fresh redemptions = %d, want exactly 1", redeemed)
	}
	if already != goroutines-1 {
		t.Fatalf("idempotent replays = %d, want %d", already, goroutines-1)
	}
	if len(usedAtValues) != 1 {
		t.Fatalf("winner recorded %d distinct UsedAt values, want 1", len(usedAtValues))
	}
	assertSingleConsumption(t, store, code, 2)

	_, _, _, replays, _, _ := metrics.Snapshot()
	if replays != goroutines-1 {
		t.Fatalf("replay metric = %d, want %d", replays, goroutines-1)
	}
}

// TestConcurrent_RedeemDistinctCodes_ManualPolicy redeems every code of a
// batch concurrently under RotateManually. Each row is consumed exactly once
// and no rotation occurs.
func TestConcurrent_RedeemDistinctCodes_ManualPolicy(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	const n = 32
	store := NewMemoryStore()
	m := NewManager(store, WithBatchSize(n), WithRotationPolicy(RotateManually))
	_, codes, err := m.IssueBatch(ctx, "distinct-user")
	if err != nil {
		t.Fatal(err)
	}

	start := make(chan struct{})
	var wg sync.WaitGroup
	var mu sync.Mutex
	successes, failures := 0, 0
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(code string) {
			defer wg.Done()
			<-start
			res, err := m.Redeem(ctx, "distinct-user", code)
			mu.Lock()
			defer mu.Unlock()
			if err != nil || res.Outcome != OutcomeRedeemed {
				failures++
				return
			}
			successes++
		}(codes[i])
	}
	close(start)
	wg.Wait()

	if failures != 0 || successes != n {
		t.Fatalf("concurrent distinct redemptions: successes=%d failures=%d, want %d/0", successes, failures, n)
	}
	used := 0
	for _, row := range store.Rows() {
		if row.Status == StatusUsed && !row.UsedAt.IsZero() {
			used++
		}
	}
	if used != n {
		t.Fatalf("used rows = %d, want %d", used, n)
	}
	if batches := store.Batches(); len(batches) != 1 {
		t.Fatalf("batches = %d, want 1 (manual policy, no rotation)", len(batches))
	}
	if remaining, _ := m.Remaining(ctx, "distinct-user"); remaining != 0 {
		t.Fatalf("remaining = %d, want 0", remaining)
	}
}

// assertSingleConsumption verifies the code's hash has exactly one ledger row
// which is used with a non-zero UsedAt, and that the user has exactly
// expectedBatches batches (initial + one rotation).
func assertSingleConsumption(t *testing.T, store *MemoryStore, plaintextCode string, expectedBatches int) {
	t.Helper()
	hash := HashCode(nil, NormalizeCode(plaintextCode))
	var rowsForHash []*CodeRecord
	for _, row := range store.Rows() {
		if row.CodeHash == hash {
			rowsForHash = append(rowsForHash, row)
		}
	}
	if len(rowsForHash) != 1 {
		t.Fatalf("ledger rows for code = %d, want exactly 1", len(rowsForHash))
	}
	row := rowsForHash[0]
	if row.Status != StatusUsed {
		t.Fatalf("code status = %s, want used", row.Status)
	}
	if row.UsedAt.IsZero() {
		t.Fatal("used code has no UsedAt timestamp")
	}
	if got := len(store.Batches()); got != expectedBatches {
		t.Fatalf("batches = %d, want %d (exactly one rotation)", got, expectedBatches)
	}
}
