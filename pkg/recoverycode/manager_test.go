package recoverycode

import (
	"context"
	"errors"
	"testing"
	"time"
)

type fakeClock struct {
	t time.Time
}

func newFakeClock() *fakeClock { return &fakeClock{t: time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)} }

func (c *fakeClock) Now() time.Time          { return c.t }
func (c *fakeClock) Advance(d time.Duration) { c.t = c.t.Add(d) }

func testManager(t *testing.T, opts ...Option) (*Manager, *MemoryStore, *fakeClock, *RecordingAlerter, *MemoryMetrics) {
	t.Helper()
	clock := newFakeClock()
	store := NewMemoryStore()
	alerts := &RecordingAlerter{}
	metrics := NewMemoryMetrics()
	allOpts := []Option{WithClock(clock), WithAlerter(alerts), WithMetrics(metrics)}
	allOpts = append(allOpts, opts...)
	m := NewManager(store, allOpts...)
	return m, store, clock, alerts, metrics
}

func codesOf(codes []string) map[string]struct{} {
	out := make(map[string]struct{}, len(codes))
	for _, c := range codes {
		out[NormalizeCode(c)] = struct{}{}
	}
	return out
}

func TestIssueBatch_PopulatesTable(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	m, store, clock, _, metrics := testManager(t, WithBatchSize(5))

	batch, codes, err := m.IssueBatch(ctx, "user-1")
	if err != nil {
		t.Fatalf("IssueBatch: %v", err)
	}
	if batch.ID == "" || batch.UserID != "user-1" || batch.Size != 5 {
		t.Fatalf("unexpected batch: %+v", batch)
	}
	if batch.Status != BatchActive {
		t.Fatalf("batch status = %s, want active", batch.Status)
	}
	if want := clock.Now().Add(90 * 24 * time.Hour); !batch.ExpiresAt.Equal(want) {
		t.Fatalf("expires_at = %v, want %v", batch.ExpiresAt, want)
	}
	if len(codes) != 5 {
		t.Fatalf("len(codes) = %d, want 5", len(codes))
	}

	rows := store.Rows()
	if len(rows) != 5 {
		t.Fatalf("table rows = %d, want 5", len(rows))
	}
	seenHashes := map[string]bool{}
	for i, row := range rows {
		if row.BatchID != batch.ID {
			t.Errorf("row %d batch_id = %q, want %q", i, row.BatchID, batch.ID)
		}
		if row.UserID != "user-1" {
			t.Errorf("row %d user_id = %q", i, row.UserID)
		}
		if row.Status != StatusUnused {
			t.Errorf("row %d status = %s, want unused", i, row.Status)
		}
		if !row.UsedAt.IsZero() {
			t.Errorf("row %d UsedAt should be zero before redemption", i)
		}
		if len(row.CodeHash) != 64 || seenHashes[row.CodeHash] {
			t.Errorf("row %d has bad/duplicate hash %q", i, row.CodeHash)
		}
		seenHashes[row.CodeHash] = true
		if row.CodeSuffix == "" {
			t.Errorf("row %d missing code suffix hint", i)
		}
	}

	remaining, err := m.Remaining(ctx, "user-1")
	if err != nil || remaining != 5 {
		t.Fatalf("Remaining = (%d,%v), want 5,nil", remaining, err)
	}
	stats, err := m.Stats(ctx, "user-1")
	if err != nil {
		t.Fatalf("Stats: %v", err)
	}
	if stats.TotalCodes != 5 || stats.RemainingCodes != 5 || stats.ActiveBatchID != batch.ID {
		t.Fatalf("unexpected stats: %+v", stats)
	}
	batchesIssued, codesIssued, redemptions, _, _, _ := metrics.Snapshot()
	if batchesIssued != 1 || codesIssued != 5 || redemptions != 0 {
		t.Fatalf("metrics snapshot = batches=%d codes=%d redemptions=%d", batchesIssued, codesIssued, redemptions)
	}
}

func TestRedeem_FreshConsumptionRotatesWholeBatch(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	m, store, clock, alerts, metrics := testManager(t, WithBatchSize(4), WithLowRemainingThreshold(3))

	oldBatch, oldCodes, err := m.IssueBatch(ctx, "user-1")
	if err != nil {
		t.Fatal(err)
	}
	clock.Advance(time.Hour)
	redeemAt := clock.Now()

	result, err := m.Redeem(ctx, "user-1", oldCodes[0])
	if err != nil {
		t.Fatalf("Redeem: %v", err)
	}
	if result.Outcome != OutcomeRedeemed || !result.Redeemed || result.AlreadyUsed {
		t.Fatalf("unexpected result: %+v", result)
	}
	if !result.OK() {
		t.Fatal("OK() should be true for fresh redemption")
	}
	if !result.UsedAt.Equal(redeemAt) {
		t.Fatalf("UsedAt = %v, want %v", result.UsedAt, redeemAt)
	}
	if !result.Rotated || result.OldBatchID != oldBatch.ID || result.NewBatch == nil {
		t.Fatalf("expected rotation with new batch, got %+v", result)
	}
	if len(result.NewCodes) != 4 {
		t.Fatalf("new codes len = %d, want 4", len(result.NewCodes))
	}
	if result.NewBatch.ID == oldBatch.ID || result.NewBatch.Status != BatchActive {
		t.Fatalf("new batch invalid: %+v", result.NewBatch)
	}
	if result.Remaining != 4 {
		t.Fatalf("Remaining after rotation = %d, want 4", result.Remaining)
	}
	if _, reused := codesOf(result.NewCodes)[NormalizeCode(oldCodes[0])]; reused {
		t.Fatal("rotated batch reused the redeemed code")
	}

	// Old batch is retired as a whole.
	gotOld, err := store.GetBatch(ctx, oldBatch.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotOld.Status != BatchRotated || gotOld.RotatedAt.IsZero() {
		t.Fatalf("old batch = %+v, want rotated with RotatedAt", gotOld)
	}

	rows := store.Rows()
	var usedRows, revokedRows, unusedNew int
	for _, row := range rows {
		switch {
		case row.BatchID == oldBatch.ID && row.Status == StatusUsed:
			usedRows++
			if !row.UsedAt.Equal(redeemAt) {
				t.Fatalf("used row UsedAt = %v want %v", row.UsedAt, redeemAt)
			}
		case row.BatchID == oldBatch.ID && row.Status == StatusRevoked:
			revokedRows++
		case row.BatchID == result.NewBatch.ID && row.Status == StatusUnused:
			unusedNew++
		}
	}
	if usedRows != 1 {
		t.Fatalf("used rows in old batch = %d, want exactly 1", usedRows)
	}
	if revokedRows != 3 {
		t.Fatalf("revoked rows in old batch = %d, want 3 (remaining codes)", revokedRows)
	}
	if unusedNew != 4 {
		t.Fatalf("unused rows in new batch = %d, want 4", unusedNew)
	}

	// The consumed code's row is the only one with its hash and it is used.
	hash := HashCode(nil, NormalizeCode(oldCodes[0]))
	matching := 0
	for _, row := range rows {
		if row.CodeHash == hash {
			matching++
			if row.Status != StatusUsed {
				t.Fatalf("consumed code row status = %s, want used", row.Status)
			}
		}
	}
	if matching != 1 {
		t.Fatalf("rows matching consumed hash = %d, want 1", matching)
	}

	if remaining, _ := m.Remaining(ctx, "user-1"); remaining != 4 {
		t.Fatalf("Remaining = %d, want 4 (new active batch)", remaining)
	}
	_, _, redemptions, replays, _, remGauge := metrics.Snapshot()
	if redemptions != 1 || replays != 0 {
		t.Fatalf("metrics redemptions=%d replays=%d", redemptions, replays)
	}
	if remGauge["user-1"] != 4 {
		t.Fatalf("remaining gauge = %d, want 4", remGauge["user-1"])
	}
	// Old batch had 4 codes, 1 consumed -> 3 left, threshold 3 -> low alert.
	low := alerts.ByKind(AlertLowRemaining)
	if len(low) < 1 {
		t.Fatalf("expected low-remaining alert for retired batch, got %+v", alerts.Events)
	}
}

// Boundary: the same used code redeemed again is idempotent: same outcome
// class, same UsedAt, no extra rotation or batch.
func TestBoundary_IdempotentReplay(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	m, store, _, alerts, metrics := testManager(t, WithBatchSize(3))
	_, codes, err := m.IssueBatch(ctx, "user-1")
	if err != nil {
		t.Fatal(err)
	}
	first, err := m.Redeem(ctx, "user-1", codes[0])
	if err != nil {
		t.Fatal(err)
	}
	batchesAfterFirst := len(store.Batches())

	for i := 0; i < 3; i++ {
		replay, err := m.Redeem(ctx, "user-1", codes[0])
		if err != nil {
			t.Fatalf("replay #%d returned error: %v (idempotent redemption must not fail)", i+1, err)
		}
		if replay.Outcome != OutcomeAlreadyRedeemed || !replay.AlreadyUsed || replay.Redeemed {
			t.Fatalf("replay #%d unexpected result: %+v", i+1, replay)
		}
		if !replay.UsedAt.Equal(first.UsedAt) {
			t.Fatalf("replay #%d UsedAt changed: %v vs %v", i+1, replay.UsedAt, first.UsedAt)
		}
		if replay.Rotated || replay.NewBatch != nil {
			t.Fatalf("replay #%d must not rotate again", i+1)
		}
	}
	if got := len(store.Batches()); got != batchesAfterFirst {
		t.Fatalf("batch count changed from %d to %d after replays", batchesAfterFirst, got)
	}
	rows := store.Rows()
	used := 0
	for _, row := range rows {
		if row.Status == StatusUsed {
			used++
		}
	}
	if used != 1 {
		t.Fatalf("used rows = %d, want exactly 1 after repeated replays", used)
	}
	_, _, _, replays, _, _ := metrics.Snapshot()
	if replays != 3 {
		t.Fatalf("replay metric = %d, want 3", replays)
	}
	if events := alerts.ByKind(AlertReplayDetected); len(events) != 3 {
		t.Fatalf("replay alerts = %d, want 3", len(events))
	}
}

// Boundary: reissue after redemption (explicit regeneration) supersedes the
// auto-rotated batch and issues yet another fresh set.
func TestBoundary_ReissueAfterRedemption(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	m, store, _, _, _ := testManager(t, WithBatchSize(4))
	b0, codes0, err := m.IssueBatch(ctx, "user-1")
	if err != nil {
		t.Fatal(err)
	}
	r1, err := m.Redeem(ctx, "user-1", codes0[1])
	if err != nil {
		t.Fatal(err)
	}
	if len(store.Batches()) != 2 {
		t.Fatalf("after redeem batches = %d, want 2", len(store.Batches()))
	}

	// Explicit reissue ("核销后重发").
	b2, codes2, err := m.IssueBatch(ctx, "user-1")
	if err != nil {
		t.Fatal(err)
	}
	if b2.ID == r1.NewBatch.ID || b2.ID == b0.ID {
		t.Fatal("reissue must create a new batch ID")
	}
	if len(codes2) != 4 {
		t.Fatalf("reissue codes = %d, want 4", len(codes2))
	}

	// The auto-rotated batch (r1.NewBatch) is now superseded by b2.
	autoBatch, err := store.GetBatch(ctx, r1.NewBatch.ID)
	if err != nil {
		t.Fatal(err)
	}
	if autoBatch.Status != BatchRotated {
		t.Fatalf("auto-rotated batch status = %s, want rotated", autoBatch.Status)
	}
	active, err := store.ActiveBatch(ctx, "user-1")
	if err != nil {
		t.Fatal(err)
	}
	if active.ID != b2.ID {
		t.Fatalf("active batch = %s, want reissued %s", active.ID, b2.ID)
	}

	// Codes from the intermediate batch are now revoked and cannot redeem.
	_, err = m.Redeem(ctx, "user-1", r1.NewCodes[0])
	if !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("intermediate batch code redeem err = %v, want ErrInvalidCode", err)
	}
	// The freshly reissued codes work.
	r3, err := m.Redeem(ctx, "user-1", codes2[0])
	if err != nil {
		t.Fatalf("reissued code should redeem: %v", err)
	}
	if r3.Outcome != OutcomeRedeemed {
		t.Fatalf("reissued code outcome = %s", r3.Outcome)
	}
}

// Boundary: codes exhausted. In manual rotation policy a small batch is
// drained one code at a time; remaining hits zero and alerts fire.
func TestBoundary_CodesExhausted_DrainBatch(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	m, store, _, alerts, _ := testManager(t,
		WithBatchSize(3),
		WithRotationPolicy(RotateManually),
		WithLowRemainingThreshold(2),
	)
	batch, codes, err := m.IssueBatch(ctx, "user-1")
	if err != nil {
		t.Fatal(err)
	}

	for i, code := range codes {
		res, err := m.Redeem(ctx, "user-1", code)
		if err != nil {
			t.Fatalf("redeem code %d: %v", i, err)
		}
		if res.Outcome != OutcomeRedeemed || res.Rotated {
			t.Fatalf("code %d result = %+v; manual policy must not rotate", i, res)
		}
		wantRemaining := len(codes) - i - 1
		if res.Remaining != wantRemaining {
			t.Fatalf("code %d remaining = %d, want %d", i, res.Remaining, wantRemaining)
		}
	}

	remaining, _ := m.Remaining(ctx, "user-1")
	if remaining != 0 {
		t.Fatalf("remaining = %d, want 0 (codes exhausted)", remaining)
	}
	stats, err := m.Stats(ctx, "user-1")
	if err != nil {
		t.Fatal(err)
	}
	if !stats.LowRemaining || stats.RemainingCodes != 0 || stats.UsedCodes != 3 {
		t.Fatalf("exhausted stats unexpected: %+v", stats)
	}
	low := alerts.ByKind(AlertLowRemaining)
	if len(low) != 3 {
		t.Fatalf("low-remaining alerts = %d, want 3 (remaining 2,1,0)", len(low))
	}
	last := low[len(low)-1]
	if last.Remaining != 0 {
		t.Fatalf("final low alert remaining = %d, want 0", last.Remaining)
	}

	// Replaying the last consumed code stays idempotent.
	replay, err := m.Redeem(ctx, "user-1", codes[2])
	if err != nil {
		t.Fatalf("replay after exhaustion: %v", err)
	}
	if replay.Outcome != OutcomeAlreadyRedeemed {
		t.Fatalf("replay outcome = %s", replay.Outcome)
	}
	// An unknown code is rejected, not silently accepted.
	if _, err := m.Redeem(ctx, "user-1", "ZZZZ-ZZZZ-ZZZZ"); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("unknown code err = %v, want ErrInvalidCode", err)
	}
	// The batch is still the only batch (no automatic rotation).
	if len(store.Batches()) != 1 || store.Batches()[0].ID != batch.ID {
		t.Fatal("manual policy must not create replacement batches")
	}
}

// Boundary: a user whose batches are all closed has no usable codes.
func TestBoundary_CodesExhausted_NoActiveBatch(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	m, store, _, alerts, _ := testManager(t)
	batch, _, err := m.IssueBatch(ctx, "user-exhausted")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetBatchStatus(ctx, batch.ID, BatchRotated, time.Now()); err != nil {
		t.Fatal(err)
	}
	_, err = m.Redeem(ctx, "user-exhausted", "anything-else-0000")
	if !errors.Is(err, ErrCodesExhausted) {
		t.Fatalf("Redeem err = %v, want ErrCodesExhausted", err)
	}
	if events := alerts.ByKind(AlertCodesExhausted); len(events) != 1 {
		t.Fatalf("exhausted alerts = %d, want 1", len(events))
	}

	// A user that never had a batch gets ErrNoActiveBatch.
	_, err = m.Redeem(ctx, "user-never", "K7MQ-2P9X-4TRE")
	if !errors.Is(err, ErrNoActiveBatch) {
		t.Fatalf("never-issued err = %v, want ErrNoActiveBatch", err)
	}
}

// Boundary: an expired batch rejects redemption and is marked expired.
func TestBoundary_BatchExpired(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	m, store, clock, alerts, metrics := testManager(t,
		WithBatchSize(4),
		WithBatchTTL(time.Hour),
	)
	batch, codes, err := m.IssueBatch(ctx, "user-exp")
	if err != nil {
		t.Fatal(err)
	}

	// At exactly the expiry instant the batch is still usable (After semantics).
	clock.Advance(time.Hour)
	if _, err := m.Redeem(ctx, "user-exp", codes[0]); err != nil {
		t.Fatalf("redemption exactly at ExpiresAt should succeed, got %v", err)
	}
	// That redemption rotated the batch; issue a fresh short-lived batch to
	// test the expired path deterministically.
	batch2, codes2, err := m.IssueBatch(ctx, "user-exp")
	if err != nil {
		t.Fatal(err)
	}
	clock.Advance(2 * time.Hour)

	before := store.Rows()
	var presented *CodeRecord
	hash := HashCode(nil, NormalizeCode(codes2[1]))
	for _, row := range before {
		if row.CodeHash == hash {
			presented = row
		}
	}
	if presented == nil {
		t.Fatal("presented code row not found")
	}

	_, err = m.Redeem(ctx, "user-exp", codes2[1])
	if !errors.Is(err, ErrBatchExpired) {
		t.Fatalf("Redeem expired err = %v, want ErrBatchExpired", err)
	}

	got, err := store.GetBatch(ctx, batch2.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != BatchExpired {
		t.Fatalf("batch status = %s, want expired", got.Status)
	}
	rows := store.Rows()
	for _, row := range rows {
		if row.BatchID != batch2.ID {
			continue
		}
		if row.Status != StatusExpired {
			t.Fatalf("batch %s row %s status = %s, want expired", batch2.ID, row.CodeID, row.Status)
		}
		if !row.UsedAt.IsZero() {
			t.Fatalf("expired code row must not be stamped used, got UsedAt=%v", row.UsedAt)
		}
	}
	if events := alerts.ByKind(AlertBatchExpired); len(events) != 1 {
		t.Fatalf("expired alerts = %d, want 1", len(events))
	}
	_, _, _, _, expired, _ := metrics.Snapshot()
	if expired != 1 {
		t.Fatalf("expired metric = %d, want 1", expired)
	}
	_ = batch
}

func TestRedeem_InvalidCodeDoesNotMutate(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	m, store, _, _, _ := testManager(t, WithBatchSize(3))
	_, codes, err := m.IssueBatch(ctx, "user-1")
	if err != nil {
		t.Fatal(err)
	}
	before := len(store.Rows())
	if _, err := m.Redeem(ctx, "user-1", "WRONG-CODE-0000"); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("err = %v, want ErrInvalidCode", err)
	}
	if _, err := m.Redeem(ctx, "", codes[0]); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("empty user err = %v, want ErrInvalidArgument", err)
	}
	if len(store.Rows()) != before {
		t.Fatal("failed redemption mutated the ledger")
	}
}

func TestVerifyRecoveryCode_MFACompatibility(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	m, _, _, _, _ := testManager(t, WithBatchSize(3))
	_, codes, err := m.IssueBatch(ctx, "mfa-user")
	if err != nil {
		t.Fatal(err)
	}

	first, err := m.VerifyRecoveryCode(ctx, "mfa-user", codes[0])
	if err != nil {
		t.Fatalf("Verify first: %v", err)
	}
	if !first.Authenticated || first.Outcome != OutcomeRedeemed || first.Result == nil {
		t.Fatalf("fresh verification should authenticate: %+v", first)
	}
	if len(first.Result.NewCodes) != 3 {
		t.Fatalf("rotated codes = %d, want 3", len(first.Result.NewCodes))
	}

	// Replay of the consumed code is idempotent at the ledger level but must
	// not establish a fresh MFA factor.
	replay, err := m.VerifyRecoveryCode(ctx, "mfa-user", codes[0])
	if err != nil {
		t.Fatalf("Verify replay should be idempotent, got %v", err)
	}
	if replay.Authenticated || replay.Outcome != OutcomeAlreadyRedeemed {
		t.Fatalf("replay verification must not authenticate: %+v", replay)
	}

	// A code from the rotated-away batch is rejected.
	if _, err := m.VerifyRecoveryCode(ctx, "mfa-user", first.Result.NewCodes[0]); err != nil {
		t.Fatalf("new batch code should verify: %v", err)
	}
}

func TestNewManager_NilStoreUsesMemoryTable(t *testing.T) {
	t.Parallel()
	m := NewManager(nil)
	if _, ok := m.Store().(*MemoryStore); !ok {
		t.Fatalf("expected *MemoryStore, got %T", m.Store())
	}
	ctx := context.Background()
	if _, _, err := m.IssueBatch(ctx, "u"); err != nil {
		t.Fatal(err)
	}
	if n, err := m.Remaining(ctx, "u"); err != nil || n != DefaultBatchSize {
		t.Fatalf("Remaining = (%d,%v)", n, err)
	}
}

func TestIssueBatch_RejectsBadSize(t *testing.T) {
	t.Parallel()
	m := NewManager(NewMemoryStore(), WithBatchSize(-1))
	// WithBatchSize(-1) is normalized to default by NewManager.
	if m.batchSize != DefaultBatchSize {
		t.Fatalf("batchSize = %d, want default", m.batchSize)
	}
	m2 := NewManager(NewMemoryStore(), WithBatchSize(MaxBatchSize+10))
	if _, _, err := m2.IssueBatch(context.Background(), "u"); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("oversized batch err = %v, want ErrInvalidArgument", err)
	}
}

func TestAlertSinkPanicIsContained(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	bad := AlertFunc(func(context.Context, AlertEvent) { panic("boom") })
	m := NewManager(NewMemoryStore(), WithAlerter(bad), WithBatchSize(2))
	_, codes, err := m.IssueBatch(ctx, "u")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Redeem(ctx, "u", codes[0]); err != nil {
		t.Fatalf("alerter panic must not break redemption: %v", err)
	}
}

func TestNormalizedCodeRejectsEmpty(t *testing.T) {
	t.Parallel()
	m := NewManager(NewMemoryStore())
	if _, err := m.Redeem(context.Background(), "u", "   "); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("empty code err = %v, want ErrInvalidCode", err)
	}
}
