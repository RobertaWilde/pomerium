package recoverycode

import (
	"context"
	"fmt"
	"io"
	"time"
)

// counterReader emits an unbounded deterministic byte sequence so examples
// produce stable codes without crypto/rand.
type counterReader struct{ next byte }

func (r *counterReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = r.next
		r.next++
	}
	return len(p), nil
}

var _ io.Reader = (*counterReader)(nil)

// ExampleManager shows the end-to-end flow: issue a batch,
// redeem one code (which consumes it and rotates the whole batch), then
// replay the same code idempotently.
func ExampleManager() {
	clock := FuncClock(func() time.Time {
		return time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	})
	m := NewManager(
		NewMemoryStore(),
		WithClock(clock),
		WithBatchSize(1),
		WithRandom(&counterReader{}),
	)
	ctx := context.Background()

	batch, codes, err := m.IssueBatch(ctx, "alice")
	if err != nil {
		panic(err)
	}
	fmt.Println("batch:", batch.Status)
	fmt.Println("issued code:", codes[0])

	first, err := m.Redeem(ctx, "alice", codes[0])
	if err != nil {
		panic(err)
	}
	fmt.Println("first redeem:", first.Outcome, "rotated=", first.Rotated, "new codes=", len(first.NewCodes))

	replay, err := m.Redeem(ctx, "alice", codes[0])
	if err != nil {
		panic(err)
	}
	fmt.Println("replay:", replay.Outcome, "same used-at=", replay.UsedAt.Equal(first.UsedAt))

	remaining, _ := m.Remaining(ctx, "alice")
	fmt.Println("remaining:", remaining)

	// Output:
	// batch: active
	// issued code: ABCD-EFGH-JKMN
	// first redeem: redeemed rotated= true new codes= 1
	// replay: already_redeemed same used-at= true
	// remaining: 1
}
