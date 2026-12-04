# recoverycode

One-time recovery codes with whole-batch rotation for Pomerium's MFA flow.

The problem this solves: recovery codes that are printed and kept next to a
monitor remain valid after use, so a leaked or observed sheet can be replayed
indefinitely. This package enforces that every code is redeemed at most once,
that consuming any code immediately rotates the entire batch (the printed sheet
is superseded), and that operators can track remaining codes and receive alerts
before a user is locked out.

## Ledger table

The core structure is the `CodeRecord` ledger row — the required
「批次 - 码 - 使用时刻 - 状态」table:

| Column      | Field        | Meaning |
|-------------|--------------|---------|
| 批次        | `BatchID`    | The batch (`Batch`) the code belongs to |
| 码          | `CodeHash`   | Hex HMAC-SHA256 of the normalized code keyed with the server pepper; plaintext is never stored. `CodeSuffix` is a non-secret last-4 hint |
| 使用时刻    | `UsedAt`     | The instant of redemption; zero until the row is consumed |
| 状态        | `Status`     | `unused` → `used`; or `revoked` / `expired` when the batch is retired |

Batches (`Batch`) carry `UserID`, `Size`, `CreatedAt`, `ExpiresAt`,
`RotatedAt` and `Status` (`active` / `rotated` / `expired` / `revoked`).

The built-in `MemoryStore` is a concurrency-safe implementation of the
`Store` interface (maps + `sync.RWMutex`, maintained per-batch counters). A
databroker or SQL-backed `Store` can replace it without changing the manager
or HTTP layer.

## Semantics

- **One-time redemption.** `Manager.Redeem` performs a compare-and-set
  `unused → used` (`MemoryStore.CASRedeemCode`) and stamps `UsedAt` exactly
  once. Concurrent redemptions of the same code are serialized by the
  manager mutex; exactly one caller gets `OutcomeRedeemed`.
- **Idempotent replay.** Presenting an already-used code returns
  `OutcomeAlreadyRedeemed` with the original `UsedAt` and `nil` error. It does
  not consume anything twice, does not create another batch, and emits a
  `replay_detected` alert/metric. Repeated or concurrent calls therefore have
  the same effect as one redemption.
- **Whole-batch rotation (default `RotateOnRedeem`).** A successful fresh
  redemption marks the old batch `rotated`, revokes all its remaining unused
  rows, and generates + persists a brand-new batch. The new plaintext codes
  are returned once in `RedeemResult.NewCodes` for display/printing.
- **Explicit reissue.** `IssueBatch` (the "核销后重发" / regenerate path)
  supersedes the current active batch and issues a fresh one.
- **Remaining count and alerts.** `Manager.Remaining` / `Stats` report usable
  codes; `WithLowRemainingThreshold` fires `AlertLowRemaining` (and
  `AlertCodesExhausted`, `AlertBatchExpired`, `AlertReplayDetected`) through
  the `Alerter` seam. `MemoryMetrics` and the optional
  `pkg/recoverycode/prometheusmetrics` adapter expose counters/gauges.
- **Expiry.** Batches have a configurable TTL (`WithBatchTTL`; default 90
  days, `0` disables). Redeeming against an expired batch marks it and its
  rows `expired` and returns `errors.Is(err, ErrBatchExpired)`. A clock is
  injectable via `WithClock` for deterministic tests.
- **Manual drain policy.** `WithRotationPolicy(RotateManually)` disables
  auto-rotation so a batch can be consumed code-by-code; this is used by the
  exhaustion and low-count alert tests and fits operators that prefer
  conventional multi-code batches plus explicit regeneration.

The MFA-facing seam is `Manager.VerifyRecoveryCode`, which returns a
`Verification` with `Authenticated == true` only for a fresh redemption;
idempotent replays are reported but do not establish a new factor.

## Quick start

```go
import "github.com/pomerium/pomerium/pkg/recoverycode"

clock := recoverycode.SystemClock{}
m := recoverycode.NewManager(
    recoverycode.NewMemoryStore(),
    recoverycode.WithPepper(sharedKey),          // Pomerium SharedKey
    recoverycode.WithBatchSize(10),
    recoverycode.WithBatchTTL(90 * 24 * time.Hour),
    recoverycode.WithLowRemainingThreshold(3),
    recoverycode.WithAlerter(recoverycode.LogAlerter{}),
    recoverycode.WithMetrics(prometheusmetrics.NewMetrics(registry)),
)

batch, codes, err := m.IssueBatch(ctx, userID) // show/print codes exactly once
res, err := m.Redeem(ctx, userID, presentedCode)
// res.Outcome == OutcomeRedeemed; res.NewCodes is the rotated replacement batch
```

Codes are `XXXX-XXXX-XXXX` from a 32-character alphabet without ambiguous
`0/O/1/I` characters, generated with `crypto/rand`; input is normalized
(upper case, separators/whitespace removed) before HMAC-SHA256 hashing with
the server pepper.

## HTTP API

`recoverycode.NewHTTPHandler(m, opts...)` serves a JSON API (standard library
only, tested with `httptest`):

- `POST /recovery-codes/batches` — issue/reissue a batch; returns `{batch, codes}`.
- `POST /recovery-codes/redeem` — `{user_id, code}`; returns the
  `RedeemResult` (including `new_codes` after rotation). Replays return HTTP
  200 with `outcome: "already_redeemed"`.
- `GET  /recovery-codes/status?user_id=...` — remaining/used/alert stats.

Error mapping: invalid code → 401, expired batch → 410, no/exhausted batch →
409, bad request → 400. In Pomerium this handler must be mounted behind the
authenticated dashboard router with CSRF protection and the user ID resolved
from the verified session via `WithHTTPUserIDFunc` (the same
`state.Session.GetUserId()` used by `internal/handlers/webauthn`).

## Compatibility with the existing MFA (WebAuthn) flow

Pomerium's existing second factor is WebAuthn, handled by
`internal/handlers/webauthn` (mounted from `proxy/proxy.go` at
`/.pomerium/webauthn`), which verifies an assertion, appends a device
credential to the session and calls `saveSessionAndRedirect`. Recovery codes
are the fallback factor for a user without their registered device:

1. Construct one shared `recoverycode.Manager` per authenticate/proxy process
   with a persistent `Store` (databroker-backed for multi-replica deployments)
   and `WithPepper(state.SharedKey)`.
2. Expose `NewHTTPHandler` on the session-protected MFA router, resolving the
   user from the session handle.
3. In the WebAuthn handler's action switch, add a `recovery_code` action that
   calls `m.VerifyRecoveryCode(ctx, state.Session.GetUserId(), code)` and
   completes the same session/redirect step as `handleAuthenticate` when
   `Verification.Authenticated` is true. When the result carries `NewCodes`,
   the UI shows the replacement batch for printing (the old sheet is already
   revoked).
4. Register `prometheusmetrics.NewMetrics(registry)` and
   `prometheusmetrics.NewAlerter(registry, logAlerter)` and alert on
   `recovery_code_alerts_total{kind="low_remaining"}` /
   `kind="codes_exhausted"` and on `kind="replay_detected"` (possible shared
   or leaked sheet).

## Performance

Budget: redemption plus reissue at 10,000 codes ≤ 100 ms. Measured on the
reference container (Go 1.27.4, amd64, `-count=1`):

- `IssueBatch(10000)`: ~9–13 ms
- `Redeem` + whole-batch `Reissue(10000)`: ~13–16 ms
- Drain of 10,000 one-time redemptions (manual policy): ~9 ms

`TestPerformance_*_Under100ms` enforces the budget for non-race builds;
`Benchmark*` cover the same paths with allocation reports. Counting is
O(1) via maintained per-batch counters; the hash map lookup is O(1); the only
O(n) work is generating/hashing the batch itself.

## Boundary coverage

All required boundaries are covered by tests in this package and pass under
`go test -race`:

- Same code concurrently redeemed twice —
  `TestBoundary_ConcurrentRedeemSameCode_Two` (and the 64-goroutine
  `..._Many`): exactly one `redeemed`, the rest `already_redeemed`, one
  `UsedAt`, exactly one rotation.
- Reissue after redemption — `TestBoundary_ReissueAfterRedemption`.
- Codes exhausted — `TestBoundary_CodesExhausted_DrainBatch` (drain + zero
  remaining + alerts) and `TestBoundary_CodesExhausted_NoActiveBatch`.
- Batch expired — `TestBoundary_BatchExpired` (including the exact-expiry
  instant).
- Idempotent replay — `TestBoundary_IdempotentReplay`; HTTP replay —
  `TestHTTP_IssueRedeemReplayStatus`; concurrent distinct codes —
  `TestConcurrent_RedeemDistinctCodes_ManualPolicy`.

## Security notes

- Plaintext codes exist only in the generation response; only salted hashes
  are persisted. Use a high-entropy server pepper (Pomerium's `SharedKey`).
- The HTTP endpoints must sit behind authentication, CSRF and rate limiting;
  recovery-code attempts should be throttled like other MFA challenges.
- Replay of a used code is logged/alerted; the MFA authentication gate only
  accepts a fresh redemption.
