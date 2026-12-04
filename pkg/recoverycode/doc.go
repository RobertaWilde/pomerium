// Package recoverycode implements one-time recovery codes with whole-batch
// rotation for Pomerium's MFA flow.
//
// # Ledger model
//
// Every code is stored as a row in a ledger table with the columns
// "batch - code - used-at - status" (see CodeRecord):
//
//	BatchID   the batch (批次) the code belongs to
//	CodeHash  the pepper-keyed HMAC-SHA256 digest of the normalized code (the
//	          code column; plaintext codes are never persisted)
//	UsedAt    the moment the code was redeemed (使用时刻), zero until then
//	Status    unused | used | revoked | expired (状态)
//
// Batches (Batch) group codes and carry their own lifecycle: active,
// rotated (superseded by a newer batch) or expired.
//
// # Redemption and rotation
//
// A successful first redemption atomically transitions the matching row
// unused -> used (CAS), records UsedAt and, under the default
// RotateOnRedeem policy, immediately rotates the whole batch: the old batch
// is marked rotated, its remaining unused codes are revoked and a brand-new
// batch of codes is generated and returned to the caller exactly once.
//
// Repeating a redemption for an already-used code is idempotent: the ledger
// transition happens exactly once, no additional batch is created and the
// caller receives OutcomeAlreadyRedeemed with the original UsedAt. Concurrent
// redemptions of the same code are serialized and only one caller observes
// OutcomeRedeemed.
//
// The package is standard-library only so the engine can be unit tested in
// isolation; Store is an interface so a databroker or SQL backed ledger can
// replace the concurrency-safe in-memory MemoryStore.
package recoverycode
