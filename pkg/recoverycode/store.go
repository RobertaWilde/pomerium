package recoverycode

import (
	"context"
	"errors"
	"sort"
	"sync"
	"time"
)

// Store is the persistence seam for the recovery-code ledger. The built-in
// MemoryStore is safe for concurrent use; production deployments may back it
// with the Pomerium databroker or a SQL database while preserving the
// batch/code/used-at/status table semantics.
type Store interface {
	// UpsertBatch inserts or replaces a batch record.
	UpsertBatch(ctx context.Context, batch *Batch) error
	// GetBatch returns a batch by ID.
	GetBatch(ctx context.Context, batchID string) (*Batch, error)
	// ActiveBatch returns the newest active batch for a user, or ErrNotFound.
	ActiveBatch(ctx context.Context, userID string) (*Batch, error)
	// ListBatches returns all batches for a user, oldest first.
	ListBatches(ctx context.Context, userID string) ([]*Batch, error)
	// SetBatchStatus updates a batch's status and optional rotation timestamp.
	SetBatchStatus(ctx context.Context, batchID string, status BatchStatus, rotatedAt time.Time) error
	// InsertCodeRows inserts ledger rows.
	InsertCodeRows(ctx context.Context, rows []*CodeRecord) error
	// FindCodeByHash finds a user's code row by its peppered hash across all
	// of the user's batches (used history is retained for idempotent replay).
	FindCodeByHash(ctx context.Context, userID, codeHash string) (*CodeRecord, error)
	// CASRedeemCode atomically transitions a row StatusUnused -> StatusUsed
	// and stamps UsedAt. won is false when the row was already terminal; the
	// current row is returned in either case.
	CASRedeemCode(ctx context.Context, codeID string, usedAt time.Time) (won bool, row *CodeRecord, err error)
	// RevokeUnusedCodes marks every unused row of a batch with status and
	// returns how many rows changed.
	RevokeUnusedCodes(ctx context.Context, batchID string, status Status, at time.Time) (int, error)
	// CountCodes counts rows of a batch with the given status.
	CountCodes(ctx context.Context, batchID string, status Status) (int, error)
	// CountRemaining counts unused codes in the user's active batch.
	CountRemaining(ctx context.Context, userID string) (int, error)
	// Stats computes accounting for a user.
	Stats(ctx context.Context, userID string, alertThreshold int) (*UserStats, error)
	// SnapshotRows returns a sorted deep copy of every ledger row (the table).
	SnapshotRows(ctx context.Context) ([]*CodeRecord, error)
}

// MemoryStore is an in-memory implementation of Store and the concrete
// "batch - code - used-at - status" table required by the feature. All maps
// are guarded by a single RWMutex; the Manager additionally serializes
// multi-row rotations, and CASRedeemCode provides row-level compare-and-set
// for direct Store users.
type MemoryStore struct {
	mu sync.RWMutex

	batches     map[string]*Batch
	userBatches map[string][]string // userID -> batch IDs, insertion order

	rowsByID    map[string]*CodeRecord
	rowsByBatch map[string][]string // batchID -> code row IDs, insertion order
	rowsByHash  map[string]string   // userID\x00codeHash -> codeID
	codeCounts  map[string]map[Status]int
}

// NewMemoryStore creates an empty ledger table.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		batches:     make(map[string]*Batch),
		userBatches: make(map[string][]string),
		rowsByID:    make(map[string]*CodeRecord),
		rowsByBatch: make(map[string][]string),
		rowsByHash:  make(map[string]string),
		codeCounts:  make(map[string]map[Status]int),
	}
}

func hashKey(userID, codeHash string) string { return userID + "\x00" + codeHash }

// bumpCodeCountLocked adjusts the maintained per-batch status counters. The
// caller must hold s.mu in write mode.
func (s *MemoryStore) bumpCodeCountLocked(batchID string, status Status, delta int) {
	counts, ok := s.codeCounts[batchID]
	if !ok {
		counts = make(map[Status]int)
		s.codeCounts[batchID] = counts
	}
	counts[status] += delta
}

// UpsertBatch implements Store.
func (s *MemoryStore) UpsertBatch(_ context.Context, batch *Batch) error {
	if batch == nil || batch.ID == "" {
		return ErrInvalidArgument
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.batches[batch.ID]; !exists {
		s.userBatches[batch.UserID] = append(s.userBatches[batch.UserID], batch.ID)
	}
	cp := *batch
	s.batches[batch.ID] = &cp
	return nil
}

// GetBatch implements Store.
func (s *MemoryStore) GetBatch(_ context.Context, batchID string) (*Batch, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	b, ok := s.batches[batchID]
	if !ok {
		return nil, ErrNotFound
	}
	cp := *b
	return &cp, nil
}

// ActiveBatch implements Store.
func (s *MemoryStore) ActiveBatch(_ context.Context, userID string) (*Batch, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ids := s.userBatches[userID]
	for i := len(ids) - 1; i >= 0; i-- {
		b := s.batches[ids[i]]
		if b != nil && b.Status == BatchActive {
			cp := *b
			return &cp, nil
		}
	}
	return nil, ErrNotFound
}

// ListBatches implements Store.
func (s *MemoryStore) ListBatches(_ context.Context, userID string) ([]*Batch, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ids := s.userBatches[userID]
	out := make([]*Batch, 0, len(ids))
	for _, id := range ids {
		if b, ok := s.batches[id]; ok {
			cp := *b
			out = append(out, &cp)
		}
	}
	return out, nil
}

// SetBatchStatus implements Store.
func (s *MemoryStore) SetBatchStatus(_ context.Context, batchID string, status BatchStatus, rotatedAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.batches[batchID]
	if !ok {
		return ErrNotFound
	}
	b.Status = status
	if !rotatedAt.IsZero() {
		b.RotatedAt = rotatedAt
	}
	return nil
}

// InsertCodeRows implements Store.
func (s *MemoryStore) InsertCodeRows(_ context.Context, rows []*CodeRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, row := range rows {
		if row == nil || row.ID == "" || row.BatchID == "" {
			return ErrInvalidArgument
		}
		if _, exists := s.rowsByID[row.ID]; exists {
			continue
		}
		cp := *row
		s.rowsByID[row.ID] = &cp
		s.rowsByBatch[row.BatchID] = append(s.rowsByBatch[row.BatchID], row.ID)
		s.rowsByHash[hashKey(row.UserID, row.CodeHash)] = row.ID
		s.bumpCodeCountLocked(row.BatchID, row.Status, 1)
	}
	return nil
}

// FindCodeByHash implements Store.
func (s *MemoryStore) FindCodeByHash(_ context.Context, userID, codeHash string) (*CodeRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	id, ok := s.rowsByHash[hashKey(userID, codeHash)]
	if !ok {
		return nil, ErrNotFound
	}
	row, ok := s.rowsByID[id]
	if !ok {
		return nil, ErrNotFound
	}
	cp := *row
	return &cp, nil
}

// CASRedeemCode implements Store.
func (s *MemoryStore) CASRedeemCode(_ context.Context, codeID string, usedAt time.Time) (bool, *CodeRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	row, ok := s.rowsByID[codeID]
	if !ok {
		return false, nil, ErrNotFound
	}
	if row.Status != StatusUnused {
		cp := *row
		return false, &cp, nil
	}
	row.Status = StatusUsed
	row.UsedAt = usedAt
	s.bumpCodeCountLocked(row.BatchID, StatusUnused, -1)
	s.bumpCodeCountLocked(row.BatchID, StatusUsed, 1)
	cp := *row
	return true, &cp, nil
}

// RevokeUnusedCodes implements Store.
func (s *MemoryStore) RevokeUnusedCodes(_ context.Context, batchID string, status Status, _ time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := 0
	for _, id := range s.rowsByBatch[batchID] {
		row := s.rowsByID[id]
		if row != nil && row.Status == StatusUnused {
			row.Status = status
			changed++
			s.bumpCodeCountLocked(batchID, StatusUnused, -1)
			s.bumpCodeCountLocked(batchID, status, 1)
		}
	}
	return changed, nil
}

// CountCodes implements Store.
func (s *MemoryStore) CountCodes(_ context.Context, batchID string, status Status) (int, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.codeCounts[batchID][status], nil
}

// CountRemaining implements Store.
func (s *MemoryStore) CountRemaining(ctx context.Context, userID string) (int, error) {
	batch, err := s.ActiveBatch(ctx, userID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return 0, nil
		}
		return 0, err
	}
	return s.CountCodes(ctx, batch.ID, StatusUnused)
}

// Stats implements Store.
func (s *MemoryStore) Stats(_ context.Context, userID string, alertThreshold int) (*UserStats, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	stats := &UserStats{UserID: userID, AlertThreshold: alertThreshold}
	var activeID string
	for _, batchID := range s.userBatches[userID] {
		batch := s.batches[batchID]
		if batch == nil {
			continue
		}
		stats.BatchCount++
		if batch.Status == BatchExpired {
			stats.ExpiredBatches++
		}
		if batch.Status == BatchActive && activeID == "" {
			activeID = batch.ID
			stats.ActiveBatchID = batch.ID
			stats.ActiveStatus = batch.Status
		}
		for _, codeID := range s.rowsByBatch[batchID] {
			row := s.rowsByID[codeID]
			if row == nil {
				continue
			}
			stats.TotalCodes++
			switch row.Status {
			case StatusUsed:
				stats.UsedCodes++
			case StatusUnused:
				stats.RemainingCodes++
			case StatusRevoked:
				stats.RevokedCodes++
			case StatusExpired:
				stats.ExpiredCodes++
			}
		}
	}
	if alertThreshold > 0 && stats.RemainingCodes <= alertThreshold {
		stats.LowRemaining = true
	}
	_ = activeID
	return stats, nil
}

// SnapshotRows implements Store and returns the table contents in a stable
// order (batch creation order, then row insertion order).
func (s *MemoryStore) SnapshotRows(_ context.Context) ([]*CodeRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*CodeRecord, 0, len(s.rowsByID))
	for _, batchIDs := range s.userBatches {
		for _, batchID := range batchIDs {
			for _, codeID := range s.rowsByBatch[batchID] {
				if row := s.rowsByID[codeID]; row != nil {
					cp := *row
					out = append(out, &cp)
				}
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			if out[i].BatchID == out[j].BatchID {
				return out[i].CodeID < out[j].CodeID
			}
			return out[i].BatchID < out[j].BatchID
		}
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out, nil
}

// Rows returns a deep copy of all ledger rows (convenience for tests).
func (s *MemoryStore) Rows() []*CodeRecord {
	rows, _ := s.SnapshotRows(context.Background())
	return rows
}

// Batches returns a deep copy of all batches keyed by user (test helper).
func (s *MemoryStore) Batches() []*Batch {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*Batch, 0, len(s.batches))
	for _, b := range s.batches {
		cp := *b
		out = append(out, &cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}
