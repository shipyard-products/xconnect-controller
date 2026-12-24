package overlay

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gorm.io/driver/postgres"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func newCleanupTestService(t *testing.T, now time.Time) (*Service, *gorm.DB) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "cleanup.db")
	db, err := gorm.Open(sqlite.Open(dbPath), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open sqlite: %v", err)
	}
	if sqlDB, sqlErr := db.DB(); sqlErr == nil {
		t.Cleanup(func() { _ = sqlDB.Close() })
	}
	_, signingKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	svc, err := NewService(db, Config{
		SigningPrivateKey: signingKey,
		Clock:             func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	return svc, db
}

func TestSessionCleanupConfigFromEnv(t *testing.T) {
	t.Run("defaults", func(t *testing.T) {
		t.Setenv(EnvSessionCleanupEnabled, "")
		t.Setenv(EnvSessionCleanupInterval, "")
		t.Setenv(EnvSessionCleanupRetention, "")
		t.Setenv(EnvSessionCleanupBatchSize, "")

		cfg, err := SessionCleanupConfigFromEnv()
		if err != nil {
			t.Fatalf("SessionCleanupConfigFromEnv() error = %v", err)
		}
		if !cfg.Enabled {
			t.Fatalf("expected Enabled=true by default")
		}
		if cfg.Interval != DefaultSessionCleanupInterval {
			t.Fatalf("Interval = %v, want %v", cfg.Interval, DefaultSessionCleanupInterval)
		}
		if cfg.Retention != DefaultEnrollmentRetention {
			t.Fatalf("Retention = %v, want %v", cfg.Retention, DefaultEnrollmentRetention)
		}
		if cfg.BatchSize != DefaultSessionCleanupBatchSize {
			t.Fatalf("BatchSize = %d, want %d", cfg.BatchSize, DefaultSessionCleanupBatchSize)
		}
		if cfg.LockTimeout != DefaultSessionCleanupLockTimeout {
			t.Fatalf("LockTimeout = %v, want %v", cfg.LockTimeout, DefaultSessionCleanupLockTimeout)
		}
	})

	t.Run("overrides", func(t *testing.T) {
		t.Setenv(EnvSessionCleanupEnabled, "false")
		t.Setenv(EnvSessionCleanupInterval, "30m")
		t.Setenv(EnvSessionCleanupRetention, "48h")
		t.Setenv(EnvSessionCleanupBatchSize, "250")

		cfg, err := SessionCleanupConfigFromEnv()
		if err != nil {
			t.Fatalf("SessionCleanupConfigFromEnv() error = %v", err)
		}
		if cfg.Enabled {
			t.Fatalf("expected Enabled=false")
		}
		if cfg.Interval != 30*time.Minute {
			t.Fatalf("Interval = %v, want 30m", cfg.Interval)
		}
		if cfg.Retention != 48*time.Hour {
			t.Fatalf("Retention = %v, want 48h", cfg.Retention)
		}
		if cfg.BatchSize != 250 {
			t.Fatalf("BatchSize = %d, want 250", cfg.BatchSize)
		}
	})

	invalidCases := []struct {
		name string
		env  string
		val  string
	}{
		{name: "invalid enabled", env: EnvSessionCleanupEnabled, val: "maybe"},
		{name: "invalid interval", env: EnvSessionCleanupInterval, val: "0s"},
		{name: "negative retention", env: EnvSessionCleanupRetention, val: "-1h"},
		{name: "zero batch size", env: EnvSessionCleanupBatchSize, val: "0"},
		{name: "non-int batch size", env: EnvSessionCleanupBatchSize, val: "abc"},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(EnvSessionCleanupEnabled, "")
			t.Setenv(EnvSessionCleanupInterval, "")
			t.Setenv(EnvSessionCleanupRetention, "")
			t.Setenv(EnvSessionCleanupBatchSize, "")
			t.Setenv(tc.env, tc.val)

			if _, err := SessionCleanupConfigFromEnv(); err == nil {
				t.Fatalf("expected error for %s=%q, got nil", tc.env, tc.val)
			}
		})
	}
}

func TestPruneExpiredEnrollmentSessionsEmptyTable(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	svc, db := newCleanupTestService(t, now)

	var batches atomic.Int32
	if err := db.Callback().Raw().After("gorm:raw").Register("test:count_empty_batches", func(tx *gorm.DB) {
		if strings.Contains(tx.Statement.SQL.String(), "DELETE FROM overlay_enrollment_sessions") {
			batches.Add(1)
		}
	}); err != nil {
		t.Fatalf("register callback: %v", err)
	}

	deleted, err := svc.PruneExpiredEnrollmentSessionsWithOptions(
		t.Context(),
		DefaultEnrollmentRetention,
		5,
		DefaultSessionCleanupBatchTimeout,
		DefaultSessionCleanupLockTimeout,
	)
	if err != nil {
		t.Fatalf("unexpected error on empty table: %v", err)
	}
	if deleted != 0 {
		t.Fatalf("deleted = %d, want 0", deleted)
	}
	if got := batches.Load(); got != 1 {
		t.Fatalf("batch queries = %d, want 1", got)
	}
}

func TestPruneExpiredEnrollmentSessionsMultiBatch(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	svc, db := newCleanupTestService(t, now)

	// 12 rows eligible for pruning (expired > 24h ago).
	for i := 0; i < 12; i++ {
		rec := EnrollmentRecord{
			ID:        fmt.Sprintf("enr_old_%02d", i),
			DeviceID:  "dev-1",
			TokenHash: HashSecret(fmt.Sprintf("old-%d", i)),
			IssuedAt:  now.Add(-48 * time.Hour),
			ExpiresAt: now.Add(-25*time.Hour - time.Duration(i)*time.Minute),
		}
		if err := db.Create(&rec).Error; err != nil {
			t.Fatalf("create expired record %d: %v", i, err)
		}
	}
	// 2 rows expired within retention window + 1 active row must remain untouched.
	kept := []EnrollmentRecord{
		{ID: "enr_keep_recent_1", DeviceID: "dev-1", TokenHash: HashSecret("recent-1"), IssuedAt: now.Add(-2 * time.Hour), ExpiresAt: now.Add(-1 * time.Hour)},
		{ID: "enr_keep_recent_2", DeviceID: "dev-1", TokenHash: HashSecret("recent-2"), IssuedAt: now.Add(-24 * time.Hour), ExpiresAt: now.Add(-23 * time.Hour)},
		{ID: "enr_keep_active", DeviceID: "dev-1", TokenHash: HashSecret("active"), IssuedAt: now.Add(-5 * time.Minute), ExpiresAt: now.Add(10 * time.Minute)},
	}
	for _, rec := range kept {
		if err := db.Create(&rec).Error; err != nil {
			t.Fatalf("create kept record %s: %v", rec.ID, err)
		}
	}

	var batchCounts []int64
	if err := db.Callback().Raw().After("gorm:raw").Register("test:count_multi_batches", func(tx *gorm.DB) {
		if strings.Contains(tx.Statement.SQL.String(), "DELETE FROM overlay_enrollment_sessions") {
			batchCounts = append(batchCounts, tx.RowsAffected)
		}
	}); err != nil {
		t.Fatalf("register callback: %v", err)
	}

	deleted, err := svc.PruneExpiredEnrollmentSessionsWithOptions(
		t.Context(),
		DefaultEnrollmentRetention,
		5,
		DefaultSessionCleanupBatchTimeout,
		DefaultSessionCleanupLockTimeout,
	)
	if err != nil {
		t.Fatalf("PruneExpiredEnrollmentSessionsWithOptions failed: %v", err)
	}
	if deleted != 12 {
		t.Fatalf("deleted = %d, want 12", deleted)
	}
	if len(batchCounts) != 3 || batchCounts[0] != 5 || batchCounts[1] != 5 || batchCounts[2] != 2 {
		t.Fatalf("batch row counts = %v, want [5 5 2]", batchCounts)
	}

	var remaining []EnrollmentRecord
	if err := db.Order("id ASC").Find(&remaining).Error; err != nil {
		t.Fatalf("query remaining: %v", err)
	}
	if len(remaining) != 3 {
		t.Fatalf("remaining count = %d, want 3 (%#v)", len(remaining), remaining)
	}
	if remaining[0].ID != "enr_keep_active" || remaining[1].ID != "enr_keep_recent_1" || remaining[2].ID != "enr_keep_recent_2" {
		t.Fatalf("unexpected remaining IDs: %#v", remaining)
	}
}

func TestPruneExpiredEnrollmentSessionsExactBatchMultiple(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	svc, db := newCleanupTestService(t, now)

	for i := 0; i < 10; i++ {
		rec := EnrollmentRecord{
			ID:        fmt.Sprintf("enr_exact_%02d", i),
			DeviceID:  "dev-exact",
			TokenHash: HashSecret(fmt.Sprintf("exact-%d", i)),
			IssuedAt:  now.Add(-48 * time.Hour),
			ExpiresAt: now.Add(-30 * time.Hour),
		}
		if err := db.Create(&rec).Error; err != nil {
			t.Fatalf("create record %d: %v", i, err)
		}
	}

	var batchCounts []int64
	if err := db.Callback().Raw().After("gorm:raw").Register("test:count_exact_batches", func(tx *gorm.DB) {
		if strings.Contains(tx.Statement.SQL.String(), "DELETE FROM overlay_enrollment_sessions") {
			batchCounts = append(batchCounts, tx.RowsAffected)
		}
	}); err != nil {
		t.Fatalf("register callback: %v", err)
	}

	deleted, err := svc.PruneExpiredEnrollmentSessionsWithOptions(
		t.Context(),
		DefaultEnrollmentRetention,
		5,
		DefaultSessionCleanupBatchTimeout,
		DefaultSessionCleanupLockTimeout,
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if deleted != 10 {
		t.Fatalf("deleted = %d, want 10", deleted)
	}
	if len(batchCounts) != 3 || batchCounts[0] != 5 || batchCounts[1] != 5 || batchCounts[2] != 0 {
		t.Fatalf("batch row counts = %v, want [5 5 0]", batchCounts)
	}
}

func TestPruneExpiredEnrollmentSessionsContextCancellation(t *testing.T) {
	t.Run("already canceled before first batch", func(t *testing.T) {
		now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
		svc, db := newCleanupTestService(t, now)

		rec := EnrollmentRecord{
			ID:        "enr_expired",
			DeviceID:  "dev-1",
			TokenHash: HashSecret("expired"),
			IssuedAt:  now.Add(-48 * time.Hour),
			ExpiresAt: now.Add(-30 * time.Hour),
		}
		if err := db.Create(&rec).Error; err != nil {
			t.Fatalf("create record: %v", err)
		}

		ctx, cancel := context.WithCancel(t.Context())
		cancel()

		deleted, err := svc.PruneExpiredEnrollmentSessionsWithOptions(
			ctx,
			DefaultEnrollmentRetention,
			5,
			DefaultSessionCleanupBatchTimeout,
			DefaultSessionCleanupLockTimeout,
		)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
		if deleted != 0 {
			t.Fatalf("deleted = %d, want 0", deleted)
		}
	})

	t.Run("canceled during second batch preserves first batch progress", func(t *testing.T) {
		now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
		svc, db := newCleanupTestService(t, now)

		for i := 0; i < 12; i++ {
			rec := EnrollmentRecord{
				ID:        fmt.Sprintf("enr_cancel_%02d", i),
				DeviceID:  "dev-cancel",
				TokenHash: HashSecret(fmt.Sprintf("cancel-%d", i)),
				IssuedAt:  now.Add(-48 * time.Hour),
				ExpiresAt: now.Add(-30 * time.Hour),
			}
			if err := db.Create(&rec).Error; err != nil {
				t.Fatalf("create record %d: %v", i, err)
			}
		}

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		var batches atomic.Int32
		if err := db.Callback().Raw().Before("gorm:raw").Register("test:cancel_on_second_batch", func(tx *gorm.DB) {
			if strings.Contains(tx.Statement.SQL.String(), "DELETE FROM overlay_enrollment_sessions") {
				if batches.Add(1) == 2 {
					cancel()
				}
			}
		}); err != nil {
			t.Fatalf("register callback: %v", err)
		}

		deleted, err := svc.PruneExpiredEnrollmentSessionsWithOptions(
			ctx,
			DefaultEnrollmentRetention,
			5,
			DefaultSessionCleanupBatchTimeout,
			DefaultSessionCleanupLockTimeout,
		)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
		if deleted != 5 {
			t.Fatalf("deleted = %d, want 5 (partial progress from committed batch 1)", deleted)
		}

		var remaining int64
		if err := db.Model(&EnrollmentRecord{}).Count(&remaining).Error; err != nil {
			t.Fatalf("count remaining: %v", err)
		}
		if remaining != 7 {
			t.Fatalf("remaining = %d, want 7", remaining)
		}
	})

	t.Run("canceled between batches stops before next transaction", func(t *testing.T) {
		now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		state := &mockPGState{
			deleteSteps: []mockPGStep{
				{rowsAffected: 500},
				{rowsAffected: 500},
			},
			onCommit: func(commitNum int) {
				if commitNum == 1 {
					cancel()
				}
			},
		}
		svc := newMockPostgresCleanupService(t, state, now)

		deleted, err := svc.PruneExpiredEnrollmentSessions(ctx, DefaultEnrollmentRetention)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
		if deleted != 500 {
			t.Fatalf("deleted = %d, want 500", deleted)
		}

		state.mu.Lock()
		defer state.mu.Unlock()
		if state.commits != 1 || state.rollbacks != 0 {
			t.Fatalf("commits=%d rollbacks=%d, want 1/0", state.commits, state.rollbacks)
		}
		if len(state.queries) != 4 {
			t.Fatalf("expected only batch 1 (4 statements), got %d: %#v", len(state.queries), state.queries)
		}
	})
}

type mockPGStep struct {
	rowsAffected int64
	err          error
}

type mockPGState struct {
	mu          sync.Mutex
	queries     []string
	deleteSteps []mockPGStep
	deleteIdx   int
	commits     int
	rollbacks   int
	onCommit    func(commitNum int)
}

func (s *mockPGState) recordQuery(q string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.queries = append(s.queries, q)
}

func (s *mockPGState) nextDeleteResult() (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.deleteIdx >= len(s.deleteSteps) {
		return 0, nil
	}
	step := s.deleteSteps[s.deleteIdx]
	s.deleteIdx++
	return step.rowsAffected, step.err
}

type mockPGConnector struct {
	state *mockPGState
}

func (c *mockPGConnector) Connect(context.Context) (driver.Conn, error) {
	return &mockPGConn{state: c.state}, nil
}

func (c *mockPGConnector) Driver() driver.Driver { return &mockPGDriver{} }

type mockPGDriver struct{}

func (d *mockPGDriver) Open(string) (driver.Conn, error) {
	return nil, errors.New("use sql.OpenDB")
}

type mockPGConn struct {
	state *mockPGState
}

func (c *mockPGConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("prepared statements not expected")
}
func (c *mockPGConn) Close() error { return nil }
func (c *mockPGConn) Begin() (driver.Tx, error) {
	return c.BeginTx(context.Background(), driver.TxOptions{})
}
func (c *mockPGConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	c.state.recordQuery("BEGIN")
	return &mockPGTx{state: c.state}, nil
}

func (c *mockPGConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c.state.recordQuery(strings.TrimSpace(query))
	if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(query)), "SET LOCAL LOCK_TIMEOUT") {
		return driver.RowsAffected(0), nil
	}
	if strings.Contains(query, "DELETE FROM overlay_enrollment_sessions") {
		if len(args) != 2 {
			return nil, fmt.Errorf("expected 2 delete args, got %d", len(args))
		}
		rows, err := c.state.nextDeleteResult()
		if err != nil {
			return nil, err
		}
		return driver.RowsAffected(rows), nil
	}
	return driver.RowsAffected(0), nil
}

func (c *mockPGConn) QueryContext(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
	return &mockEmptyRows{}, nil
}

type mockPGTx struct {
	state *mockPGState
}

func (t *mockPGTx) Commit() error {
	t.state.mu.Lock()
	t.state.commits++
	commitNum := t.state.commits
	t.state.queries = append(t.state.queries, "COMMIT")
	cb := t.state.onCommit
	t.state.mu.Unlock()
	if cb != nil {
		cb(commitNum)
	}
	return nil
}

func (t *mockPGTx) Rollback() error {
	t.state.mu.Lock()
	t.state.rollbacks++
	t.state.queries = append(t.state.queries, "ROLLBACK")
	t.state.mu.Unlock()
	return nil
}

type mockEmptyRows struct{}

func (r *mockEmptyRows) Columns() []string         { return nil }
func (r *mockEmptyRows) Close() error              { return nil }
func (r *mockEmptyRows) Next([]driver.Value) error { return io.EOF }

func newMockPostgresCleanupService(t *testing.T, state *mockPGState, now time.Time) *Service {
	t.Helper()
	sqlDB := sql.OpenDB(&mockPGConnector{state: state})
	t.Cleanup(func() { _ = sqlDB.Close() })

	db, err := gorm.Open(postgres.New(postgres.Config{
		Conn:                 sqlDB,
		PreferSimpleProtocol: true,
	}), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open mock postgres: %v", err)
	}
	_, signingKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	svc, err := NewService(db, Config{
		SchemaManaged:     true,
		SigningPrivateKey: signingKey,
		Clock:             func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	return svc
}

func TestPruneExpiredEnrollmentSessionsPostgresCTIDAndLockTimeout(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	state := &mockPGState{
		deleteSteps: []mockPGStep{
			{rowsAffected: 500},
			{rowsAffected: 120},
		},
	}
	svc := newMockPostgresCleanupService(t, state, now)

	deleted, err := svc.PruneExpiredEnrollmentSessions(t.Context(), DefaultEnrollmentRetention)
	if err != nil {
		t.Fatalf("PruneExpiredEnrollmentSessions failed: %v", err)
	}
	if deleted != 620 {
		t.Fatalf("deleted = %d, want 620", deleted)
	}

	state.mu.Lock()
	defer state.mu.Unlock()
	if state.commits != 2 || state.rollbacks != 0 {
		t.Fatalf("commits=%d rollbacks=%d, want 2/0", state.commits, state.rollbacks)
	}
	// Each batch must execute: BEGIN -> SET LOCAL lock_timeout = '2s' -> DELETE ... ctid IN (... LIMIT $2) -> COMMIT.
	if len(state.queries) != 8 {
		t.Fatalf("expected 8 SQL statements across 2 batches, got %d: %#v", len(state.queries), state.queries)
	}
	for batch := 0; batch < 2; batch++ {
		base := batch * 4
		if state.queries[base] != "BEGIN" {
			t.Fatalf("batch %d[0] = %q, want BEGIN", batch, state.queries[base])
		}
		if state.queries[base+1] != "SET LOCAL lock_timeout = '2s'" {
			t.Fatalf("batch %d[1] = %q, want SET LOCAL lock_timeout = '2s'", batch, state.queries[base+1])
		}
		deleteSQL := state.queries[base+2]
		if !strings.Contains(deleteSQL, "WHERE ctid IN") || !strings.Contains(deleteSQL, "WHERE expires_at < $1") || !strings.Contains(deleteSQL, "LIMIT $2") {
			t.Fatalf("batch %d delete SQL missing expected ctid/expires_at/LIMIT clause: %q", batch, deleteSQL)
		}
		if state.queries[base+3] != "COMMIT" {
			t.Fatalf("batch %d[3] = %q, want COMMIT", batch, state.queries[base+3])
		}
	}
}

func TestPruneExpiredEnrollmentSessionsDBErrorTolerance(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	lockTimeoutErr := errors.New("canceling statement due to lock timeout")
	state := &mockPGState{
		deleteSteps: []mockPGStep{
			{rowsAffected: 500},
			{err: lockTimeoutErr}, // Sweep 1 fails on batch 2 after committing batch 1
			{rowsAffected: 42},    // Sweep 2 recovers and succeeds
		},
	}
	svc := newMockPostgresCleanupService(t, state, now)

	type cleanupResult struct {
		deleted int64
		err     error
	}
	resultsCh := make(chan cleanupResult, 4)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	done := svc.StartSessionCleanupWithConfig(ctx, SessionCleanupConfig{
		Enabled:      true,
		Interval:     20 * time.Millisecond,
		Retention:    DefaultEnrollmentRetention,
		BatchSize:    500,
		BatchTimeout: 2 * time.Second,
		LockTimeout:  2 * time.Second,
		InitialDelay: 0,
	}, func(deleted int64, err error) {
		select {
		case resultsCh <- cleanupResult{deleted: deleted, err: err}:
		default:
		}
	})

	// First sweep: batch 1 commits 500, batch 2 errors with lockTimeoutErr -> reported without crashing loop.
	var first cleanupResult
	select {
	case first = <-resultsCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for first cleanup sweep")
	}
	if first.deleted != 500 || !errors.Is(first.err, lockTimeoutErr) {
		t.Fatalf("first sweep = (%d, %v), want (500, lockTimeoutErr)", first.deleted, first.err)
	}

	// Second sweep: loop keeps running and succeeds on next tick.
	var second cleanupResult
	select {
	case second = <-resultsCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for second cleanup sweep")
	}
	if second.deleted != 42 || second.err != nil {
		t.Fatalf("second sweep = (%d, %v), want (42, nil)", second.deleted, second.err)
	}

	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for cleanup goroutine to exit")
	}

	state.mu.Lock()
	defer state.mu.Unlock()
	if state.rollbacks != 1 {
		t.Fatalf("rollbacks = %d, want 1", state.rollbacks)
	}
}

func TestStartSessionCleanupDisabled(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	svc, db := newCleanupTestService(t, now)

	rec := EnrollmentRecord{
		ID:        "enr_old_disabled",
		DeviceID:  "dev-1",
		TokenHash: HashSecret("old-disabled"),
		IssuedAt:  now.Add(-48 * time.Hour),
		ExpiresAt: now.Add(-30 * time.Hour),
	}
	if err := db.Create(&rec).Error; err != nil {
		t.Fatalf("create record: %v", err)
	}

	var called atomic.Bool
	done := svc.StartSessionCleanupWithConfig(t.Context(), SessionCleanupConfig{
		Enabled:      false,
		Interval:     10 * time.Millisecond,
		Retention:    DefaultEnrollmentRetention,
		BatchSize:    5,
		InitialDelay: 0,
	}, func(int64, error) {
		called.Store(true)
	})

	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("expected disabled cleanup to close done channel immediately")
	}
	if called.Load() {
		t.Fatal("expected onResult not to be called when cleanup is disabled")
	}

	var count int64
	if err := db.Model(&EnrollmentRecord{}).Count(&count).Error; err != nil {
		t.Fatalf("count records: %v", err)
	}
	if count != 1 {
		t.Fatalf("expected record to remain when cleanup is disabled, got count=%d", count)
	}
}
