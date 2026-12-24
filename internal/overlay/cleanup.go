package overlay

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"gorm.io/gorm"
)

const (
	// DefaultEnrollmentRetention keeps expired enrollment sessions for 24 hours
	// for post-mortem debugging before pruning them from the database.
	DefaultEnrollmentRetention = 24 * time.Hour

	// DefaultSessionCleanupInterval defines how often the background pruner
	// sweeps expired overlay enrollment sessions.
	DefaultSessionCleanupInterval = time.Hour

	// DefaultSessionCleanupBatchSize bounds each DELETE transaction so large
	// backlogs are reclaimed incrementally without long locks or WAL spikes.
	DefaultSessionCleanupBatchSize = 500

	// DefaultSessionCleanupBatchTimeout bounds each individual batch transaction.
	DefaultSessionCleanupBatchTimeout = 10 * time.Second

	// DefaultSessionCleanupLockTimeout bounds PostgreSQL lock acquisition per batch.
	DefaultSessionCleanupLockTimeout = 2 * time.Second

	// DefaultSessionCleanupInitialDelay delays the first startup sweep briefly
	// so startup traffic settles before background pruning begins.
	DefaultSessionCleanupInitialDelay = 15 * time.Second
)

const (
	EnvSessionCleanupEnabled   = "XCONNECT_OVERLAY_SESSION_CLEANUP_ENABLED"
	EnvSessionCleanupInterval  = "XCONNECT_OVERLAY_SESSION_CLEANUP_INTERVAL"
	EnvSessionCleanupRetention = "XCONNECT_OVERLAY_SESSION_CLEANUP_RETENTION"
	EnvSessionCleanupBatchSize = "XCONNECT_OVERLAY_SESSION_CLEANUP_BATCH_SIZE"
)

const (
	postgresPruneEnrollmentSessionsBatchSQL = `DELETE FROM overlay_enrollment_sessions
WHERE ctid IN (
	SELECT ctid
	FROM overlay_enrollment_sessions
	WHERE expires_at < ?
	LIMIT ?
)`

	fallbackPruneEnrollmentSessionsBatchSQL = `DELETE FROM overlay_enrollment_sessions
WHERE id IN (
	SELECT id
	FROM overlay_enrollment_sessions
	WHERE expires_at < ?
	LIMIT ?
)`
)

// SessionCleanupConfig configures periodic batched pruning of expired
// overlay_enrollment_sessions rows.
type SessionCleanupConfig struct {
	Enabled      bool
	Interval     time.Duration
	Retention    time.Duration
	BatchSize    int
	BatchTimeout time.Duration
	LockTimeout  time.Duration
	InitialDelay time.Duration
}

// DefaultSessionCleanupConfig returns production-safe defaults for periodic
// batched cleanup of expired overlay_enrollment_sessions rows.
func DefaultSessionCleanupConfig() SessionCleanupConfig {
	return SessionCleanupConfig{
		Enabled:      true,
		Interval:     DefaultSessionCleanupInterval,
		Retention:    DefaultEnrollmentRetention,
		BatchSize:    DefaultSessionCleanupBatchSize,
		BatchTimeout: DefaultSessionCleanupBatchTimeout,
		LockTimeout:  DefaultSessionCleanupLockTimeout,
		InitialDelay: DefaultSessionCleanupInitialDelay,
	}
}

func (c SessionCleanupConfig) withDefaults() SessionCleanupConfig {
	if c.Interval <= 0 {
		c.Interval = DefaultSessionCleanupInterval
	}
	if c.Retention <= 0 {
		c.Retention = DefaultEnrollmentRetention
	}
	if c.BatchSize <= 0 {
		c.BatchSize = DefaultSessionCleanupBatchSize
	}
	if c.BatchTimeout <= 0 {
		c.BatchTimeout = DefaultSessionCleanupBatchTimeout
	}
	if c.LockTimeout <= 0 {
		c.LockTimeout = DefaultSessionCleanupLockTimeout
	}
	if c.InitialDelay < 0 {
		c.InitialDelay = DefaultSessionCleanupInitialDelay
	}
	return c
}

func parseStrictBoolEnv(raw string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "yes", "on":
		return true, nil
	case "0", "false", "no", "off":
		return false, nil
	default:
		return false, fmt.Errorf("invalid boolean value %q", raw)
	}
}

// SessionCleanupConfigFromEnv reads periodic session cleanup settings from
// environment variables, falling back to DefaultSessionCleanupConfig values
// for unset variables.
func SessionCleanupConfigFromEnv() (SessionCleanupConfig, error) {
	cfg := DefaultSessionCleanupConfig()

	if raw := strings.TrimSpace(os.Getenv(EnvSessionCleanupEnabled)); raw != "" {
		enabled, err := parseStrictBoolEnv(raw)
		if err != nil {
			return SessionCleanupConfig{}, fmt.Errorf("%s must be a boolean", EnvSessionCleanupEnabled)
		}
		cfg.Enabled = enabled
	}
	if raw := strings.TrimSpace(os.Getenv(EnvSessionCleanupInterval)); raw != "" {
		parsed, err := time.ParseDuration(raw)
		if err != nil || parsed <= 0 {
			return SessionCleanupConfig{}, fmt.Errorf("%s must be a positive duration", EnvSessionCleanupInterval)
		}
		cfg.Interval = parsed
	}
	if raw := strings.TrimSpace(os.Getenv(EnvSessionCleanupRetention)); raw != "" {
		parsed, err := time.ParseDuration(raw)
		if err != nil || parsed <= 0 {
			return SessionCleanupConfig{}, fmt.Errorf("%s must be a positive duration", EnvSessionCleanupRetention)
		}
		cfg.Retention = parsed
	}
	if raw := strings.TrimSpace(os.Getenv(EnvSessionCleanupBatchSize)); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed <= 0 {
			return SessionCleanupConfig{}, fmt.Errorf("%s must be a positive integer", EnvSessionCleanupBatchSize)
		}
		cfg.BatchSize = parsed
	}
	return cfg, nil
}

func formatPostgresDuration(d time.Duration) string {
	if d <= 0 {
		d = DefaultSessionCleanupLockTimeout
	}
	if d%time.Second == 0 {
		return fmt.Sprintf("%ds", int64(d/time.Second))
	}
	ms := d.Milliseconds()
	if ms < 1 {
		ms = 1
	}
	return fmt.Sprintf("%dms", ms)
}

func (r *Repository) pruneExpiredEnrollmentSessionsBatch(
	ctx context.Context,
	cutoff time.Time,
	batchSize int,
	lockTimeout time.Duration,
) (int64, error) {
	if r == nil || r.DB == nil {
		return 0, errors.New("overlay repository requires a database")
	}
	isPostgres := r.DB.Dialector != nil && r.DB.Dialector.Name() == "postgres"
	var deleted int64
	err := r.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if isPostgres {
			lockSQL := fmt.Sprintf("SET LOCAL lock_timeout = '%s'", formatPostgresDuration(lockTimeout))
			if err := tx.Exec(lockSQL).Error; err != nil {
				return err
			}
			result := tx.Exec(postgresPruneEnrollmentSessionsBatchSQL, cutoff.UTC(), batchSize)
			deleted = result.RowsAffected
			return result.Error
		}
		result := tx.Exec(fallbackPruneEnrollmentSessionsBatchSQL, cutoff.UTC(), batchSize)
		deleted = result.RowsAffected
		return result.Error
	})
	if err != nil {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		return 0, err
	}
	return deleted, nil
}

// PruneExpiredEnrollmentSessionsBatched deletes expired enrollment session rows
// older than cutoff in small transactions of at most batchSize rows. Each batch
// applies a short context timeout and (on PostgreSQL) a transaction-local
// lock_timeout, looping until a batch deletes fewer than batchSize rows or ctx
// is canceled.
func (r *Repository) PruneExpiredEnrollmentSessionsBatched(
	ctx context.Context,
	cutoff time.Time,
	batchSize int,
	batchTimeout time.Duration,
	lockTimeout time.Duration,
) (int64, error) {
	if batchSize <= 0 {
		batchSize = DefaultSessionCleanupBatchSize
	}
	if batchTimeout <= 0 {
		batchTimeout = DefaultSessionCleanupBatchTimeout
	}
	if lockTimeout <= 0 {
		lockTimeout = DefaultSessionCleanupLockTimeout
	}

	var totalDeleted int64
	for {
		if err := ctx.Err(); err != nil {
			return totalDeleted, err
		}
		batchCtx, cancel := context.WithTimeout(ctx, batchTimeout)
		deleted, err := r.pruneExpiredEnrollmentSessionsBatch(batchCtx, cutoff, batchSize, lockTimeout)
		cancel()
		totalDeleted += deleted
		if err != nil {
			return totalDeleted, err
		}
		if deleted < int64(batchSize) {
			return totalDeleted, nil
		}
	}
}

// PruneExpiredEnrollmentSessions deletes expired enrollment session rows older
// than cutoff (expires_at < cutoff) in bounded batches using the expires_at index.
func (r *Repository) PruneExpiredEnrollmentSessions(ctx context.Context, cutoff time.Time) (int64, error) {
	return r.PruneExpiredEnrollmentSessionsBatched(
		ctx,
		cutoff,
		DefaultSessionCleanupBatchSize,
		DefaultSessionCleanupBatchTimeout,
		DefaultSessionCleanupLockTimeout,
	)
}

// PruneExpiredEnrollmentSessionsWithOptions removes enrollment sessions that
// have been expired for at least retention duration using bounded batch deletes.
func (s *Service) PruneExpiredEnrollmentSessionsWithOptions(
	ctx context.Context,
	retention time.Duration,
	batchSize int,
	batchTimeout time.Duration,
	lockTimeout time.Duration,
) (int64, error) {
	if s == nil || s.repo == nil {
		return 0, errors.New("overlay service requires a repository")
	}
	if retention <= 0 {
		retention = DefaultEnrollmentRetention
	}
	cutoff := s.now().Add(-retention)
	return s.repo.PruneExpiredEnrollmentSessionsBatched(ctx, cutoff, batchSize, batchTimeout, lockTimeout)
}

// PruneExpiredEnrollmentSessions removes enrollment sessions that have been
// expired for at least retention duration.
func (s *Service) PruneExpiredEnrollmentSessions(ctx context.Context, retention time.Duration) (int64, error) {
	return s.PruneExpiredEnrollmentSessionsWithOptions(
		ctx,
		retention,
		DefaultSessionCleanupBatchSize,
		DefaultSessionCleanupBatchTimeout,
		DefaultSessionCleanupLockTimeout,
	)
}

// StartSessionCleanupWithConfig periodically prunes expired
// overlay_enrollment_sessions records in bounded batches until ctx is canceled.
// It returns a channel that is closed once the background loop exits.
func (s *Service) StartSessionCleanupWithConfig(
	ctx context.Context,
	cfg SessionCleanupConfig,
	onResult func(deleted int64, err error),
) <-chan struct{} {
	done := make(chan struct{})
	if s == nil || s.repo == nil || !cfg.Enabled {
		close(done)
		return done
	}
	cfg = cfg.withDefaults()
	go func() {
		defer close(done)

		runOnce := func() {
			if ctx.Err() != nil {
				return
			}
			deleted, err := s.PruneExpiredEnrollmentSessionsWithOptions(
				ctx,
				cfg.Retention,
				cfg.BatchSize,
				cfg.BatchTimeout,
				cfg.LockTimeout,
			)
			if onResult != nil {
				onResult(deleted, err)
			}
		}

		// Sweep once shortly after startup so long-accumulated expired rows are reclaimed.
		if cfg.InitialDelay > 0 {
			initTimer := time.NewTimer(cfg.InitialDelay)
			select {
			case <-ctx.Done():
				initTimer.Stop()
				return
			case <-initTimer.C:
				runOnce()
			}
		} else {
			runOnce()
		}

		ticker := time.NewTicker(cfg.Interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				runOnce()
			}
		}
	}()
	return done
}

// StartSessionCleanup periodically prunes expired overlay_enrollment_sessions
// records until ctx is canceled.
func (s *Service) StartSessionCleanup(ctx context.Context, interval, retention time.Duration, onResult func(deleted int64, err error)) {
	cfg := DefaultSessionCleanupConfig()
	if interval > 0 {
		cfg.Interval = interval
	}
	if retention > 0 {
		cfg.Retention = retention
	}
	s.StartSessionCleanupWithConfig(ctx, cfg, onResult)
}
