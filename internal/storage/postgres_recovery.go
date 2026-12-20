package storage

import (
"context"
"errors"
"fmt"
"time"

"github.com/jackc/pgx/v5"
"github.com/jackc/pgx/v5/pgxpool"
"github.com/tuo-nome/auth-shield-backend/internal/recovery"
)

type PostgresRecoveryStore struct {
pool *pgxpool.Pool
}

func NewPostgresRecoveryStore(ctx context.Context, pool *pgxpool.Pool) (*PostgresRecoveryStore, error) {
const ddl = `
CREATE TABLE IF NOT EXISTS recovery_time_locks (
id TEXT PRIMARY KEY,
user_id TEXT NOT NULL,
target_device_id TEXT NOT NULL,
status TEXT NOT NULL,
requested_at TIMESTAMPTZ NOT NULL,
unlock_at TIMESTAMPTZ NOT NULL,
completed_at TIMESTAMPTZ NULL,
cancelled_at TIMESTAMPTZ NULL
);`
if _, err := pool.Exec(ctx, ddl); err != nil {
return nil, fmt.Errorf("create recovery_time_locks: %w", err)
}
return &PostgresRecoveryStore{pool: pool}, nil
}

func (s *PostgresRecoveryStore) Create(ctx context.Context, userID, targetDeviceID string, lockDuration time.Duration) (recovery.Request, error) {
now := time.Now().UTC()
unlockAt := now.Add(lockDuration)
id := fmt.Sprintf("rec-%d", now.UnixNano())

const q = `
INSERT INTO recovery_time_locks (id, user_id, target_device_id, status, requested_at, unlock_at)
VALUES ($1, $2, $3, 'pending', $4, $5)
RETURNING id, user_id, target_device_id, status, requested_at, unlock_at, completed_at, cancelled_at`

var req recovery.Request
var status string
err := s.pool.QueryRow(ctx, q, id, userID, targetDeviceID, now, unlockAt).Scan(
&req.ID, &req.UserID, &req.TargetDeviceID, &status,
&req.RequestedAt, &req.UnlockAt, &req.CompletedAt, &req.CancelledAt,
)
if err != nil {
return recovery.Request{}, err
}
req.Status = recovery.Status(status)
return req, nil
}

func (s *PostgresRecoveryStore) Get(ctx context.Context, id string) (recovery.Request, error) {
const q = `
SELECT id, user_id, target_device_id, status, requested_at, unlock_at, completed_at, cancelled_at
FROM recovery_time_locks WHERE id = $1`

var req recovery.Request
var status string
err := s.pool.QueryRow(ctx, q, id).Scan(
&req.ID, &req.UserID, &req.TargetDeviceID, &status,
&req.RequestedAt, &req.UnlockAt, &req.CompletedAt, &req.CancelledAt,
)
if errors.Is(err, pgx.ErrNoRows) {
return recovery.Request{}, recovery.ErrNotFound
}
if err != nil {
return recovery.Request{}, err
}
req.Status = recovery.Status(status)
return req, nil
}

func (s *PostgresRecoveryStore) Cancel(ctx context.Context, id string) (recovery.Request, error) {
tx, err := s.pool.Begin(ctx)
if err != nil {
return recovery.Request{}, err
}
defer func() { _ = tx.Rollback(ctx) }()

var status string
err = tx.QueryRow(ctx, `SELECT status FROM recovery_time_locks WHERE id = $1 FOR UPDATE`, id).Scan(&status)
if errors.Is(err, pgx.ErrNoRows) {
return recovery.Request{}, recovery.ErrNotFound
}
if err != nil {
return recovery.Request{}, err
}
if status != string(recovery.StatusPending) {
return recovery.Request{}, recovery.ErrNotPending
}

now := time.Now().UTC()
var req recovery.Request
var newStatus string
err = tx.QueryRow(ctx, `
UPDATE recovery_time_locks
SET status = 'cancelled', cancelled_at = $2
WHERE id = $1
RETURNING id, user_id, target_device_id, status, requested_at, unlock_at, completed_at, cancelled_at`, id, now).Scan(
&req.ID, &req.UserID, &req.TargetDeviceID, &newStatus,
&req.RequestedAt, &req.UnlockAt, &req.CompletedAt, &req.CancelledAt,
)
if err != nil {
return recovery.Request{}, err
}
if err := tx.Commit(ctx); err != nil {
return recovery.Request{}, err
}
req.Status = recovery.Status(newStatus)
return req, nil
}

func (s *PostgresRecoveryStore) Complete(ctx context.Context, id string, now time.Time) (recovery.Request, error) {
tx, err := s.pool.Begin(ctx)
if err != nil {
return recovery.Request{}, err
}
defer func() { _ = tx.Rollback(ctx) }()

var status string
var unlockAt time.Time
err = tx.QueryRow(ctx, `SELECT status, unlock_at FROM recovery_time_locks WHERE id = $1 FOR UPDATE`, id).Scan(&status, &unlockAt)
if errors.Is(err, pgx.ErrNoRows) {
return recovery.Request{}, recovery.ErrNotFound
}
if err != nil {
return recovery.Request{}, err
}
if status != string(recovery.StatusPending) {
return recovery.Request{}, recovery.ErrNotPending
}
if now.UTC().Before(unlockAt) {
return recovery.Request{}, recovery.ErrTimeLocked
}

ts := now.UTC()
var req recovery.Request
var newStatus string
err = tx.QueryRow(ctx, `
UPDATE recovery_time_locks
SET status = 'completed', completed_at = $2
WHERE id = $1
RETURNING id, user_id, target_device_id, status, requested_at, unlock_at, completed_at, cancelled_at`, id, ts).Scan(
&req.ID, &req.UserID, &req.TargetDeviceID, &newStatus,
&req.RequestedAt, &req.UnlockAt, &req.CompletedAt, &req.CancelledAt,
)
if err != nil {
return recovery.Request{}, err
}
if err := tx.Commit(ctx); err != nil {
return recovery.Request{}, err
}
req.Status = recovery.Status(newStatus)
return req, nil
}