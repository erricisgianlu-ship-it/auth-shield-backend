package storage

import (
"context"
"fmt"
"time"

"github.com/jackc/pgx/v5/pgxpool"
"github.com/tuo-nome/auth-shield-backend/internal/alerts"
)

type PostgresAlertStore struct {
pool *pgxpool.Pool
}

func NewPostgresAlertStore(ctx context.Context, pool *pgxpool.Pool) (*PostgresAlertStore, error) {
const ddl = `
CREATE TABLE IF NOT EXISTS radar_alerts (
id TEXT PRIMARY KEY,
user_id TEXT NOT NULL,
event_type TEXT NOT NULL,
severity TEXT NOT NULL,
payload_json TEXT NOT NULL,
attempts INT NOT NULL DEFAULT 0,
next_retry_at TIMESTAMPTZ NOT NULL,
created_at TIMESTAMPTZ NOT NULL,
sent_at TIMESTAMPTZ NULL,
last_error TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_radar_alerts_pending
ON radar_alerts (next_retry_at)
WHERE sent_at IS NULL;`
if _, err := pool.Exec(ctx, ddl); err != nil {
return nil, fmt.Errorf("create radar_alerts: %w", err)
}
return &PostgresAlertStore{pool: pool}, nil
}

func (s *PostgresAlertStore) Enqueue(ctx context.Context, userID, eventType, severity string, payload any) (alerts.Alert, error) {
now := time.Now().UTC()
id := fmt.Sprintf("alr-%d", now.UnixNano())
payloadJSON := alerts.MarshalPayload(payload)

const q = `
INSERT INTO radar_alerts (id, user_id, event_type, severity, payload_json, attempts, next_retry_at, created_at)
VALUES ($1, $2, $3, $4, $5, 0, $6, $6)
RETURNING id, user_id, event_type, severity, payload_json, attempts, next_retry_at, created_at, sent_at, last_error`

var a alerts.Alert
err := s.pool.QueryRow(ctx, q, id, userID, eventType, severity, payloadJSON, now).Scan(
&a.ID, &a.UserID, &a.EventType, &a.Severity, &a.PayloadJSON,
&a.Attempts, &a.NextRetryAt, &a.CreatedAt, &a.SentAt, &a.LastError,
)
if err != nil {
return alerts.Alert{}, err
}
return a, nil
}

func (s *PostgresAlertStore) ClaimPending(ctx context.Context, limit int, now time.Time) ([]alerts.Alert, error) {
tx, err := s.pool.Begin(ctx)
if err != nil {
return nil, err
}
defer func() { _ = tx.Rollback(ctx) }()

const q = `
SELECT id, user_id, event_type, severity, payload_json, attempts, next_retry_at, created_at, sent_at, last_error
FROM radar_alerts
WHERE sent_at IS NULL AND next_retry_at <= $1
ORDER BY created_at ASC
LIMIT $2
FOR UPDATE SKIP LOCKED`

rows, err := tx.Query(ctx, q, now, limit)
if err != nil {
return nil, err
}
defer rows.Close()

var out []alerts.Alert
for rows.Next() {
var a alerts.Alert
if err := rows.Scan(
&a.ID, &a.UserID, &a.EventType, &a.Severity, &a.PayloadJSON,
&a.Attempts, &a.NextRetryAt, &a.CreatedAt, &a.SentAt, &a.LastError,
); err != nil {
return nil, err
}
out = append(out, a)
}
if err := rows.Err(); err != nil {
return nil, err
}
if err := tx.Commit(ctx); err != nil {
return nil, err
}
return out, nil
}

func (s *PostgresAlertStore) MarkSent(ctx context.Context, id string, sentAt time.Time) error {
_, err := s.pool.Exec(ctx, `
UPDATE radar_alerts
SET sent_at = $2, last_error = ''
WHERE id = $1`, id, sentAt)
return err
}

func (s *PostgresAlertStore) MarkFailed(ctx context.Context, id string, errMsg string, nextRetryAt time.Time) error {
_, err := s.pool.Exec(ctx, `
UPDATE radar_alerts
SET attempts = attempts + 1, last_error = $2, next_retry_at = $3
WHERE id = $1`, id, errMsg, nextRetryAt)
return err
}

func (s *PostgresAlertStore) ListRecent(ctx context.Context, limit int) ([]alerts.Alert, error) {
const q = `
SELECT id, user_id, event_type, severity, payload_json, attempts, next_retry_at, created_at, sent_at, last_error
FROM radar_alerts
ORDER BY created_at DESC
LIMIT $1`

rows, err := s.pool.Query(ctx, q, limit)
if err != nil {
return nil, err
}
defer rows.Close()

var out []alerts.Alert
for rows.Next() {
var a alerts.Alert
if err := rows.Scan(
&a.ID, &a.UserID, &a.EventType, &a.Severity, &a.PayloadJSON,
&a.Attempts, &a.NextRetryAt, &a.CreatedAt, &a.SentAt, &a.LastError,
); err != nil {
return nil, err
}
out = append(out, a)
}
return out, rows.Err()
}