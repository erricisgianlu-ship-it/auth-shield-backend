package storage

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type PostgresDeviceStore struct {
	pool *pgxpool.Pool
}

func NewPostgresDeviceStore(ctx context.Context, databaseURL string) (*PostgresDeviceStore, error) {
	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		return nil, err
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	return &PostgresDeviceStore{pool: pool}, nil
}

func (s *PostgresDeviceStore) Close() {
	s.pool.Close()
}

func (s *PostgresDeviceStore) Revoke(ctx context.Context, deviceID string) (time.Time, error) {
	now := time.Now().UTC()

	var revokedAt time.Time
	err := s.pool.QueryRow(ctx, `
INSERT INTO devices (id, status, revoked_at)
VALUES ($1, 'revoked', $2)
ON CONFLICT (id) DO UPDATE
SET status = 'revoked',
    revoked_at = COALESCE(devices.revoked_at, EXCLUDED.revoked_at)
RETURNING revoked_at
`, deviceID, now).Scan(&revokedAt)
	if err != nil {
		return time.Time{}, err
	}
	return revokedAt.UTC(), nil
}

func (s *PostgresDeviceStore) IsRevoked(ctx context.Context, deviceID string) (time.Time, bool, error) {
	var status string
	var revokedAt *time.Time

	err := s.pool.QueryRow(ctx, `
SELECT status, revoked_at
FROM devices
WHERE id = $1
`, deviceID).Scan(&status, &revokedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return time.Time{}, false, nil
		}
		return time.Time{}, false, err
	}
	if status == "revoked" {
		if revokedAt != nil {
			return revokedAt.UTC(), true, nil
		}
		return time.Now().UTC(), true, nil
	}
	return time.Time{}, false, nil
}
