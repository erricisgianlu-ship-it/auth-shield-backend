package storage

import (
"context"
"errors"
"fmt"
"time"

"github.com/jackc/pgx/v5"
"github.com/jackc/pgx/v5/pgxpool"
"github.com/tuo-nome/auth-shield-backend/internal/vault"
)

type PostgresVaultStore struct {
pool *pgxpool.Pool
}

func NewPostgresVaultStore(ctx context.Context, pool *pgxpool.Pool) (*PostgresVaultStore, error) {
const ddl = `
CREATE TABLE IF NOT EXISTS zk_vault_blobs (
user_id TEXT PRIMARY KEY,
ciphertext_b64 TEXT NOT NULL,
nonce_b64 TEXT NOT NULL,
kdf_salt_b64 TEXT NOT NULL,
kdf_params_json TEXT NOT NULL,
aad_b64 TEXT NOT NULL DEFAULT '',
version BIGINT NOT NULL DEFAULT 1,
updated_at TIMESTAMPTZ NOT NULL
);`
if _, err := pool.Exec(ctx, ddl); err != nil {
return nil, fmt.Errorf("create zk_vault_blobs: %w", err)
}
return &PostgresVaultStore{pool: pool}, nil
}

func (s *PostgresVaultStore) Upsert(ctx context.Context, userID string, in vault.UpsertInput) (vault.Blob, error) {
tx, err := s.pool.Begin(ctx)
if err != nil {
return vault.Blob{}, err
}
defer func() { _ = tx.Rollback(ctx) }()

var curVersion int64
err = tx.QueryRow(ctx, `SELECT version FROM zk_vault_blobs WHERE user_id = $1 FOR UPDATE`, userID).Scan(&curVersion)
exists := !errors.Is(err, pgx.ErrNoRows)
if err != nil && !errors.Is(err, pgx.ErrNoRows) {
return vault.Blob{}, err
}

if exists && in.Version != 0 && in.Version != curVersion {
return vault.Blob{}, vault.ErrVersionConflict
}

nextVersion := int64(1)
if exists {
nextVersion = curVersion + 1
}
now := time.Now().UTC()

const q = `
INSERT INTO zk_vault_blobs (user_id, ciphertext_b64, nonce_b64, kdf_salt_b64, kdf_params_json, aad_b64, version, updated_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
ON CONFLICT (user_id) DO UPDATE SET
ciphertext_b64 = EXCLUDED.ciphertext_b64,
nonce_b64 = EXCLUDED.nonce_b64,
kdf_salt_b64 = EXCLUDED.kdf_salt_b64,
kdf_params_json = EXCLUDED.kdf_params_json,
aad_b64 = EXCLUDED.aad_b64,
version = EXCLUDED.version,
updated_at = EXCLUDED.updated_at
RETURNING user_id, ciphertext_b64, nonce_b64, kdf_salt_b64, kdf_params_json, aad_b64, version, updated_at`

var b vault.Blob
err = tx.QueryRow(ctx, q,
userID, in.CiphertextB64, in.NonceB64, in.KDFSaltB64, in.KDFParamsJSON, in.AADB64, nextVersion, now,
).Scan(
&b.UserID, &b.CiphertextB64, &b.NonceB64, &b.KDFSaltB64, &b.KDFParamsJSON, &b.AADB64, &b.Version, &b.UpdatedAt,
)
if err != nil {
return vault.Blob{}, err
}
if err := tx.Commit(ctx); err != nil {
return vault.Blob{}, err
}
return b, nil
}

func (s *PostgresVaultStore) Get(ctx context.Context, userID string) (vault.Blob, error) {
const q = `
SELECT user_id, ciphertext_b64, nonce_b64, kdf_salt_b64, kdf_params_json, aad_b64, version, updated_at
FROM zk_vault_blobs WHERE user_id = $1`

var b vault.Blob
err := s.pool.QueryRow(ctx, q, userID).Scan(
&b.UserID, &b.CiphertextB64, &b.NonceB64, &b.KDFSaltB64, &b.KDFParamsJSON, &b.AADB64, &b.Version, &b.UpdatedAt,
)
if errors.Is(err, pgx.ErrNoRows) {
return vault.Blob{}, vault.ErrNotFound
}
if err != nil {
return vault.Blob{}, err
}
return b, nil
}

func (s *PostgresVaultStore) Delete(ctx context.Context, userID string) error {
tag, err := s.pool.Exec(ctx, `DELETE FROM zk_vault_blobs WHERE user_id = $1`, userID)
if err != nil {
return err
}
if tag.RowsAffected() == 0 {
return vault.ErrNotFound
}
return nil
}