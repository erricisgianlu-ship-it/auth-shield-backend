package storage

import (
"context"
"os"
"strings"
"testing"
"time"

"github.com/jackc/pgx/v5/pgxpool"
"github.com/tuo-nome/auth-shield-backend/internal/vault"
)

func TestPostgres_VaultRoundTripAndConflict(t *testing.T) {
dbURL := strings.TrimSpace(os.Getenv("TEST_DATABASE_URL"))
if dbURL == "" {
t.Skip("TEST_DATABASE_URL not set; skipping PostgreSQL integration test")
}

ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
defer cancel()

pool, err := pgxpool.New(ctx, dbURL)
if err != nil {
t.Fatalf("pool: %v", err)
}
defer pool.Close()

vs, err := NewPostgresVaultStore(ctx, pool)
if err != nil {
t.Fatalf("vault store: %v", err)
}

userID := "test-pg-vault-user"
_ = vs.Delete(ctx, userID)
defer func() { _ = vs.Delete(context.Background(), userID) }()

b1, err := vs.Upsert(ctx, userID, vault.UpsertInput{
CiphertextB64: "YWJj",
NonceB64:      "bm9u",
KDFSaltB64:    "c2FsdA==",
KDFParamsJSON: `{"alg":"argon2id"}`,
})
if err != nil || b1.Version != 1 {
t.Fatalf("upsert v1: %v %+v", err, b1)
}

if _, err := vs.Upsert(ctx, userID, vault.UpsertInput{
CiphertextB64: "YWJj",
NonceB64:      "bm9u",
KDFSaltB64:    "c2FsdA==",
KDFParamsJSON: `{}`,
Version:       999,
}); err != vault.ErrVersionConflict {
t.Fatalf("expected ErrVersionConflict, got %v", err)
}

b2, err := vs.Upsert(ctx, userID, vault.UpsertInput{
CiphertextB64: "ZGVm",
NonceB64:      "bm9uMg==",
KDFSaltB64:    "c2FsdDI=",
KDFParamsJSON: `{"alg":"argon2id"}`,
Version:       1,
})
if err != nil || b2.Version != 2 {
t.Fatalf("upsert v2: %v %+v", err, b2)
}
}