package vault

import (
"context"
"errors"
"testing"
)

func TestMemoryStore_VersionConflictAndDelete(t *testing.T) {
ctx := context.Background()
s := NewMemoryStore()

b1, err := s.Upsert(ctx, "u-1", UpsertInput{
CiphertextB64: "YWI=",
NonceB64:      "bm8=",
KDFSaltB64:    "c2E=",
KDFParamsJSON: `{}`,
})
if err != nil || b1.Version != 1 {
t.Fatalf("upsert v1: %v, %+v", err, b1)
}

_, err = s.Upsert(ctx, "u-1", UpsertInput{
CiphertextB64: "Y2Q=",
NonceB64:      "bm8=",
KDFSaltB64:    "c2E=",
KDFParamsJSON: `{}`,
Version:       999,
})
if !errors.Is(err, ErrVersionConflict) {
t.Fatalf("expected ErrVersionConflict, got %v", err)
}

b2, err := s.Upsert(ctx, "u-1", UpsertInput{
CiphertextB64: "Y2Q=",
NonceB64:      "bm8=",
KDFSaltB64:    "c2E=",
KDFParamsJSON: `{}`,
Version:       1,
})
if err != nil || b2.Version != 2 {
t.Fatalf("upsert v2: %v, %+v", err, b2)
}

if err := s.Delete(ctx, "u-1"); err != nil {
t.Fatalf("delete: %v", err)
}
if _, err := s.Get(ctx, "u-1"); !errors.Is(err, ErrNotFound) {
t.Fatalf("expected ErrNotFound, got %v", err)
}
}