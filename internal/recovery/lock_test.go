package recovery

import (
"context"
"errors"
"testing"
"time"
)

func TestMemoryStore_TimeLockFlow(t *testing.T) {
ctx := context.Background()
s := NewMemoryStore()

req, err := s.Create(ctx, "u-1", "dev-1", 30*time.Second)
if err != nil {
t.Fatalf("create: %v", err)
}

_, err = s.Complete(ctx, req.ID, req.RequestedAt.Add(10*time.Second))
if !errors.Is(err, ErrTimeLocked) {
t.Fatalf("expected ErrTimeLocked, got %v", err)
}

done, err := s.Complete(ctx, req.ID, req.UnlockAt.Add(1*time.Second))
if err != nil {
t.Fatalf("complete after unlock: %v", err)
}
if done.Status != StatusCompleted {
t.Fatalf("expected completed, got %s", done.Status)
}

_, err = s.Cancel(ctx, req.ID)
if !errors.Is(err, ErrNotPending) {
t.Fatalf("expected ErrNotPending, got %v", err)
}
}