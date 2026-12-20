package devices

import (
"context"
"encoding/json"
"log"
"net/http"
"strings"
"sync"
"time"
)

type Store interface {
Revoke(ctx context.Context, deviceID string) (time.Time, error)
IsRevoked(ctx context.Context, deviceID string) (time.Time, bool, error)
}

type MemoryStore struct {
mu      sync.RWMutex
revoked map[string]time.Time
}

func NewMemoryStore() *MemoryStore {
return &MemoryStore{revoked: make(map[string]time.Time)}
}

func (s *MemoryStore) Revoke(_ context.Context, deviceID string) (time.Time, error) {
now := time.Now().UTC()
s.mu.Lock()
defer s.mu.Unlock()
if existing, ok := s.revoked[deviceID]; ok {
return existing, nil
}
s.revoked[deviceID] = now
return now, nil
}

func (s *MemoryStore) IsRevoked(_ context.Context, deviceID string) (time.Time, bool, error) {
s.mu.RLock()
defer s.mu.RUnlock()
ts, ok := s.revoked[deviceID]
return ts, ok, nil
}

func RevokeHandler(store Store) http.HandlerFunc {
return func(w http.ResponseWriter, r *http.Request) {
deviceID := strings.TrimSpace(r.PathValue("id"))
if deviceID == "" {
http.Error(w, `{"error":"missing_device_id"}`, http.StatusBadRequest)
return
}

revokedAt, err := store.Revoke(r.Context(), deviceID)
if err != nil {
log.Printf("revoke error for %s: %v", deviceID, err)
http.Error(w, `{"error":"storage_error"}`, http.StatusInternalServerError)
return
}

w.Header().Set("Content-Type", "application/json")
_ = json.NewEncoder(w).Encode(map[string]any{
"device_id":  deviceID,
"status":     "revoked",
"revoked_at": revokedAt,
})
}
}