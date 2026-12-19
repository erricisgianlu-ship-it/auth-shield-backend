package devices

import (
"encoding/json"
"net/http"
"strings"
"sync"
"time"
)

type Store struct {
mu      sync.RWMutex
revoked map[string]time.Time
}

func NewStore() *Store {
return &Store{revoked: make(map[string]time.Time)}
}

func (s *Store) Revoke(deviceID string) time.Time {
now := time.Now().UTC()
s.mu.Lock()
defer s.mu.Unlock()
if existing, ok := s.revoked[deviceID]; ok {
return existing
}
s.revoked[deviceID] = now
return now
}

func (s *Store) IsRevoked(deviceID string) (time.Time, bool) {
s.mu.RLock()
defer s.mu.RUnlock()
ts, ok := s.revoked[deviceID]
return ts, ok
}

func RevokeHandler(store *Store) http.HandlerFunc {
return func(w http.ResponseWriter, r *http.Request) {
deviceID := strings.TrimSpace(r.PathValue("id"))
if deviceID == "" {
http.Error(w, `{"error":"missing_device_id"}`, http.StatusBadRequest)
return
}

revokedAt := store.Revoke(deviceID)
w.Header().Set("Content-Type", "application/json")
_ = json.NewEncoder(w).Encode(map[string]any{
"device_id":  deviceID,
"status":     "revoked",
"revoked_at": revokedAt,
})
}
}
