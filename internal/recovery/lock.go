package recovery

import (
"context"
"encoding/json"
"errors"
"log"
"net/http"
"strings"
"sync"
"time"
)

type Status string

const (
StatusPending   Status = "pending"
StatusCancelled Status = "cancelled"
StatusCompleted Status = "completed"
)

type Request struct {
ID             string     `json:"id"`
UserID         string     `json:"user_id"`
TargetDeviceID string     `json:"target_device_id"`
Status         Status     `json:"status"`
RequestedAt    time.Time  `json:"requested_at"`
UnlockAt       time.Time  `json:"unlock_at"`
CompletedAt    *time.Time `json:"completed_at,omitempty"`
CancelledAt    *time.Time `json:"cancelled_at,omitempty"`
}

var (
ErrNotFound     = errors.New("recovery_not_found")
ErrNotPending   = errors.New("recovery_not_pending")
ErrTimeLocked   = errors.New("recovery_time_locked")
ErrInvalidInput = errors.New("invalid_input")
)

type Store interface {
Create(ctx context.Context, userID, targetDeviceID string, lockDuration time.Duration) (Request, error)
Get(ctx context.Context, id string) (Request, error)
Cancel(ctx context.Context, id string) (Request, error)
Complete(ctx context.Context, id string, now time.Time) (Request, error)
}

type MemoryStore struct {
mu       sync.RWMutex
seq      int64
requests map[string]Request
}

func NewMemoryStore() *MemoryStore {
return &MemoryStore{requests: make(map[string]Request)}
}

func (s *MemoryStore) Create(_ context.Context, userID, targetDeviceID string, lockDuration time.Duration) (Request, error) {
now := time.Now().UTC()
s.mu.Lock()
defer s.mu.Unlock()
s.seq++
req := Request{
ID:             "rec-" + time.Now().UTC().Format("20060102150405") + "-" + itoa(s.seq),
UserID:         userID,
TargetDeviceID: targetDeviceID,
Status:         StatusPending,
RequestedAt:    now,
UnlockAt:       now.Add(lockDuration),
}
s.requests[req.ID] = req
return req, nil
}

func (s *MemoryStore) Get(_ context.Context, id string) (Request, error) {
s.mu.RLock()
defer s.mu.RUnlock()
req, ok := s.requests[id]
if !ok {
return Request{}, ErrNotFound
}
return req, nil
}

func (s *MemoryStore) Cancel(_ context.Context, id string) (Request, error) {
s.mu.Lock()
defer s.mu.Unlock()
req, ok := s.requests[id]
if !ok {
return Request{}, ErrNotFound
}
if req.Status != StatusPending {
return Request{}, ErrNotPending
}
now := time.Now().UTC()
req.Status = StatusCancelled
req.CancelledAt = &now
s.requests[id] = req
return req, nil
}

func (s *MemoryStore) Complete(_ context.Context, id string, now time.Time) (Request, error) {
s.mu.Lock()
defer s.mu.Unlock()
req, ok := s.requests[id]
if !ok {
return Request{}, ErrNotFound
}
if req.Status != StatusPending {
return Request{}, ErrNotPending
}
if now.UTC().Before(req.UnlockAt) {
return Request{}, ErrTimeLocked
}
ts := now.UTC()
req.Status = StatusCompleted
req.CompletedAt = &ts
s.requests[id] = req
return req, nil
}

func itoa(n int64) string {
if n == 0 {
return "0"
}
var buf [20]byte
i := len(buf)
for n > 0 {
i--
buf[i] = byte('0' + (n % 10))
n /= 10
}
return string(buf[i:])
}

func DefaultLockDurationFromEnv(raw string) time.Duration {
raw = strings.TrimSpace(raw)
if raw == "" {
return 24 * time.Hour
}
d, err := time.ParseDuration(raw)
if err != nil || d <= 0 {
return 24 * time.Hour
}
return d
}

func RequestHandler(store Store, lockDuration time.Duration) http.HandlerFunc {
return func(w http.ResponseWriter, r *http.Request) {
var body struct {
UserID         string `json:"user_id"`
TargetDeviceID string `json:"target_device_id"`
}
if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
http.Error(w, `{"error":"invalid_json"}`, http.StatusBadRequest)
return
}
body.UserID = strings.TrimSpace(body.UserID)
body.TargetDeviceID = strings.TrimSpace(body.TargetDeviceID)
if body.UserID == "" || body.TargetDeviceID == "" {
http.Error(w, `{"error":"missing_fields"}`, http.StatusBadRequest)
return
}

req, err := store.Create(r.Context(), body.UserID, body.TargetDeviceID, lockDuration)
if err != nil {
log.Printf("recovery create error: %v", err)
http.Error(w, `{"error":"storage_error"}`, http.StatusInternalServerError)
return
}

writeJSON(w, http.StatusCreated, map[string]any{
"request":      req,
"alert":        "recovery_requested_timelock_active",
"lock_seconds": int(lockDuration.Seconds()),
})
}
}

func GetHandler(store Store) http.HandlerFunc {
return func(w http.ResponseWriter, r *http.Request) {
id := strings.TrimSpace(r.PathValue("id"))
req, err := store.Get(r.Context(), id)
if errors.Is(err, ErrNotFound) {
http.Error(w, `{"error":"recovery_not_found"}`, http.StatusNotFound)
return
}
if err != nil {
http.Error(w, `{"error":"storage_error"}`, http.StatusInternalServerError)
return
}

now := time.Now().UTC()
rem := req.UnlockAt.Sub(now)
remainingSec := int64(0)
if rem > 0 {
remainingSec = int64(rem.Seconds())
}
canComplete := req.Status == StatusPending && !now.Before(req.UnlockAt)

writeJSON(w, http.StatusOK, map[string]any{
"request":           req,
"remaining_seconds": remainingSec,
"can_complete":      canComplete,
})
}
}

func CancelHandler(store Store) http.HandlerFunc {
return func(w http.ResponseWriter, r *http.Request) {
id := strings.TrimSpace(r.PathValue("id"))
req, err := store.Cancel(r.Context(), id)
if errors.Is(err, ErrNotFound) {
http.Error(w, `{"error":"recovery_not_found"}`, http.StatusNotFound)
return
}
if errors.Is(err, ErrNotPending) {
http.Error(w, `{"error":"recovery_not_pending"}`, http.StatusConflict)
return
}
if err != nil {
http.Error(w, `{"error":"storage_error"}`, http.StatusInternalServerError)
return
}
writeJSON(w, http.StatusOK, map[string]any{"request": req})
}
}

func CompleteHandler(store Store) http.HandlerFunc {
return func(w http.ResponseWriter, r *http.Request) {
id := strings.TrimSpace(r.PathValue("id"))
req, err := store.Complete(r.Context(), id, time.Now().UTC())
if errors.Is(err, ErrNotFound) {
http.Error(w, `{"error":"recovery_not_found"}`, http.StatusNotFound)
return
}
if errors.Is(err, ErrNotPending) {
http.Error(w, `{"error":"recovery_not_pending"}`, http.StatusConflict)
return
}
if errors.Is(err, ErrTimeLocked) {
w.Header().Set("Content-Type", "application/json")
w.WriteHeader(http.StatusLocked)
_ = json.NewEncoder(w).Encode(map[string]any{
"error":  "recovery_time_locked",
"reason": "unlock_at_not_reached",
})
return
}
if err != nil {
http.Error(w, `{"error":"storage_error"}`, http.StatusInternalServerError)
return
}

// Invariante Kill Switch: non riattiva automaticamente dispositivi revocati.
writeJSON(w, http.StatusOK, map[string]any{
"request":                 req,
"device_rebind_required":  true,
"revoked_devices_cleared": false,
})
}
}

func writeJSON(w http.ResponseWriter, code int, payload any) {
w.Header().Set("Content-Type", "application/json")
w.WriteHeader(code)
_ = json.NewEncoder(w).Encode(payload)
}