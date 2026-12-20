package vault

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

type Blob struct {
UserID         string    `json:"user_id"`
CiphertextB64  string    `json:"ciphertext_b64"`
NonceB64       string    `json:"nonce_b64"`
KDFSaltB64     string    `json:"kdf_salt_b64"`
KDFParamsJSON  string    `json:"kdf_params_json"`
AADB64         string    `json:"aad_b64,omitempty"`
Version        int64     `json:"version"`
UpdatedAt      time.Time `json:"updated_at"`
}

type UpsertInput struct {
CiphertextB64 string `json:"ciphertext_b64"`
NonceB64      string `json:"nonce_b64"`
KDFSaltB64    string `json:"kdf_salt_b64"`
KDFParamsJSON string `json:"kdf_params_json"`
AADB64        string `json:"aad_b64,omitempty"`
Version       int64  `json:"version"`
}

var (
ErrNotFound        = errors.New("vault_not_found")
ErrVersionConflict = errors.New("vault_version_conflict")
ErrInvalidInput    = errors.New("invalid_vault_payload")
)

type Store interface {
Upsert(ctx context.Context, userID string, in UpsertInput) (Blob, error)
Get(ctx context.Context, userID string) (Blob, error)
Delete(ctx context.Context, userID string) error
}

type MemoryStore struct {
mu    sync.RWMutex
blobs map[string]Blob
}

func NewMemoryStore() *MemoryStore {
return &MemoryStore{blobs: make(map[string]Blob)}
}

func (s *MemoryStore) Upsert(_ context.Context, userID string, in UpsertInput) (Blob, error) {
s.mu.Lock()
defer s.mu.Unlock()

now := time.Now().UTC()
cur, exists := s.blobs[userID]
if exists && in.Version != 0 && in.Version != cur.Version {
return Blob{}, ErrVersionConflict
}
nextVersion := int64(1)
if exists {
nextVersion = cur.Version + 1
}

b := Blob{
UserID:        userID,
CiphertextB64: in.CiphertextB64,
NonceB64:      in.NonceB64,
KDFSaltB64:    in.KDFSaltB64,
KDFParamsJSON: in.KDFParamsJSON,
AADB64:        in.AADB64,
Version:       nextVersion,
UpdatedAt:     now,
}
s.blobs[userID] = b
return b, nil
}

func (s *MemoryStore) Get(_ context.Context, userID string) (Blob, error) {
s.mu.RLock()
defer s.mu.RUnlock()
b, ok := s.blobs[userID]
if !ok {
return Blob{}, ErrNotFound
}
return b, nil
}

func (s *MemoryStore) Delete(_ context.Context, userID string) error {
s.mu.Lock()
defer s.mu.Unlock()
if _, ok := s.blobs[userID]; !ok {
return ErrNotFound
}
delete(s.blobs, userID)
return nil
}

type DeviceChecker interface {
IsRevoked(ctx context.Context, deviceID string) (time.Time, bool, error)
}

func checkDeviceIfPresent(w http.ResponseWriter, r *http.Request, checker DeviceChecker) bool {
if checker == nil {
return true
}
deviceID := strings.TrimSpace(r.Header.Get("X-Device-ID"))
if deviceID == "" {
return true
}
revokedAt, ok, err := checker.IsRevoked(r.Context(), deviceID)
if err != nil {
log.Printf("vault device check error: %v", err)
http.Error(w, `{"error":"storage_error"}`, http.StatusInternalServerError)
return false
}
if ok {
w.Header().Set("Content-Type", "application/json")
w.WriteHeader(http.StatusForbidden)
_ = json.NewEncoder(w).Encode(map[string]any{
"allowed":    false,
"reason":     "device_revoked",
"revoked_at": revokedAt.UTC().Format(time.RFC3339Nano),
})
return false
}
return true
}

func PutBlobHandler(store Store, checker DeviceChecker) http.HandlerFunc {
return func(w http.ResponseWriter, r *http.Request) {
if !checkDeviceIfPresent(w, r, checker) {
return
}
userID := strings.TrimSpace(r.PathValue("user_id"))
if userID == "" {
http.Error(w, `{"error":"missing_user_id"}`, http.StatusBadRequest)
return
}

var in UpsertInput
if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
http.Error(w, `{"error":"invalid_json"}`, http.StatusBadRequest)
return
}
if strings.TrimSpace(in.CiphertextB64) == "" || strings.TrimSpace(in.NonceB64) == "" || strings.TrimSpace(in.KDFSaltB64) == "" {
http.Error(w, `{"error":"missing_crypto_fields"}`, http.StatusBadRequest)
return
}
if strings.TrimSpace(in.KDFParamsJSON) == "" {
in.KDFParamsJSON = `{}`
}

blob, err := store.Upsert(r.Context(), userID, in)
if errors.Is(err, ErrVersionConflict) {
http.Error(w, `{"error":"vault_version_conflict"}`, http.StatusConflict)
return
}
if err != nil {
log.Printf("vault upsert error for %s: %v", userID, err)
http.Error(w, `{"error":"storage_error"}`, http.StatusInternalServerError)
return
}

w.Header().Set("Content-Type", "application/json")
w.WriteHeader(http.StatusOK)
_ = json.NewEncoder(w).Encode(map[string]any{"blob": blob})
}
}

func GetBlobHandler(store Store, checker DeviceChecker) http.HandlerFunc {
return func(w http.ResponseWriter, r *http.Request) {
if !checkDeviceIfPresent(w, r, checker) {
return
}
userID := strings.TrimSpace(r.PathValue("user_id"))
blob, err := store.Get(r.Context(), userID)
if errors.Is(err, ErrNotFound) {
http.Error(w, `{"error":"vault_not_found"}`, http.StatusNotFound)
return
}
if err != nil {
log.Printf("vault get error for %s: %v", userID, err)
http.Error(w, `{"error":"storage_error"}`, http.StatusInternalServerError)
return
}
w.Header().Set("Content-Type", "application/json")
_ = json.NewEncoder(w).Encode(map[string]any{"blob": blob})
}
}

func DeleteBlobHandler(store Store, checker DeviceChecker) http.HandlerFunc {
return func(w http.ResponseWriter, r *http.Request) {
if !checkDeviceIfPresent(w, r, checker) {
return
}
userID := strings.TrimSpace(r.PathValue("user_id"))
err := store.Delete(r.Context(), userID)
if errors.Is(err, ErrNotFound) {
http.Error(w, `{"error":"vault_not_found"}`, http.StatusNotFound)
return
}
if err != nil {
log.Printf("vault delete error for %s: %v", userID, err)
http.Error(w, `{"error":"storage_error"}`, http.StatusInternalServerError)
return
}
w.Header().Set("Content-Type", "application/json")
_ = json.NewEncoder(w).Encode(map[string]any{"deleted": true, "user_id": userID})
}
}