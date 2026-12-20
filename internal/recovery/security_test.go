package recovery

import (
"bytes"
"context"
"encoding/json"
"errors"
"net/http"
"net/http/httptest"
"testing"
"time"
)

func TestDefaultLockDurationFromEnv_EdgeCases(t *testing.T) {
cases := []struct {
raw  string
want time.Duration
}{
{"", 24 * time.Hour},
{"   ", 24 * time.Hour},
{"invalid", 24 * time.Hour},
{"0s", 24 * time.Hour},
{"-30s", 24 * time.Hour},
{"30s", 30 * time.Second},
{"2m", 2 * time.Minute},
}

for _, tc := range cases {
got := DefaultLockDurationFromEnv(tc.raw)
if got != tc.want {
t.Errorf("DefaultLockDurationFromEnv(%q) = %v, want %v", tc.raw, got, tc.want)
}
}
}

func TestMemoryStore_DoubleCompleteAndCancelAfterComplete(t *testing.T) {
ctx := context.Background()
s := NewMemoryStore()

req, err := s.Create(ctx, "u-1", "dev-1", 10*time.Second)
if err != nil {
t.Fatalf("create: %v", err)
}

done, err := s.Complete(ctx, req.ID, req.UnlockAt.Add(time.Second))
if err != nil {
t.Fatalf("first complete: %v", err)
}
if done.Status != StatusCompleted {
t.Fatalf("expected completed, got %s", done.Status)
}

if _, err := s.Complete(ctx, req.ID, req.UnlockAt.Add(2*time.Second)); !errors.Is(err, ErrNotPending) {
t.Fatalf("second complete: expected ErrNotPending, got %v", err)
}

if _, err := s.Cancel(ctx, req.ID); !errors.Is(err, ErrNotPending) {
t.Fatalf("cancel after complete: expected ErrNotPending, got %v", err)
}
}

func TestRecoveryHandlers_HTTPStatusCodes(t *testing.T) {
s := NewMemoryStore()
mux := http.NewServeMux()
mux.HandleFunc("POST /v1/recovery/request", RequestHandler(s, 30*time.Second))
mux.HandleFunc("GET /v1/recovery/{id}", GetHandler(s))
mux.HandleFunc("POST /v1/recovery/{id}/cancel", CancelHandler(s))
mux.HandleFunc("POST /v1/recovery/{id}/complete", CompleteHandler(s))

// Payload JSON non valido
badReq := httptest.NewRequest(http.MethodPost, "/v1/recovery/request", bytes.NewBufferString(`{bad`))
badRec := httptest.NewRecorder()
mux.ServeHTTP(badRec, badReq)
if badRec.Code != http.StatusBadRequest {
t.Fatalf("expected 400 on bad json, got %d", badRec.Code)
}

// ID inesistente
notFoundRec := httptest.NewRecorder()
mux.ServeHTTP(notFoundRec, httptest.NewRequest(http.MethodGet, "/v1/recovery/rec-nonexistent", nil))
if notFoundRec.Code != http.StatusNotFound {
t.Fatalf("expected 404 on unknown id, got %d", notFoundRec.Code)
}

// Creazione valida
body := `{"user_id":"u-1","target_device_id":"dev-1"}`
createReq := httptest.NewRequest(http.MethodPost, "/v1/recovery/request", bytes.NewBufferString(body))
createRec := httptest.NewRecorder()
mux.ServeHTTP(createRec, createReq)
if createRec.Code != http.StatusOK && createRec.Code != http.StatusCreated {
t.Fatalf("unexpected create status: %d", createRec.Code)
}

var parsed struct {
Request struct {
ID string `json:"id"`
} `json:"request"`
}
_ = json.Unmarshal(createRec.Body.Bytes(), &parsed)
if parsed.Request.ID == "" {
t.Fatalf("missing created recovery id in body: %s", createRec.Body.String())
}

// Complete prima dello scadere del lock -> 423 Locked
compReq := httptest.NewRequest(http.MethodPost, "/v1/recovery/"+parsed.Request.ID+"/complete", nil)
compRec := httptest.NewRecorder()
mux.ServeHTTP(compRec, compReq)
if compRec.Code != http.StatusLocked {
t.Fatalf("expected 423 Locked, got %d", compRec.Code)
}

// Cancel -> 200
cancelReq := httptest.NewRequest(http.MethodPost, "/v1/recovery/"+parsed.Request.ID+"/cancel", nil)
cancelRec := httptest.NewRecorder()
mux.ServeHTTP(cancelRec, cancelReq)
if cancelRec.Code != http.StatusOK {
t.Fatalf("expected 200 on cancel, got %d", cancelRec.Code)
}

// Complete dopo cancel -> 409 Conflict (o comunque non 200/423)
compAfterCancelReq := httptest.NewRequest(http.MethodPost, "/v1/recovery/"+parsed.Request.ID+"/complete", nil)
compAfterCancelRec := httptest.NewRecorder()
mux.ServeHTTP(compAfterCancelRec, compAfterCancelReq)
if compAfterCancelRec.Code == http.StatusOK || compAfterCancelRec.Code == http.StatusLocked {
t.Fatalf("unexpected status after cancel: %d", compAfterCancelRec.Code)
}
}