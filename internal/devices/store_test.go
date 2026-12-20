package devices

import (
"context"
"encoding/json"
"net/http"
"net/http/httptest"
"sync"
"testing"
"time"
)

func TestMemoryStore_RevokeAndConcurrentCheck(t *testing.T) {
ctx := context.Background()
s := NewMemoryStore()

if _, ok, err := s.IsRevoked(ctx, "dev-1"); err != nil || ok {
t.Fatalf("expected non-revoked device, got ok=%v err=%v", ok, err)
}

ts, err := s.Revoke(ctx, "dev-1")
if err != nil || ts.IsZero() {
t.Fatalf("revoke failed: ts=%v err=%v", ts, err)
}

var wg sync.WaitGroup
for i := 0; i < 50; i++ {
wg.Add(1)
go func() {
defer wg.Done()
gotTS, ok, err := s.IsRevoked(ctx, "dev-1")
if err != nil || !ok || !gotTS.Equal(ts) {
t.Errorf("unexpected state: ok=%v err=%v got=%v want=%v", ok, err, gotTS, ts)
}
}()
}
wg.Wait()
}

func TestRevokeHandler_AndSessionCheckFlow(t *testing.T) {
s := NewMemoryStore()
mux := http.NewServeMux()
mux.HandleFunc("POST /v1/devices/{id}/revoke", RevokeHandler(s))
mux.HandleFunc("GET /v1/session/check", func(w http.ResponseWriter, r *http.Request) {
deviceID := r.Header.Get("X-Device-ID")
if deviceID == "" {
http.Error(w, `{"error":"missing_device_id"}`, http.StatusBadRequest)
return
}
revokedAt, ok, err := s.IsRevoked(r.Context(), deviceID)
if err != nil {
http.Error(w, `{"error":"storage_error"}`, http.StatusInternalServerError)
return
}
if ok {
w.Header().Set("Content-Type", "application/json")
w.WriteHeader(http.StatusForbidden)
_ = json.NewEncoder(w).Encode(map[string]any{
"allowed":    false,
"reason":     "device_revoked",
"revoked_at": revokedAt.UTC().Format(time.RFC3339Nano),
})
return
}
w.Header().Set("Content-Type", "application/json")
_ = json.NewEncoder(w).Encode(map[string]any{"allowed": true, "device_id": deviceID})
})

reqMissing := httptest.NewRequest(http.MethodGet, "/v1/session/check", nil)
recMissing := httptest.NewRecorder()
mux.ServeHTTP(recMissing, reqMissing)
if recMissing.Code != http.StatusBadRequest {
t.Fatalf("expected 400, got %d", recMissing.Code)
}

reqAllow := httptest.NewRequest(http.MethodGet, "/v1/session/check", nil)
reqAllow.Header.Set("X-Device-ID", "dev-ok")
recAllow := httptest.NewRecorder()
mux.ServeHTTP(recAllow, reqAllow)
if recAllow.Code != http.StatusOK {
t.Fatalf("expected 200, got %d", recAllow.Code)
}

reqRevoke := httptest.NewRequest(http.MethodPost, "/v1/devices/dev-ok/revoke", nil)
recRevoke := httptest.NewRecorder()
mux.ServeHTTP(recRevoke, reqRevoke)
if recRevoke.Code != http.StatusOK {
t.Fatalf("expected 200 on revoke, got %d", recRevoke.Code)
}

reqBlocked := httptest.NewRequest(http.MethodGet, "/v1/session/check", nil)
reqBlocked.Header.Set("X-Device-ID", "dev-ok")
recBlocked := httptest.NewRecorder()
mux.ServeHTTP(recBlocked, reqBlocked)
if recBlocked.Code != http.StatusForbidden {
t.Fatalf("expected 403, got %d", recBlocked.Code)
}
}