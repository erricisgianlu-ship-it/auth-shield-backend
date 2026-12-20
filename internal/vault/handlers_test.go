package vault

import (
"context"
"net/http"
"net/http/httptest"
"strings"
"sync"
"testing"
"time"
)

type fakeChecker struct {
revoked map[string]time.Time
}

func (f fakeChecker) IsRevoked(_ context.Context, deviceID string) (time.Time, bool, error) {
ts, ok := f.revoked[deviceID]
return ts, ok, nil
}

func TestVaultHandlers_KillSwitchAndValidation(t *testing.T) {
store := NewMemoryStore()
checker := fakeChecker{
revoked: map[string]time.Time{"dev-killed": time.Now().UTC()},
}

mux := http.NewServeMux()
mux.HandleFunc("PUT /v1/vault/{user_id}/blob", PutBlobHandler(store, checker))
mux.HandleFunc("GET /v1/vault/{user_id}/blob", GetBlobHandler(store, checker))
mux.HandleFunc("DELETE /v1/vault/{user_id}/blob", DeleteBlobHandler(store, checker))

badJSON := httptest.NewRequest(http.MethodPut, "/v1/vault/u-1/blob", strings.NewReader(`{broken`))
recBad := httptest.NewRecorder()
mux.ServeHTTP(recBad, badJSON)
if recBad.Code != http.StatusBadRequest {
t.Fatalf("expected 400 for invalid json, got %d", recBad.Code)
}

missingCrypto := httptest.NewRequest(http.MethodPut, "/v1/vault/u-1/blob", strings.NewReader(`{"ciphertext_b64":"abc"}`))
recMissing := httptest.NewRecorder()
mux.ServeHTTP(recMissing, missingCrypto)
if recMissing.Code != http.StatusBadRequest {
t.Fatalf("expected 400 for missing crypto fields, got %d", recMissing.Code)
}

validBody := `{"ciphertext_b64":"YWJj","nonce_b64":"bm9u","kdf_salt_b64":"c2FsdA==","kdf_params_json":"{}"}`
putReq := httptest.NewRequest(http.MethodPut, "/v1/vault/u-1/blob", strings.NewReader(validBody))
putRec := httptest.NewRecorder()
mux.ServeHTTP(putRec, putReq)
if putRec.Code != http.StatusOK {
t.Fatalf("expected 200 on put, got %d", putRec.Code)
}

for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodDelete} {
req := httptest.NewRequest(method, "/v1/vault/u-1/blob", strings.NewReader(validBody))
req.Header.Set("X-Device-ID", "dev-killed")
rec := httptest.NewRecorder()
mux.ServeHTTP(rec, req)
if rec.Code != http.StatusForbidden {
t.Fatalf("%s with revoked device: expected 403, got %d", method, rec.Code)
}
}

conflictReq := httptest.NewRequest(http.MethodPut, "/v1/vault/u-1/blob", strings.NewReader(`{"ciphertext_b64":"YWJj","nonce_b64":"bm9u","kdf_salt_b64":"c2FsdA==","version":99}`))
conflictRec := httptest.NewRecorder()
mux.ServeHTTP(conflictRec, conflictReq)
if conflictRec.Code != http.StatusConflict {
t.Fatalf("expected 409 on conflict, got %d", conflictRec.Code)
}
}

func TestMemoryStore_ConcurrentUpsertRace(t *testing.T) {
ctx := context.Background()
s := NewMemoryStore()

var wg sync.WaitGroup
for i := 0; i < 20; i++ {
wg.Add(1)
go func() {
defer wg.Done()
_, _ = s.Upsert(ctx, "u-race", UpsertInput{
CiphertextB64: "YWJj",
NonceB64:      "bm9u",
KDFSaltB64:    "c2FsdA==",
KDFParamsJSON: `{}`,
})
}()
}
wg.Wait()
}