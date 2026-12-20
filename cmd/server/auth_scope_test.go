package main

import (
"context"
"net/http"
"net/http/httptest"
"testing"
)

func TestEnforceVaultOwner(t *testing.T) {
h := enforceVaultOwner(func(w http.ResponseWriter, r *http.Request) {
w.WriteHeader(http.StatusOK)
})

mux := http.NewServeMux()
mux.HandleFunc("GET /v1/vault/{user_id}/blob", h)

reqWrong := httptest.NewRequest(http.MethodGet, "/v1/vault/u-2/blob", nil)
reqWrong = reqWrong.WithContext(context.WithValue(reqWrong.Context(), authUserKey, "u-1"))
recWrong := httptest.NewRecorder()
mux.ServeHTTP(recWrong, reqWrong)
if recWrong.Code != http.StatusForbidden {
t.Fatalf("expected 403, got %d", recWrong.Code)
}

reqOK := httptest.NewRequest(http.MethodGet, "/v1/vault/u-1/blob", nil)
reqOK = reqOK.WithContext(context.WithValue(reqOK.Context(), authUserKey, "u-1"))
recOK := httptest.NewRecorder()
mux.ServeHTTP(recOK, reqOK)
if recOK.Code != http.StatusOK {
t.Fatalf("expected 200, got %d", recOK.Code)
}
}