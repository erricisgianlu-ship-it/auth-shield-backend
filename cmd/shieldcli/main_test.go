package main

import (
"net/http"
"net/http/httptest"
"testing"
)

func TestCLIReachableServer(t *testing.T) {
srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
switch r.URL.Path {
case "/v1/session/check":
w.WriteHeader(http.StatusForbidden)
_, _ = w.Write([]byte(`{"allowed":false,"reason":"device_revoked"}`))
case "/v1/alerts":
w.WriteHeader(http.StatusOK)
_, _ = w.Write([]byte(`{"alerts":[]}`))
default:
w.WriteHeader(http.StatusNotFound)
}
}))
defer srv.Close()

resp, err := http.Get(srv.URL + "/v1/session/check")
if err != nil {
t.Fatalf("unexpected error: %v", err)
}
defer resp.Body.Close()
if resp.StatusCode != http.StatusForbidden {
t.Fatalf("expected 403, got %d", resp.StatusCode)
}
}