package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestWithDevCORS(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	h := withDevCORS(inner)

	req := httptest.NewRequest(http.MethodOptions, "/v1/session/check", nil)
	req.Header.Set("Origin", "http://127.0.0.1:8081")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204, got %d", rec.Code)
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "http://127.0.0.1:8081" {
		t.Fatalf("unexpected allow-origin: %q", got)
	}
}

func TestWithAPIKeyAuth(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	h := withAPIKeyAuth("secret-key", inner)

	recMissing := httptest.NewRecorder()
	h.ServeHTTP(recMissing, httptest.NewRequest(http.MethodGet, "/v1/alerts", nil))
	if recMissing.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", recMissing.Code)
	}

	reqOK := httptest.NewRequest(http.MethodGet, "/v1/alerts", nil)
	reqOK.Header.Set("Authorization", "Bearer secret-key")
	recOK := httptest.NewRecorder()
	h.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", recOK.Code)
	}
}
