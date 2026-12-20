package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tuo-nome/auth-shield-backend/internal/devices"
	"github.com/tuo-nome/auth-shield-backend/internal/recovery"
	"github.com/tuo-nome/auth-shield-backend/internal/vault"
)

func buildTestRouter(userKeysEnv, apiKeyEnv string) http.Handler {
	store := devices.NewMemoryStore()
	recStore := recovery.NewMemoryStore()
	vaultStore := vault.NewMemoryStore()

	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/devices/{id}/revoke", devices.RevokeHandler(store))
	mux.HandleFunc("GET /v1/session/check", func(w http.ResponseWriter, r *http.Request) {
		dev := strings.TrimSpace(r.Header.Get("X-Device-ID"))
		if dev == "" {
			http.Error(w, `{"error":"missing_device_id"}`, http.StatusBadRequest)
			return
		}
		if _, revoked, _ := store.IsRevoked(r.Context(), dev); revoked {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"allowed":false,"reason":"device_revoked"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"allowed": true, "device_id": dev})
	})

	lockDur := 60 * time.Second
	mux.HandleFunc("POST /v1/recovery/request", recovery.RequestHandler(recStore, lockDur))
	mux.HandleFunc("GET /v1/recovery/{id}", recovery.GetHandler(recStore))
	mux.HandleFunc("POST /v1/recovery/{id}/cancel", recovery.CancelHandler(recStore))
	mux.HandleFunc("POST /v1/recovery/{id}/complete", recovery.CompleteHandler(recStore))

	mux.HandleFunc("PUT /v1/vault/{user_id}/blob", enforceVaultOwner(vault.PutBlobHandler(vaultStore, store)))
	mux.HandleFunc("GET /v1/vault/{user_id}/blob", enforceVaultOwner(vault.GetBlobHandler(vaultStore, store)))
	mux.HandleFunc("DELETE /v1/vault/{user_id}/blob", enforceVaultOwner(vault.DeleteBlobHandler(vaultStore, store)))

	mux.Handle("/app/", http.StripPrefix("/app/", http.FileServer(http.Dir("../../web"))))
	return withDevCORS(withScopedAuth(apiKeyEnv, userKeysEnv, mux))
}

func TestE2E_FlowsAndAntiIDOR(t *testing.T) {
	h := buildTestRouter("u-1:tok-u1,u-2:tok-u2", "")
	ts := httptest.NewServer(h)
	defer ts.Close()

	client := ts.Client()

	// 1. Static UIs
	for _, p := range []string{"/app/simple/index.html", "/app/zk/index.html"} {
		reqStatic, _ := http.NewRequest(http.MethodGet, ts.URL+p, nil)
		reqStatic.Header.Set("Authorization", "Bearer tok-u1")
		resp, err := client.Do(reqStatic)
		if err != nil {
			t.Fatalf("GET %s: %v", p, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s expected 200, got %d", p, resp.StatusCode)
		}
	}

	// 2. Session check + Revoke
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/v1/session/check", nil)
	req.Header.Set("Authorization", "Bearer tok-u1")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 without X-Device-ID, got %d", resp.StatusCode)
	}

	req, _ = http.NewRequest(http.MethodGet, ts.URL+"/v1/session/check", nil)
	req.Header.Set("Authorization", "Bearer tok-u1")
	req.Header.Set("X-Device-ID", "dev-ok")
	resp, _ = client.Do(req)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for dev-ok, got %d", resp.StatusCode)
	}

	req, _ = http.NewRequest(http.MethodPost, ts.URL+"/v1/devices/dev-ok/revoke", nil)
	req.Header.Set("Authorization", "Bearer tok-u1")
	resp, _ = client.Do(req)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 200/204 on revoke, got %d", resp.StatusCode)
	}

	req, _ = http.NewRequest(http.MethodGet, ts.URL+"/v1/session/check", nil)
	req.Header.Set("Authorization", "Bearer tok-u1")
	req.Header.Set("X-Device-ID", "dev-ok")
	resp, _ = client.Do(req)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 after revoke, got %d", resp.StatusCode)
	}

	// 3. Recovery time-lock
	recBody := `{"user_id":"u-1","target_device_id":"dev-2"}`
	resp, _ = client.Post(ts.URL+"/v1/recovery/request", "application/json", strings.NewReader(recBody))
	var recCreated struct {
		ID string `json:"id"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&recCreated)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		t.Fatalf("recovery request failed: %d", resp.StatusCode)
	}
	if recCreated.ID != "" {
		req, _ = http.NewRequest(http.MethodPost, ts.URL+"/v1/recovery/"+recCreated.ID+"/complete", nil)
		resp, _ = client.Do(req)
		resp.Body.Close()
		if resp.StatusCode != http.StatusLocked {
			t.Fatalf("expected 423 before lock expires, got %d", resp.StatusCode)
		}
	}

	// 4. Vault anti-IDOR
	blobPayload := `{"expected_version":0,"ciphertext_b64":"YWJj","iv_b64":"ZGVm","kdf_params":{"algo":"PBKDF2-SHA256","iterations":150000,"salt_b64":"Z2hp"}}`

	// Unauthenticated -> 401
	req, _ = http.NewRequest(http.MethodPut, ts.URL+"/v1/vault/u-1/blob", strings.NewReader(blobPayload))
	resp, _ = client.Do(req)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauth vault PUT, got %d", resp.StatusCode)
	}

	// Cross-user IDOR (u-1 token on u-2) -> 403
	req, _ = http.NewRequest(http.MethodPut, ts.URL+"/v1/vault/u-2/blob", strings.NewReader(blobPayload))
	req.Header.Set("Authorization", "Bearer tok-u1")
	resp, _ = client.Do(req)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 IDOR on u-2 with u-1 token, got %d", resp.StatusCode)
	}

	// Owner PUT -> 200/201/204
	req, _ = http.NewRequest(http.MethodPut, ts.URL+"/v1/vault/u-1/blob", bytes.NewBufferString(blobPayload))
	req.Header.Set("Authorization", "Bearer tok-u1")
	resp, _ = client.Do(req)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 2xx owner PUT, got %d", resp.StatusCode)
	}

	// Owner GET -> 200
	req, _ = http.NewRequest(http.MethodGet, ts.URL+"/v1/vault/u-1/blob", nil)
	req.Header.Set("Authorization", "Bearer tok-u1")
	resp, _ = client.Do(req)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 owner GET, got %d", resp.StatusCode)
	}

	// Owner DELETE -> 200/204
	req, _ = http.NewRequest(http.MethodDelete, ts.URL+"/v1/vault/u-1/blob", nil)
	req.Header.Set("Authorization", "Bearer tok-u1")
	resp, _ = client.Do(req)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 2xx owner DELETE, got %d", resp.StatusCode)
	}
}
