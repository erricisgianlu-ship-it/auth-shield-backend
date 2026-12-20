package main

import (
	"bytes"
	"encoding/json"
	"io"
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

func doReq(t *testing.T, client *http.Client, method, url, token, body string, headers map[string]string) (*http.Response, []byte) {
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, url, reader)
	if err != nil {
		t.Fatalf("new request %s %s: %v", method, url, err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("do request %s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp, data
}

func TestE2E_FlowsAndAntiIDOR(t *testing.T) {
	h := buildTestRouter("u-1:tok-u1,u-2:tok-u2", "")
	ts := httptest.NewServer(h)
	defer ts.Close()

	client := ts.Client()

	// 1. UI statiche sotto /app/
	for _, p := range []string{"/app/simple/index.html", "/app/zk/index.html"} {
		resp, _ := doReq(t, client, http.MethodGet, ts.URL+p, "tok-u1", "", nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s expected 200, got %d", p, resp.StatusCode)
		}
	}

	// 2. Session check + Kill Switch (revoke)
	resp, _ := doReq(t, client, http.MethodGet, ts.URL+"/v1/session/check", "tok-u1", "", nil)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 without X-Device-ID, got %d", resp.StatusCode)
	}

	resp, _ = doReq(t, client, http.MethodGet, ts.URL+"/v1/session/check", "tok-u1", "", map[string]string{"X-Device-ID": "dev-ok"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for dev-ok, got %d", resp.StatusCode)
	}

	resp, _ = doReq(t, client, http.MethodPost, ts.URL+"/v1/devices/dev-ok/revoke", "tok-u1", "", nil)
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 200/204 on revoke, got %d", resp.StatusCode)
	}

	resp, _ = doReq(t, client, http.MethodGet, ts.URL+"/v1/session/check", "tok-u1", "", map[string]string{"X-Device-ID": "dev-ok"})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 after revoke, got %d", resp.StatusCode)
	}

	// 3. Recovery Time-Lock
	recBody := `{"user_id":"u-1","target_device_id":"dev-2"}`
	resp, data := doReq(t, client, http.MethodPost, ts.URL+"/v1/recovery/request", "tok-u1", recBody, nil)
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		t.Fatalf("recovery request failed: %d (%s)", resp.StatusCode, string(data))
	}
	var recCreated struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(data, &recCreated)
	if recCreated.ID != "" {
		resp, _ = doReq(t, client, http.MethodPost, ts.URL+"/v1/recovery/"+recCreated.ID+"/complete", "tok-u1", "", nil)
		if resp.StatusCode != http.StatusLocked {
			t.Fatalf("expected 423 before lock expires, got %d", resp.StatusCode)
		}
		resp, _ = doReq(t, client, http.MethodPost, ts.URL+"/v1/recovery/"+recCreated.ID+"/cancel", "tok-u1", "", nil)
		if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
			t.Fatalf("expected 200/204 on cancel, got %d", resp.StatusCode)
		}
	}

	// 4. Vault Zero-Knowledge & Anti-IDOR
	blobPayload := `{"expected_version":0,"ciphertext_b64":"AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=","iv_b64":"AAECAwQFBgcICQoLDA0=","kdf_params":{"algo":"PBKDF2-SHA256","iterations":150000,"salt_b64":"AAECAwQFBgcICQoLDA0ODxAREhMU"}}`

	// Senza token -> 401
	resp, _ = doReq(t, client, http.MethodPut, ts.URL+"/v1/vault/u-1/blob", "", blobPayload, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauth vault PUT, got %d", resp.StatusCode)
	}

	// Cross-user IDOR (token u-1 su vault u-2) -> 403
	resp, _ = doReq(t, client, http.MethodPut, ts.URL+"/v1/vault/u-2/blob", "tok-u1", blobPayload, nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 IDOR on u-2 with u-1 token, got %d", resp.StatusCode)
	}

	// Owner PUT -> 200/201/204
	req, _ := http.NewRequest(http.MethodPut, ts.URL+"/v1/vault/u-1/blob", bytes.NewBufferString(blobPayload))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer tok-u1")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 2xx owner PUT, got %d", resp.StatusCode)
	}

	// Conflitto versione (expected_version 0 invece di 1) -> 409
	resp, _ = doReq(t, client, http.MethodPut, ts.URL+"/v1/vault/u-1/blob", "tok-u1", blobPayload, nil)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 on version conflict, got %d", resp.StatusCode)
	}

	// Owner GET -> 200
	resp, _ = doReq(t, client, http.MethodGet, ts.URL+"/v1/vault/u-1/blob", "tok-u1", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 owner GET, got %d", resp.StatusCode)
	}

	// Owner DELETE -> 200/204
	resp, _ = doReq(t, client, http.MethodDelete, ts.URL+"/v1/vault/u-1/blob", "tok-u1", "", nil)
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 2xx owner DELETE, got %d", resp.StatusCode)
	}
}
