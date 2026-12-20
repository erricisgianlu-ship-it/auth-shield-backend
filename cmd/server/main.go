package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/tuo-nome/auth-shield-backend/internal/alerts"
	"github.com/tuo-nome/auth-shield-backend/internal/devices"
	"github.com/tuo-nome/auth-shield-backend/internal/recovery"
	"github.com/tuo-nome/auth-shield-backend/internal/storage"
	"github.com/tuo-nome/auth-shield-backend/internal/vault"
)

func main() {
	ctx := context.Background()

	var store devices.Store
	var recStore recovery.Store
	var alertStore alerts.Store
	var vaultStore vault.Store

	dbURL := strings.TrimSpace(os.Getenv("DATABASE_URL"))
	if dbURL != "" {
		pgStore, err := storage.NewPostgresDeviceStore(ctx, dbURL)
		if err != nil {
			log.Fatalf("postgres init failed: %v", err)
		}
		store = pgStore

		pool, err := pgxpool.New(ctx, dbURL)
		if err != nil {
			log.Fatalf("postgres pool init failed: %v", err)
		}
		defer pool.Close()

		pgRec, err := storage.NewPostgresRecoveryStore(ctx, pool)
		if err != nil {
			log.Fatalf("recovery store init failed: %v", err)
		}
		recStore = pgRec

		pgAlerts, err := storage.NewPostgresAlertStore(ctx, pool)
		if err != nil {
			log.Fatalf("alerts store init failed: %v", err)
		}
		alertStore = pgAlerts

		pgVault, err := storage.NewPostgresVaultStore(ctx, pool)
		if err != nil {
			log.Fatalf("vault store init failed: %v", err)
		}
		vaultStore = pgVault

		log.Println("Storage: PostgreSQL attivo")
	} else {
		store = devices.NewMemoryStore()
		recStore = recovery.NewMemoryStore()
		vaultStore = vault.NewMemoryStore()
		log.Println("Storage: Memoria attivo")
	}

	lockDuration := recovery.DefaultLockDurationFromEnv(os.Getenv("RECOVERY_LOCK_DURATION"))
	sender, senderMode := alerts.SenderFromEnv()
	log.Printf("Radar email sender: %s", senderMode)
	dispatcher := alerts.NewDispatcher(alertStore, sender, 30*time.Second)
	if alertStore != nil {
		dispatcher.StartWorker(ctx, 10*time.Second, 20)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/devices/{id}/revoke", devices.RevokeHandler(store))

	mux.HandleFunc("GET /v1/session/check", func(w http.ResponseWriter, r *http.Request) {
		deviceID := strings.TrimSpace(r.Header.Get("X-Device-ID"))
		if deviceID == "" {
			http.Error(w, `{"error":"missing_device_id"}`, http.StatusBadRequest)
			return
		}

		revokedAt, ok, err := store.IsRevoked(r.Context(), deviceID)
		if err != nil {
			log.Printf("session check error for %s: %v", deviceID, err)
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
		_ = json.NewEncoder(w).Encode(map[string]any{
			"allowed":   true,
			"device_id": deviceID,
		})
	})

	recBaseHandler := recovery.RequestHandler(recStore, lockDuration)
	mux.HandleFunc("POST /v1/recovery/request", func(w http.ResponseWriter, r *http.Request) {
		var peek struct {
			UserID         string `json:"user_id"`
			TargetDeviceID string `json:"target_device_id"`
		}
		raw, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(raw))
		_ = json.Unmarshal(raw, &peek)

		recBaseHandler(w, r)

		if alertStore != nil && strings.TrimSpace(peek.UserID) != "" {
			if _, err := alertStore.Enqueue(r.Context(), strings.TrimSpace(peek.UserID), "recovery_requested", "warning", map[string]any{
				"target_device_id": strings.TrimSpace(peek.TargetDeviceID),
				"lock_seconds":     int(lockDuration.Seconds()),
			}); err != nil {
				log.Printf("alert enqueue error: %v", err)
			}
		}
	})

	mux.HandleFunc("GET /v1/recovery/{id}", recovery.GetHandler(recStore))
	mux.HandleFunc("POST /v1/recovery/{id}/cancel", recovery.CancelHandler(recStore))
	mux.HandleFunc("POST /v1/recovery/{id}/complete", recovery.CompleteHandler(recStore))

	if alertStore != nil {
		mux.HandleFunc("POST /v1/alerts/dispatch", alerts.DispatchHandler(dispatcher))
		mux.HandleFunc("GET /v1/alerts", alerts.ListHandler(alertStore))
	}

	mux.HandleFunc("PUT /v1/vault/{user_id}/blob", enforceVaultOwner(vault.PutBlobHandler(vaultStore, store)))
	mux.HandleFunc("GET /v1/vault/{user_id}/blob", enforceVaultOwner(vault.GetBlobHandler(vaultStore, store)))
	mux.HandleFunc("DELETE /v1/vault/{user_id}/blob", enforceVaultOwner(vault.DeleteBlobHandler(vaultStore, store)))

	apiMux := http.NewServeMux()
	// Sposta qui dentro le registrazioni delle rotte /v1/... che erano su mux
	protectedAPI := withScopedAuth(os.Getenv("SHIELD_API_KEY"), os.Getenv("SHIELD_USER_KEYS"), apiMux)

	log.Println("Server in ascolto su :8080")
	rootMux := http.NewServeMux()
	rootMux.Handle("/v1/", protectedAPI)
	rootMux.Handle("/app/", http.StripPrefix("/app/", http.FileServer(http.Dir("web"))))
	handler := withDevCORS(rootMux)
	if err := http.ListenAndServe(":8080", handler); err != nil {
		log.Fatalf("server failed: %v", err)
	}
}

func withDevCORS(next http.Handler) http.Handler {
	allowed := map[string]bool{
		"http://127.0.0.1:8081": true,
		"http://localhost:8081": true,
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if allowed[origin] {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, X-Device-ID, Authorization, X-API-Key")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func withAPIKeyAuth(apiKey string, next http.Handler) http.Handler {
	if apiKey == "" {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodOptions {
			next.ServeHTTP(w, r)
			return
		}
		token := r.Header.Get("X-API-Key")
		if token == "" {
			auth := r.Header.Get("Authorization")
			if strings.HasPrefix(auth, "Bearer ") {
				token = strings.TrimPrefix(auth, "Bearer ")
			}
		}
		if subtle.ConstantTimeCompare([]byte(token), []byte(apiKey)) != 1 {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
			return
		}
		next.ServeHTTP(w, r)
	})
}
