package main

import (
"encoding/json"
"log"
"net/http"
"strings"
"time"

"github.com/tuo-nome/auth-shield-backend/internal/devices"
)

func main() {
store := devices.NewStore()
mux := http.NewServeMux()

mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
w.Header().Set("Content-Type", "application/json")
_ = json.NewEncoder(w).Encode(map[string]any{
"status": "ok",
"time":   time.Now().UTC(),
})
})

mux.HandleFunc("POST /v1/devices/{id}/revoke", devices.RevokeHandler(store))

mux.HandleFunc("GET /v1/session/check", func(w http.ResponseWriter, r *http.Request) {
deviceID := strings.TrimSpace(r.Header.Get("X-Device-ID"))
if deviceID == "" {
http.Error(w, `{"error":"missing_device_id"}`, http.StatusBadRequest)
return
}
if revokedAt, ok := store.IsRevoked(deviceID); ok {
w.Header().Set("Content-Type", "application/json")
w.WriteHeader(http.StatusForbidden)
_ = json.NewEncoder(w).Encode(map[string]any{
"allowed":    false,
"reason":     "device_revoked",
"revoked_at": revokedAt,
})
return
}
w.Header().Set("Content-Type", "application/json")
_ = json.NewEncoder(w).Encode(map[string]any{
"allowed":   true,
"device_id": deviceID,
})
})

srv := &http.Server{
Addr:              ":8080",
Handler:           mux,
ReadHeaderTimeout: 5 * time.Second,
}

log.Println("Server in ascolto su :8080")
log.Fatal(srv.ListenAndServe())
}
