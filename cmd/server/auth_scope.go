package main

import (
"context"
"crypto/subtle"
"net/http"
"strings"
)

type ctxKey string

const authUserKey ctxKey = "auth_user_id"

func parseUserKeys(raw string) map[string]string {
out := make(map[string]string)
for _, part := range strings.Split(raw, ",") {
part = strings.TrimSpace(part)
if part == "" {
continue
}
kv := strings.SplitN(part, ":", 2)
if len(kv) != 2 {
continue
}
uid := strings.TrimSpace(kv[0])
tok := strings.TrimSpace(kv[1])
if uid != "" && tok != "" {
out[tok] = uid
}
}
return out
}

func extractToken(r *http.Request) string {
if tok := strings.TrimSpace(r.Header.Get("X-API-Key")); tok != "" {
return tok
}
auth := strings.TrimSpace(r.Header.Get("Authorization"))
if strings.HasPrefix(auth, "Bearer ") {
return strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
}
return ""
}

func withScopedAuth(globalAPIKey, userKeysRaw string, next http.Handler) http.Handler {
userKeys := parseUserKeys(userKeysRaw)
if globalAPIKey == "" && len(userKeys) == 0 {
return next
}
return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
if r.Method == http.MethodOptions {
next.ServeHTTP(w, r)
return
}
tok := extractToken(r)

if len(userKeys) > 0 {
for k, uid := range userKeys {
if subtle.ConstantTimeCompare([]byte(tok), []byte(k)) == 1 {
ctx := context.WithValue(r.Context(), authUserKey, uid)
next.ServeHTTP(w, r.WithContext(ctx))
return
}
}
w.Header().Set("Content-Type", "application/json")
w.WriteHeader(http.StatusUnauthorized)
_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
return
}

if subtle.ConstantTimeCompare([]byte(tok), []byte(globalAPIKey)) != 1 {
w.Header().Set("Content-Type", "application/json")
w.WriteHeader(http.StatusUnauthorized)
_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
return
}
next.ServeHTTP(w, r)
})
}

func enforceVaultOwner(next http.HandlerFunc) http.HandlerFunc {
return func(w http.ResponseWriter, r *http.Request) {
owner, ok := r.Context().Value(authUserKey).(string)
if !ok || owner == "" {
next(w, r)
return
}
pathUser := r.PathValue("user_id")
if pathUser == "" || subtle.ConstantTimeCompare([]byte(owner), []byte(pathUser)) != 1 {
w.Header().Set("Content-Type", "application/json")
w.WriteHeader(http.StatusForbidden)
_, _ = w.Write([]byte(`{"error":"vault_user_mismatch"}`))
return
}
next(w, r)
}
}