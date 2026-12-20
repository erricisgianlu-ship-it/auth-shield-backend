package main

import (
"bytes"
"encoding/json"
"flag"
"fmt"
"io"
"net/http"
"os"
"strings"
"time"
)

func main() {
baseURL := flag.String("url", "http://localhost:8080", "AuthShield backend base URL")
flag.Parse()

args := flag.Args()
if len(args) == 0 {
printUsage()
os.Exit(1)
}

client := &http.Client{Timeout: 10 * time.Second}
url := strings.TrimRight(*baseURL, "/")

switch args[0] {
case "check":
if len(args) < 2 {
fatalf("uso: shieldcli check <device_id>")
}
doReq(client, http.MethodGet, url+"/v1/session/check", nil, map[string]string{
"X-Device-ID": args[1],
})

case "revoke":
if len(args) < 2 {
fatalf("uso: shieldcli revoke <device_id>")
}
doReq(client, http.MethodPost, url+"/v1/devices/"+args[1]+"/revoke", nil, nil)

case "recovery":
if len(args) < 2 {
fatalf("uso: shieldcli recovery <request|get|cancel|complete> ...")
}
switch args[1] {
case "request":
if len(args) < 4 {
fatalf("uso: shieldcli recovery request <user_id> <target_device_id>")
}
body := map[string]string{"user_id": args[2], "target_device_id": args[3]}
doReq(client, http.MethodPost, url+"/v1/recovery/request", body, nil)
case "get":
if len(args) < 3 {
fatalf("uso: shieldcli recovery get <recovery_id>")
}
doReq(client, http.MethodGet, url+"/v1/recovery/"+args[2], nil, nil)
case "cancel":
if len(args) < 3 {
fatalf("uso: shieldcli recovery cancel <recovery_id>")
}
doReq(client, http.MethodPost, url+"/v1/recovery/"+args[2]+"/cancel", nil, nil)
case "complete":
if len(args) < 3 {
fatalf("uso: shieldcli recovery complete <recovery_id>")
}
doReq(client, http.MethodPost, url+"/v1/recovery/"+args[2]+"/complete", nil, nil)
default:
fatalf("sottocomando recovery non valido: %s", args[1])
}

case "alerts":
if len(args) >= 2 && args[1] == "dispatch" {
doReq(client, http.MethodPost, url+"/v1/alerts/dispatch", nil, nil)
return
}
doReq(client, http.MethodGet, url+"/v1/alerts", nil, nil)

case "vault":
if len(args) < 3 {
fatalf("uso: shieldcli vault <get|delete> <user_id> [device_id]")
}
headers := map[string]string{}
if len(args) >= 4 && args[3] != "" {
headers["X-Device-ID"] = args[3]
}
switch args[1] {
case "get":
doReq(client, http.MethodGet, url+"/v1/vault/"+args[2]+"/blob", nil, headers)
case "delete":
doReq(client, http.MethodDelete, url+"/v1/vault/"+args[2]+"/blob", nil, headers)
default:
fatalf("sottocomando vault non valido: %s (usa get o delete)", args[1])
}

default:
printUsage()
os.Exit(1)
}
}

func doReq(client *http.Client, method, url string, payload any, headers map[string]string) {
var bodyReader io.Reader
if payload != nil {
b, err := json.Marshal(payload)
if err != nil {
fatalf("marshal json: %v", err)
}
bodyReader = bytes.NewReader(b)
}

req, err := http.NewRequest(method, url, bodyReader)
if err != nil {
fatalf("build request: %v", err)
}
if payload != nil {
req.Header.Set("Content-Type", "application/json")
}
for k, v := range headers {
req.Header.Set(k, v)
}

resp, err := client.Do(req)
if err != nil {
fatalf("request failed: %v", err)
}
defer func() { _ = resp.Body.Close() }()

raw, _ := io.ReadAll(resp.Body)
fmt.Printf("HTTP %d %s\n", resp.StatusCode, http.StatusText(resp.StatusCode))
if len(raw) == 0 {
return
}

var pretty bytes.Buffer
if json.Indent(&pretty, raw, "", "  ") == nil {
fmt.Println(pretty.String())
} else {
fmt.Println(string(raw))
}
}

func printUsage() {
fmt.Println("AuthShield CLI")
fmt.Println("  go run ./cmd/shieldcli [-url http://localhost:8080] check <device_id>")
fmt.Println("  go run ./cmd/shieldcli revoke <device_id>")
fmt.Println("  go run ./cmd/shieldcli recovery request <user_id> <device_id>")
fmt.Println("  go run ./cmd/shieldcli recovery <get|cancel|complete> <recovery_id>")
fmt.Println("  go run ./cmd/shieldcli alerts [dispatch]")
fmt.Println("  go run ./cmd/shieldcli vault <get|delete> <user_id> [device_id]")
}

func fatalf(format string, args ...any) {
fmt.Fprintf(os.Stderr, format+"\n", args...)
os.Exit(1)
}