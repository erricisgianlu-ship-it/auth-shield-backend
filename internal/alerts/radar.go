package alerts

import (
"context"
"encoding/json"
"errors"
"fmt"
"log"
"net/http"
"strconv"
"strings"
"time"
)

type Alert struct {
ID          string     `json:"id"`
UserID      string     `json:"user_id"`
EventType   string     `json:"event_type"`
Severity    string     `json:"severity"`
PayloadJSON string     `json:"payload_json"`
Attempts    int        `json:"attempts"`
NextRetryAt time.Time  `json:"next_retry_at"`
CreatedAt   time.Time  `json:"created_at"`
SentAt      *time.Time `json:"sent_at,omitempty"`
LastError   string     `json:"last_error,omitempty"`
}

var ErrNotFound = errors.New("alert_not_found")

type Store interface {
Enqueue(ctx context.Context, userID, eventType, severity string, payload any) (Alert, error)
ClaimPending(ctx context.Context, limit int, now time.Time) ([]Alert, error)
MarkSent(ctx context.Context, id string, sentAt time.Time) error
MarkFailed(ctx context.Context, id string, errMsg string, nextRetryAt time.Time) error
ListRecent(ctx context.Context, limit int) ([]Alert, error)
}

type Sender interface {
Send(ctx context.Context, alert Alert) error
}

type LogSender struct{}

func (LogSender) Send(_ context.Context, alert Alert) error {
log.Printf("[RADAR EMAIL DRY-RUN] id=%s user=%s type=%s severity=%s payload=%s",
alert.ID, alert.UserID, alert.EventType, alert.Severity, alert.PayloadJSON)
return nil
}

type Dispatcher struct {
store  Store
sender Sender
retry  time.Duration
}

func NewDispatcher(store Store, sender Sender, retryBackoff time.Duration) *Dispatcher {
if sender == nil {
sender = LogSender{}
}
if retryBackoff <= 0 {
retryBackoff = 30 * time.Second
}
return &Dispatcher{store: store, sender: sender, retry: retryBackoff}
}

func (d *Dispatcher) DispatchBatch(ctx context.Context, limit int) (sent int, failed int, err error) {
now := time.Now().UTC()
batch, err := d.store.ClaimPending(ctx, limit, now)
if err != nil {
return 0, 0, err
}
for _, a := range batch {
if sendErr := d.sender.Send(ctx, a); sendErr != nil {
failed++
backoff := d.retry * time.Duration(minInt(a.Attempts+1, 8))
_ = d.store.MarkFailed(ctx, a.ID, sendErr.Error(), now.Add(backoff))
continue
}
if markErr := d.store.MarkSent(ctx, a.ID, time.Now().UTC()); markErr != nil {
return sent, failed, markErr
}
sent++
}
return sent, failed, nil
}

func minInt(a, b int) int {
if a < b {
return a
}
return b
}

func MarshalPayload(v any) string {
b, err := json.Marshal(v)
if err != nil {
return fmt.Sprintf(`{"error":%q}`, err.Error())
}
return string(b)
}

func DispatchHandler(d *Dispatcher) http.HandlerFunc {
return func(w http.ResponseWriter, r *http.Request) {
limit := 20
if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 200 {
limit = n
}
}
sent, failed, err := d.DispatchBatch(r.Context(), limit)
if err != nil {
log.Printf("alerts dispatch error: %v", err)
http.Error(w, `{"error":"dispatch_error"}`, http.StatusInternalServerError)
return
}
w.Header().Set("Content-Type", "application/json")
_ = json.NewEncoder(w).Encode(map[string]any{
"sent":   sent,
"failed": failed,
})
}
}

func ListHandler(store Store) http.HandlerFunc {
return func(w http.ResponseWriter, r *http.Request) {
limit := 20
if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 200 {
limit = n
}
}
items, err := store.ListRecent(r.Context(), limit)
if err != nil {
log.Printf("alerts list error: %v", err)
http.Error(w, `{"error":"storage_error"}`, http.StatusInternalServerError)
return
}
w.Header().Set("Content-Type", "application/json")
_ = json.NewEncoder(w).Encode(map[string]any{"alerts": items})
}
}