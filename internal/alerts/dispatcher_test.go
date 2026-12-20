package alerts

import (
"context"
"errors"
"sync"
"testing"
"time"
)

type memAlertStore struct {
mu     sync.Mutex
alerts []Alert
}

func (m *memAlertStore) Enqueue(_ context.Context, userID, eventType, severity string, payload any) (Alert, error) {
m.mu.Lock()
defer m.mu.Unlock()
a := Alert{
ID:          "alr-mem",
UserID:      userID,
EventType:   eventType,
Severity:    severity,
PayloadJSON: MarshalPayload(payload),
NextRetryAt: time.Now().UTC().Add(-time.Second),
CreatedAt:   time.Now().UTC(),
}
m.alerts = append(m.alerts, a)
return a, nil
}

func (m *memAlertStore) ClaimPending(_ context.Context, limit int, now time.Time) ([]Alert, error) {
m.mu.Lock()
defer m.mu.Unlock()
var out []Alert
for i := range m.alerts {
if m.alerts[i].SentAt == nil && !m.alerts[i].NextRetryAt.After(now) {
out = append(out, m.alerts[i])
if len(out) == limit {
break
}
}
}
return out, nil
}

func (m *memAlertStore) MarkSent(_ context.Context, id string, sentAt time.Time) error {
m.mu.Lock()
defer m.mu.Unlock()
for i := range m.alerts {
if m.alerts[i].ID == id {
t := sentAt
m.alerts[i].SentAt = &t
m.alerts[i].LastError = ""
}
}
return nil
}

func (m *memAlertStore) MarkFailed(_ context.Context, id string, errMsg string, nextRetryAt time.Time) error {
m.mu.Lock()
defer m.mu.Unlock()
for i := range m.alerts {
if m.alerts[i].ID == id {
m.alerts[i].Attempts++
m.alerts[i].LastError = errMsg
m.alerts[i].NextRetryAt = nextRetryAt
}
}
return nil
}

func (m *memAlertStore) ListRecent(_ context.Context, limit int) ([]Alert, error) {
m.mu.Lock()
defer m.mu.Unlock()
if len(m.alerts) <= limit {
return append([]Alert(nil), m.alerts...), nil
}
return append([]Alert(nil), m.alerts[:limit]...), nil
}

type flakySender struct {
failRemaining int
}

func (f *flakySender) Send(_ context.Context, _ Alert) error {
if f.failRemaining > 0 {
f.failRemaining--
return errors.New("temporary smtp failure")
}
return nil
}

func TestDispatcher_RetryThenDeliverAndWorkerStop(t *testing.T) {
ctx, cancel := context.WithCancel(context.Background())
defer cancel()

store := &memAlertStore{}
if _, err := store.Enqueue(ctx, "u-1", "recovery_requested", "warning", map[string]any{"lock": 30}); err != nil {
t.Fatalf("enqueue: %v", err)
}

sender := &flakySender{failRemaining: 1}
d := NewDispatcher(store, sender, 10*time.Millisecond)

sent, failed, err := d.DispatchBatch(ctx, 10)
if err != nil || sent != 0 || failed != 1 {
t.Fatalf("expected (0,1,nil), got (%d,%d,%v)", sent, failed, err)
}

// Azzera next_retry_at per il test deterministico del retry
store.mu.Lock()
store.alerts[0].NextRetryAt = time.Now().UTC().Add(-time.Second)
store.mu.Unlock()

sent, failed, err = d.DispatchBatch(ctx, 10)
if err != nil || sent != 1 || failed != 0 {
t.Fatalf("expected (1,0,nil), got (%d,%d,%v)", sent, failed, err)
}

d.StartWorker(ctx, 20*time.Millisecond, 5)
time.Sleep(50 * time.Millisecond)
cancel()
}