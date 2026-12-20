package alerts

import (
"context"
"log"
"time"
)

func (d *Dispatcher) StartWorker(ctx context.Context, interval time.Duration, batchSize int) {
if d == nil || d.store == nil {
return
}
if interval <= 0 {
interval = 10 * time.Second
}
if batchSize <= 0 {
batchSize = 20
}

go func() {
ticker := time.NewTicker(interval)
defer ticker.Stop()

for {
select {
case <-ctx.Done():
return
case <-ticker.C:
sent, failed, err := d.DispatchBatch(ctx, batchSize)
if err != nil {
log.Printf("alerts worker error: %v", err)
continue
}
if sent > 0 || failed > 0 {
log.Printf("alerts worker batch: sent=%d failed=%d", sent, failed)
}
}
}
}()
}