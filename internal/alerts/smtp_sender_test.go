package alerts

import (
"bufio"
"context"
"net"
"strings"
"testing"
"time"
)

func TestSMTPSender_DeliversMessage(t *testing.T) {
ln, err := net.Listen("tcp", "127.0.0.1:0")
if err != nil {
t.Fatalf("listen: %v", err)
}
defer func() { _ = ln.Close() }()

received := make(chan string, 1)
go func() {
conn, err := ln.Accept()
if err != nil {
return
}
defer func() { _ = conn.Close() }()

w := bufio.NewWriter(conn)
r := bufio.NewReader(conn)
_, _ = w.WriteString("220 localhost ESMTP ready\r\n")
_ = w.Flush()

var body strings.Builder
inData := false
for {
line, err := r.ReadString('\n')
if err != nil {
break
}
trim := strings.TrimRight(line, "\r\n")
if inData {
if trim == "." {
_, _ = w.WriteString("250 OK queued\r\n")
_ = w.Flush()
received <- body.String()
inData = false
continue
}
body.WriteString(line)
continue
}
switch {
case strings.HasPrefix(trim, "EHLO"), strings.HasPrefix(trim, "HELO"):
_, _ = w.WriteString("250 OK\r\n")
case strings.HasPrefix(trim, "MAIL FROM:"), strings.HasPrefix(trim, "RCPT TO:"):
_, _ = w.WriteString("250 OK\r\n")
case trim == "DATA":
_, _ = w.WriteString("354 End data\r\n")
inData = true
case trim == "QUIT":
_, _ = w.WriteString("221 Bye\r\n")
_ = w.Flush()
return
default:
_, _ = w.WriteString("250 OK\r\n")
}
_ = w.Flush()
}
}()

host, portStr, err := net.SplitHostPort(ln.Addr().String())
if err != nil {
t.Fatalf("split host port: %v", err)
}
port := 0
for _, ch := range portStr {
port = port*10 + int(ch-'0')
}

sender := NewSMTPSender(SMTPConfig{
Host:    host,
Port:    port,
From:    "noreply@authshield.local",
To:      "user@example.local",
TLS:     false,
Timeout: 3 * time.Second,
})

ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
defer cancel()

err = sender.Send(ctx, Alert{
ID:          "alr-test-1",
UserID:      "u-1",
EventType:   "recovery_requested",
Severity:    "warning",
PayloadJSON: `{"lock_seconds":30}`,
CreatedAt:   time.Now().UTC(),
})
if err != nil {
t.Fatalf("Send failed: %v", err)
}

select {
case msg := <-received:
if !strings.Contains(msg, "Alert ID: alr-test-1") {
t.Fatalf("unexpected message body: %s", msg)
}
case <-time.After(3 * time.Second):
t.Fatal("timed out waiting for SMTP message")
}
}