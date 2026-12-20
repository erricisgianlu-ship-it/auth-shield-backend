package alerts

import (
"context"
"crypto/tls"
"errors"
"fmt"
"net"
"net/smtp"
"os"
"strconv"
"strings"
"time"
)

type SMTPConfig struct {
Host     string
Port     int
Username string
Password string
From     string
To       string
TLS      bool
Timeout  time.Duration
}

func SMTPConfigFromEnv() (SMTPConfig, error) {
host := strings.TrimSpace(os.Getenv("SMTP_HOST"))
from := strings.TrimSpace(os.Getenv("SMTP_FROM"))
to := strings.TrimSpace(os.Getenv("ALERT_EMAIL_TO"))
if host == "" || from == "" || to == "" {
return SMTPConfig{}, errors.New("missing SMTP_HOST, SMTP_FROM or ALERT_EMAIL_TO")
}

port := 587
if rawPort := strings.TrimSpace(os.Getenv("SMTP_PORT")); rawPort != "" {
p, err := strconv.Atoi(rawPort)
if err != nil || p <= 0 || p > 65535 {
return SMTPConfig{}, fmt.Errorf("invalid SMTP_PORT: %q", rawPort)
}
port = p
}

useTLS := strings.EqualFold(strings.TrimSpace(os.Getenv("SMTP_TLS")), "true") || port == 465

timeout := 10 * time.Second
if rawTimeout := strings.TrimSpace(os.Getenv("SMTP_TIMEOUT")); rawTimeout != "" {
if d, err := time.ParseDuration(rawTimeout); err == nil && d > 0 {
timeout = d
}
}

return SMTPConfig{
Host:     host,
Port:     port,
Username: os.Getenv("SMTP_USER"),
Password: os.Getenv("SMTP_PASS"),
From:     from,
To:       to,
TLS:      useTLS,
Timeout:  timeout,
}, nil
}

type SMTPSender struct {
cfg SMTPConfig
}

func NewSMTPSender(cfg SMTPConfig) *SMTPSender {
return &SMTPSender{cfg: cfg}
}

func (s *SMTPSender) Send(ctx context.Context, alert Alert) error {
addr := net.JoinHostPort(s.cfg.Host, strconv.Itoa(s.cfg.Port))
dialer := &net.Dialer{Timeout: s.cfg.Timeout}

conn, err := dialer.DialContext(ctx, "tcp", addr)
if err != nil {
return fmt.Errorf("smtp dial: %w", err)
}
defer func() { _ = conn.Close() }()

if deadline, ok := ctx.Deadline(); ok {
_ = conn.SetDeadline(deadline)
} else {
_ = conn.SetDeadline(time.Now().Add(s.cfg.Timeout))
}

client, err := smtp.NewClient(conn, s.cfg.Host)
if err != nil {
return fmt.Errorf("smtp client: %w", err)
}
defer func() { _ = client.Close() }()

if s.cfg.TLS {
if ok, _ := client.Extension("STARTTLS"); ok {
tlsCfg := &tls.Config{ServerName: s.cfg.Host, MinVersion: tls.VersionTLS12}
if err := client.StartTLS(tlsCfg); err != nil {
return fmt.Errorf("smtp starttls: %w", err)
}
}
}

if s.cfg.Username != "" {
auth := smtp.PlainAuth("", s.cfg.Username, s.cfg.Password, s.cfg.Host)
if err := client.Auth(auth); err != nil {
return fmt.Errorf("smtp auth: %w", err)
}
}

if err := client.Mail(s.cfg.From); err != nil {
return fmt.Errorf("smtp mail from: %w", err)
}
if err := client.Rcpt(s.cfg.To); err != nil {
return fmt.Errorf("smtp rcpt to: %w", err)
}

wc, err := client.Data()
if err != nil {
return fmt.Errorf("smtp data: %w", err)
}

// Payload minimale: mai token sensibili o dati del vault.
subject := fmt.Sprintf("[AuthShield %s] %s", strings.ToUpper(alert.Severity), alert.EventType)
msg := strings.Join([]string{
"From: " + s.cfg.From,
"To: " + s.cfg.To,
"Subject: " + subject,
"MIME-Version: 1.0",
"Content-Type: text/plain; charset=UTF-8",
"",
fmt.Sprintf("Alert ID: %s", alert.ID),
fmt.Sprintf("User ID: %s", alert.UserID),
fmt.Sprintf("Event: %s", alert.EventType),
fmt.Sprintf("Severity: %s", alert.Severity),
fmt.Sprintf("CreatedAt (UTC): %s", alert.CreatedAt.UTC().Format(time.RFC3339)),
fmt.Sprintf("Metadata: %s", alert.PayloadJSON),
}, "\r\n")

if _, err := wc.Write([]byte(msg)); err != nil {
_ = wc.Close()
return fmt.Errorf("smtp write: %w", err)
}
if err := wc.Close(); err != nil {
return fmt.Errorf("smtp close data: %w", err)
}
return client.Quit()
}

func SenderFromEnv() (Sender, string) {
if strings.EqualFold(strings.TrimSpace(os.Getenv("ALERT_SENDER")), "smtp") {
cfg, err := SMTPConfigFromEnv()
if err != nil {
return LogSender{}, "log (smtp config error: " + err.Error() + ")"
}
return NewSMTPSender(cfg), "smtp"
}
return LogSender{}, "log"
}