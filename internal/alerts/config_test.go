package alerts

import "testing"

func TestSMTPConfigFromEnv_ValidationAndFallback(t *testing.T) {
t.Setenv("ALERT_SENDER", "smtp")
t.Setenv("SMTP_HOST", "")
t.Setenv("SMTP_FROM", "")
t.Setenv("ALERT_EMAIL_TO", "")

if _, err := SMTPConfigFromEnv(); err == nil {
t.Fatal("expected error for missing SMTP env vars")
}

sender, mode := SenderFromEnv()
if mode == "smtp" {
t.Fatalf("expected fallback mode when config is invalid, got %s", mode)
}
if _, ok := sender.(LogSender); !ok {
t.Fatalf("expected LogSender fallback, got %T", sender)
}

t.Setenv("SMTP_HOST", "127.0.0.1")
t.Setenv("SMTP_PORT", "2525")
t.Setenv("SMTP_FROM", "noreply@authshield.local")
t.Setenv("ALERT_EMAIL_TO", "user@authshield.local")

cfg, err := SMTPConfigFromEnv()
if err != nil {
t.Fatalf("unexpected config error: %v", err)
}
if cfg.Port != 2525 {
t.Fatalf("expected port 2525, got %d", cfg.Port)
}

sender2, mode2 := SenderFromEnv()
if mode2 != "smtp" {
t.Fatalf("expected smtp mode, got %s", mode2)
}
if _, ok := sender2.(*SMTPSender); !ok {
t.Fatalf("expected *SMTPSender, got %T", sender2)
}
}