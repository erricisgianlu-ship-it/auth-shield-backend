CREATE TABLE IF NOT EXISTS users (
  id UUID PRIMARY KEY,
  email_hash TEXT NOT NULL UNIQUE,
  status TEXT NOT NULL DEFAULT 'active',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS devices (
  id TEXT PRIMARY KEY,
  user_id UUID REFERENCES users(id),
  public_key_pem TEXT NOT NULL DEFAULT '',
  attestation_provider TEXT NOT NULL DEFAULT 'pending',
  status TEXT NOT NULL DEFAULT 'active', -- active | revoked
  revoked_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS recovery_requests (
  id UUID PRIMARY KEY,
  user_id UUID NOT NULL REFERENCES users(id),
  candidate_device_id TEXT NOT NULL REFERENCES devices(id),
  unlock_at TIMESTAMPTZ NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending', -- pending | cancelled | completed
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS alerts (
  id TEXT PRIMARY KEY,
  user_id UUID NOT NULL REFERENCES users(id),
  service TEXT NOT NULL,
  event_type TEXT NOT NULL,
  risk_level TEXT NOT NULL,
  email_sha256 TEXT NOT NULL,
  source_verified BOOLEAN NOT NULL DEFAULT FALSE,
  status TEXT NOT NULL DEFAULT 'pending', -- pending | confirmed_me | incident_open | resolved
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
