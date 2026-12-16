-- PAKSAP PostgreSQL pairing storage
-- Applied automatically by PostgresPairingStorage; retained as a versioned schema reference.
CREATE TABLE IF NOT EXISTS paksap_records (
  kind text NOT NULL,
  owner_id text NOT NULL DEFAULT '',
  record_id text NOT NULL,
  payload jsonb NOT NULL,
  updated_at bigint NOT NULL,
  PRIMARY KEY (kind, owner_id, record_id)
);
CREATE INDEX IF NOT EXISTS paksap_records_owner_kind ON paksap_records(kind, owner_id);
CREATE INDEX IF NOT EXISTS paksap_sessions_device ON paksap_records(owner_id, kind);
CREATE TABLE IF NOT EXISTS paksap_rate_limits (
  bucket_hash text PRIMARY KEY,
  hits bigint[] NOT NULL,
  updated_at bigint NOT NULL
);
