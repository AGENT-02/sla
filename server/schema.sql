CREATE TABLE IF NOT EXISTS licenses (
  license_key TEXT PRIMARY KEY,
  device_id TEXT,
  note TEXT DEFAULT '',
  duration_days INTEGER DEFAULT 0, -- 0 = lifetime, >0 = days starting from first activation
  expires_at INTEGER DEFAULT 0,    -- Unix epoch seconds; 0 = lifetime or not yet activated
  revoked INTEGER DEFAULT 0,       -- 0 = active, 1 = revoked
  created_at INTEGER NOT NULL,
  activated_at INTEGER DEFAULT 0,
  last_check_at INTEGER DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_licenses_device ON licenses(device_id);
CREATE INDEX IF NOT EXISTS idx_licenses_revoked ON licenses(revoked);
