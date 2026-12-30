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

CREATE TABLE IF NOT EXISTS banned_devices (
  device_id TEXT PRIMARY KEY,
  reason TEXT DEFAULT '',
  license_key TEXT DEFAULT '',
  binary_hash TEXT DEFAULT '',
  arch TEXT DEFAULT '',
  banned_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS app_config (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  min_build INTEGER DEFAULT 1,
  latest_version TEXT DEFAULT '1.0.0',
  update_message TEXT DEFAULT 'يتوفر تحديث إجباري جديد. يرجى تحديث التطبيق للمتابعة.',
  store_url TEXT DEFAULT 'https://toopa1.com',
  allowed_hash_arm64 TEXT DEFAULT '',
  allowed_hash_arm64e TEXT DEFAULT '',
  updated_at INTEGER DEFAULT 0
);

INSERT OR IGNORE INTO app_config (id, min_build, latest_version, store_url, updated_at)
VALUES (1, 1, '1.0.0', 'https://toopa1.com', 0);
