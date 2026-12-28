CREATE TABLE site_checks (
  id INTEGER PRIMARY KEY,
  website_id INTEGER NOT NULL REFERENCES websites(id) ON DELETE CASCADE,
  checked_at INTEGER NOT NULL DEFAULT (unixepoch()),
  is_up INTEGER NOT NULL,
  status_code INTEGER,
  response_ms INTEGER
);
CREATE INDEX idx_checks_site_time ON site_checks (website_id, checked_at);

CREATE TABLE server_stats (
  id INTEGER PRIMARY KEY,
  sampled_at INTEGER NOT NULL DEFAULT (unixepoch()),
  cpu_percent REAL NOT NULL,
  ram_used INTEGER NOT NULL,
  ram_total INTEGER NOT NULL,
  disk_used INTEGER NOT NULL,
  disk_total INTEGER NOT NULL,
  uptime_seconds INTEGER NOT NULL
);
CREATE INDEX idx_stats_time ON server_stats (sampled_at);
