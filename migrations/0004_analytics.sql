CREATE TABLE views (id INTEGER PRIMARY KEY, website_id INTEGER NOT NULL REFERENCES websites(id) ON DELETE CASCADE,
 at INTEGER NOT NULL DEFAULT (unixepoch()), path TEXT NOT NULL, referrer TEXT, country TEXT, device TEXT, visitor TEXT NOT NULL);
CREATE INDEX idx_views ON views(website_id, at);
CREATE TABLE salts (day INTEGER PRIMARY KEY, salt BLOB NOT NULL DEFAULT (randomblob(32)));
