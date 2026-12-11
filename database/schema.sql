PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_domain TEXT NOT NULL,
    finding_type TEXT NOT NULL,
    source_module TEXT NOT NULL,
    summary TEXT NOT NULL,
    risk_level TEXT NOT NULL DEFAULT 'low',
    risk_score INTEGER NOT NULL DEFAULT 30,
    key TEXT,
    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (target_domain, key)
);

CREATE TABLE IF NOT EXISTS finding_details (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id INTEGER NOT NULL,
    key TEXT NOT NULL,
    value TEXT,
    FOREIGN KEY (finding_id) REFERENCES findings(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS subdomains (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_domain TEXT NOT NULL,
    subdomain TEXT NOT NULL,
    resolved_ips TEXT DEFAULT '',
    sources TEXT DEFAULT '',
    first_scan_id INTEGER,
    first_seen DATETIME DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (target_domain, subdomain)
);

CREATE TABLE IF NOT EXISTS archived_urls (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_domain TEXT NOT NULL,
    url TEXT NOT NULL,
    interesting INTEGER DEFAULT 0,
    first_scan_id INTEGER,
    first_seen DATETIME DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (target_domain, url)
);

CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_domain TEXT NOT NULL,
    scan_type TEXT NOT NULL,
    started_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS live_hosts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_domain TEXT NOT NULL,
    url TEXT NOT NULL,
    host TEXT,
    status_code INTEGER,
    title TEXT,
    tech TEXT,
    webserver TEXT,
    ips TEXT,
    screenshot TEXT,
    first_scan_id INTEGER,
    first_seen DATETIME DEFAULT CURRENT_TIMESTAMP,
    last_seen DATETIME DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (target_domain, url)
);
