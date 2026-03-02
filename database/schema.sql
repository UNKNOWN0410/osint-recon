-- ============================================
-- OSINT Reconnaissance Tool - Database Schema
-- ============================================

-- Table 1: findings
-- This is the "master list" of everything we discover
-- Each row = one thing found (a PDF, subdomain, exposed file, etc.)

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    -- ^ Unique ID for each finding (1, 2, 3, 4...)
    -- AUTOINCREMENT means SQLite handles this automatically
    
    target_domain TEXT NOT NULL,
    -- ^ The domain we're scanning (e.g., "example.com")
    -- NOT NULL means this field is required
    
    finding_type TEXT NOT NULL,
    -- ^ Type of discovery: "google_dork", "subdomain", "exposed_file", etc.
    
    source_module TEXT NOT NULL,
    -- ^ Which module found this: "core.google_dorks", "core.subdomain_enum"
    -- Helps with debugging and knowing where data came from
    
    timestamp TEXT DEFAULT CURRENT_TIMESTAMP,
    -- ^ When we discovered this (auto-filled with current time)
    
    risk_level TEXT DEFAULT 'unknown',
    -- ^ For Phase 2: "low", "medium", "high", "critical"
    -- Default is 'unknown' until our risk scorer analyzes it
    
    summary TEXT
    -- ^ Human-readable description (e.g., "Found exposed PDF document")
);


-- Table 2: finding_details
-- This stores the specific information about each finding
-- Multiple rows can belong to one finding (linked by finding_id)

CREATE TABLE IF NOT EXISTS finding_details (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    -- ^ Unique ID for this detail row
    
    finding_id INTEGER NOT NULL,
    -- ^ Which finding does this detail belong to?
    -- Links back to findings.id (this is the connection!)
    
    key TEXT NOT NULL,
    -- ^ What type of detail is this? Examples:
    --   "url", "file_type", "subdomain_name", "ip_address", "status"
    
    value TEXT NOT NULL,
    -- ^ The actual data:
    --   "example.com/secret.pdf", "pdf", "api.example.com", "192.168.1.1"
    
    FOREIGN KEY (finding_id) REFERENCES findings(id) ON DELETE CASCADE
    -- ^ This enforces the relationship:
    --   - finding_id MUST exist in findings table
    --   - If we delete a finding, all its details are deleted too (CASCADE)
);


-- Indexes for faster queries
-- Think of these like bookmarks in a book - makes searching faster

CREATE INDEX IF NOT EXISTS idx_findings_domain 
    ON findings(target_domain);
-- ^ Makes "show all findings for example.com" super fast

CREATE INDEX IF NOT EXISTS idx_findings_type 
    ON findings(finding_type);
-- ^ Makes "show all google_dork findings" super fast

CREATE INDEX IF NOT EXISTS idx_details_finding_id 
    ON finding_details(finding_id);
-- ^ Makes "show all details for finding #5" super fast

CREATE INDEX IF NOT EXISTS idx_details_key 
    ON finding_details(key);
-- ^ Makes "find all findings with an IP address" super fast
