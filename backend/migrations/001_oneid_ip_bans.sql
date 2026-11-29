-- ONEID administrator-managed IP bans.
-- Apply this migration to the database configured by ONEID's DATABASE_URL.
CREATE TABLE IF NOT EXISTS oneid_ip_bans (
    ip_address INET PRIMARY KEY,
    reason TEXT,
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_oneid_ip_bans_expires_at
    ON oneid_ip_bans (expires_at);
