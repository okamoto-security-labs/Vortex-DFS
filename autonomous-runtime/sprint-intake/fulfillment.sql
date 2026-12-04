CREATE TABLE IF NOT EXISTS sprint_cases (
 id TEXT PRIMARY KEY, buyer_hash TEXT NOT NULL UNIQUE, scope TEXT NOT NULL,
 state TEXT NOT NULL CHECK (state IN ('approved','checkout_bound','paid','intake_received','report_ready','delivered','held')),
 checkout_id TEXT UNIQUE, payment_event TEXT UNIQUE, intake TEXT,
 report TEXT, report_digest TEXT, delivered_at INTEGER, buyer_expires INTEGER NOT NULL
) STRICT;
