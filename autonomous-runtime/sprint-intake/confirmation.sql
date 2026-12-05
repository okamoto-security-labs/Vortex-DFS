CREATE TABLE IF NOT EXISTS sprint_test_confirmation (
  case_id TEXT PRIMARY KEY NOT NULL REFERENCES sprint_cases(id),
  state TEXT NOT NULL CHECK (state IN ('claimed','canceled','provider_accepted','needs_reconciliation')),
  claimed_at INTEGER NOT NULL,
  provider_id TEXT,
  finished_at INTEGER
) STRICT;
