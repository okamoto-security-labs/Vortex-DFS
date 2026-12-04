CREATE TABLE IF NOT EXISTS sprint_payment_map (
  checkout_id TEXT NOT NULL PRIMARY KEY,
  sandbox_account_id TEXT NOT NULL,
  payment_intent_id TEXT NOT NULL,
  case_id TEXT NOT NULL UNIQUE REFERENCES sprint_cases(id),
  UNIQUE(sandbox_account_id, payment_intent_id)
) STRICT;
CREATE TABLE IF NOT EXISTS sprint_refund_ledger (
  sandbox_account_id TEXT NOT NULL,
  event_id TEXT NOT NULL,
  payment_intent_id TEXT NOT NULL,
  charge_id TEXT NOT NULL,
  refund_amount INTEGER NOT NULL CHECK(refund_amount BETWEEN 1 AND 49900),
  recorded_at INTEGER NOT NULL,
  PRIMARY KEY(sandbox_account_id, event_id)
) STRICT;
CREATE INDEX IF NOT EXISTS sprint_refunds_by_intent ON sprint_refund_ledger(sandbox_account_id, payment_intent_id);
CREATE VIEW IF NOT EXISTS sprint_refund_open_checkouts AS
SELECT m.checkout_id FROM sprint_payment_map AS m
JOIN sprint_cases AS c ON c.id = m.case_id AND c.checkout_id = m.checkout_id
WHERE NOT EXISTS (SELECT 1 FROM sprint_refund_ledger AS r WHERE r.sandbox_account_id=m.sandbox_account_id AND r.payment_intent_id=m.payment_intent_id);
