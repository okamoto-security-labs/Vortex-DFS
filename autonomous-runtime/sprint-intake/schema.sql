CREATE TABLE IF NOT EXISTS sprint_orders (
  checkout_id TEXT PRIMARY KEY,
  first_event_id TEXT NOT NULL UNIQUE,
  amount_minor INTEGER NOT NULL CHECK (amount_minor = 49900),
  currency TEXT NOT NULL CHECK (currency = 'usd'),
  received_at INTEGER NOT NULL,
  state TEXT NOT NULL DEFAULT 'pending_intake' CHECK (state = 'pending_intake')
) STRICT;
