CREATE TABLE IF NOT EXISTS vortex_authorization_audit (
  event_id TEXT PRIMARY KEY,
  request_id TEXT NOT NULL,
  trace_id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  principal_id TEXT NOT NULL,
  operation TEXT NOT NULL,
  outcome TEXT NOT NULL,
  reason_code TEXT NOT NULL,
  policy_id TEXT NOT NULL,
  policy_version TEXT NOT NULL,
  payload_size INTEGER NOT NULL CHECK (payload_size >= 0),
  payload_integrity INTEGER NOT NULL CHECK (payload_integrity IN (0, 1)),
  telemetry_fresh INTEGER NOT NULL CHECK (telemetry_fresh IN (0, 1)),
  behavior_consistent INTEGER NOT NULL CHECK (behavior_consistent IN (0, 1)),
  approval_context_complete INTEGER NOT NULL CHECK (approval_context_complete IN (0, 1)),
  decided_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_vortex_auth_trace_tenant
  ON vortex_authorization_audit(tenant_id, trace_id, decided_at_ms DESC);

CREATE INDEX IF NOT EXISTS idx_vortex_auth_decided_at
  ON vortex_authorization_audit(decided_at_ms DESC);
