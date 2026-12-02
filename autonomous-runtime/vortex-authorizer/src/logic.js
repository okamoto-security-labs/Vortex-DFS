export const POLICY = Object.freeze({
  id: "runtime.agent_tool_execution",
  version: "0.1.0",
  operation: "AgentToolExecution",
  requiredScope: "agent:tool:execute",
});

const EVIDENCE_FIELDS = [
  "approval_context_complete",
  "behavior_consistent",
  "payload_integrity",
  "telemetry_fresh",
];

function reject(reason_code, status = 422) {
  return { outcome: "REJECT", reason_code, status, permitted: false };
}

export function validRequestShape(input) {
  if (!input || typeof input !== "object" || Array.isArray(input)) return false;
  if (Object.keys(input).sort().join(",") !== "evidence,operation,payload_size") return false;
  if (typeof input.operation !== "string" || !Number.isSafeInteger(input.payload_size) || input.payload_size < 0) return false;
  if (!input.evidence || typeof input.evidence !== "object" || Array.isArray(input.evidence)) return false;
  if (Object.keys(input.evidence).sort().join(",") !== EVIDENCE_FIELDS.join(",")) return false;
  return EVIDENCE_FIELDS.every(field => typeof input.evidence[field] === "boolean");
}

export function evaluateAgentTool(input, principal) {
  if (!validRequestShape(input)) return reject("STRUCTURE_INVALID");
  if (input.operation !== POLICY.operation) return reject("UNSUPPORTED_OPERATION", 400);
  if (!principal) return reject("IDENTITY_MISSING", 401);
  if (principal.verified !== true) return reject("IDENTITY_INVALID", 401);
  if (!Array.isArray(principal.scopes) || !principal.scopes.includes(POLICY.requiredScope)) {
    return reject("SCOPE_DENIED", 403);
  }
  if (input.evidence.payload_integrity !== true) return reject("PAYLOAD_INTEGRITY_FAILED");
  if (input.evidence.telemetry_fresh !== true || input.evidence.behavior_consistent !== true) {
    return reject("SECURITY_CONTEXT_UNAVAILABLE");
  }
  if (input.evidence.approval_context_complete !== true) return reject("APPROVAL_CONTEXT_INCOMPLETE");

  // The upstream Rust policy requires an audit event for every permitted
  // AgentToolExecution. Its contract outcome is AUDIT_REQUIRED / AUDIT.
  return {
    outcome: "AUDIT",
    reason_code: "AUDIT_REQUIRED",
    status: 200,
    permitted: true,
  };
}
