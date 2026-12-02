import test from "node:test";
import assert from "node:assert/strict";
import { evaluateAgentTool, POLICY } from "../../vortex-authorizer/src/logic.js";
import { vortexPermitsDecision } from "../src/logic.js";

const request = {
  operation: POLICY.operation,
  payload_size: 42,
  evidence: {
    approval_context_complete: true,
    behavior_consistent: true,
    payload_integrity: true,
    telemetry_fresh: true,
  },
};
const principal = { verified: true, scopes: [POLICY.requiredScope] };

test("Vortex policy permits a fully evidenced request only after audit", () => {
  const decision = evaluateAgentTool(request, principal);
  assert.equal(decision.outcome, "AUDIT");
  assert.equal(decision.reason_code, "AUDIT_REQUIRED");
  assert.equal(decision.permitted, true);
  assert.equal(vortexPermitsDecision({ ...decision, policy_id: POLICY.id, policy_version: POLICY.version }), true);
});

test("Vortex policy rejects missing execution scope", () => {
  const decision = evaluateAgentTool(request, { ...principal, scopes: [] });
  assert.equal(decision.outcome, "REJECT");
  assert.equal(decision.reason_code, "SCOPE_DENIED");
});

test("Vortex policy rejects failed payload, telemetry, behavior, and approval evidence", () => {
  for (const field of ["payload_integrity", "telemetry_fresh", "behavior_consistent", "approval_context_complete"]) {
    const decision = evaluateAgentTool({ ...request, evidence: { ...request.evidence, [field]: false } }, principal);
    assert.equal(decision.outcome, "REJECT", field);
  }
});

test("Vortex policy rejects malformed requests and unsupported operations", () => {
  assert.equal(evaluateAgentTool({ ...request, unexpected: true }, principal).reason_code, "STRUCTURE_INVALID");
  assert.equal(evaluateAgentTool({ ...request, operation: "ShellCommand" }, principal).reason_code, "UNSUPPORTED_OPERATION");
});

test("worker accepts only explicit policy-matched Vortex permits", () => {
  assert.equal(vortexPermitsDecision({ outcome: "AUDIT", reason_code: "AUDIT_REQUIRED", policy_id: POLICY.id, policy_version: POLICY.version }), true);
  assert.equal(vortexPermitsDecision({ outcome: "ALLOW", policy_id: POLICY.id, policy_version: POLICY.version }), true);
  assert.equal(vortexPermitsDecision({ outcome: "AUDIT", reason_code: "AUDIT_REQUIRED", policy_id: "other", policy_version: POLICY.version }), false);
  assert.equal(vortexPermitsDecision({ outcome: "AUDIT", reason_code: "OTHER", policy_id: POLICY.id, policy_version: POLICY.version }), false);
  assert.equal(vortexPermitsDecision({ outcome: "REJECT", policy_id: POLICY.id, policy_version: POLICY.version }), false);
});
