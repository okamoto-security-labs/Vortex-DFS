export const CONTROL_POLICY = Object.freeze({
  id: "control-plane.codex-smoke",
  version: "0.1.0",
  operation: "ControlPlaneCodexSmoke",
  requiredScope: "control-plane:codex-smoke:audit",
});

const fields = ["actor", "approval_id", "commit_sha", "expires", "request_id", "tenant_id"];
const identifier = /^[a-f0-9]{32}$/;
const sha = /^[a-f0-9]{40}$/;
const principalField = /^[A-Za-z0-9:@._|+/-]{1,200}$/;
const valid = (value, pattern) => typeof value === "string" && pattern.test(value) && !value.endsWith("\n");

export async function approvalFingerprint(input) {
  const bytes = new TextEncoder().encode(JSON.stringify(fields.map(field => input[field])));
  return Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)),
    byte => byte.toString(16).padStart(2, "0")).join("");
}

export function checkControlPlaneApproval(input, principal, approvedCommit, now) {
  if (!input || typeof input !== "object" || Array.isArray(input) ||
      Object.keys(input).sort().join(",") !== fields.join(",") ||
      !valid(input.request_id, identifier) || !valid(input.approval_id, identifier) ||
      !valid(input.commit_sha, sha) || !valid(input.actor, principalField) ||
      !valid(input.tenant_id, principalField) || !Number.isSafeInteger(input.expires)) {
    return { permitted: false, status: 400, reason_code: "STRUCTURE_INVALID" };
  }
  if (principal?.verified !== true || !principal.scopes?.includes(CONTROL_POLICY.requiredScope) ||
      principal.tenant_id !== input.tenant_id) {
    return { permitted: false, status: 403, reason_code: "SCOPE_OR_TENANT_DENIED" };
  }
  if (input.commit_sha !== approvedCommit || input.expires <= now || input.expires > now + 3600) {
    return { permitted: false, status: 403, reason_code: "APPROVAL_CONTEXT_INCOMPLETE" };
  }
  return { permitted: true, status: 200, reason_code: "AUDIT_REQUIRED" };
}
