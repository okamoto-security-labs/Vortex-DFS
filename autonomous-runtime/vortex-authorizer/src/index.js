import { evaluateAgentTool, POLICY, validRequestShape } from "./logic.js";

import { CONTROL_POLICY, approvalFingerprint, checkControlPlaneApproval } from "./control-plane.js";

const encoder = new TextEncoder();
const MAX_BODY_BYTES = 4_000;
const MAX_CLIENTS_JSON_BYTES = 5_000;

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
    },
  });
}

function constantTimeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

function configuredClients(raw) {
  if (typeof raw !== "string" || encoder.encode(raw).length > MAX_CLIENTS_JSON_BYTES) return null;
  let clients;
  try { clients = JSON.parse(raw); } catch { return null; }
  if (!Array.isArray(clients) || clients.length < 1 || clients.length > 50) return null;
  const valid = clients.every(client =>
    client && typeof client === "object" && !Array.isArray(client) &&
    typeof client.api_key === "string" && client.api_key.length >= 32 && client.api_key.length <= 512 &&
    typeof client.principal_id === "string" && client.principal_id.trim().length > 0 && client.principal_id.length <= 200 &&
    typeof client.tenant_id === "string" && client.tenant_id.trim().length > 0 && client.tenant_id.length <= 200 &&
    Array.isArray(client.scopes) && client.scopes.length <= 50 &&
    client.scopes.every(scope => typeof scope === "string" && scope.trim().length > 0 && scope.length <= 200)
  );
  return valid ? clients : null;
}

function authenticate(request, env) {
  const clients = configuredClients(env.VORTEX_API_CLIENTS_JSON);
  if (!clients) return { error: json({ error: "authorization service is not configured" }, 503) };
  const header = request.headers.get("authorization") || "";
  if (!header.startsWith("Bearer ") || !header.slice(7)) return { error: json({ error: "authentication required" }, 401) };
  const candidate = header.slice(7);
  let matched = null;
  for (const client of clients) {
    if (constantTimeEqual(candidate, client.api_key)) matched = client;
  }
  if (!matched) return { error: json({ error: "authentication required" }, 401) };
  return { principal: {
    principal_id: matched.principal_id,
    tenant_id: matched.tenant_id,
    scopes: matched.scopes,
    verified: true,
  }};
}

async function readBody(request) {
  const declared = Number(request.headers.get("content-length") || 0);
  if (declared > MAX_BODY_BYTES) return { error: json({ error: "request too large" }, 413) };
  let raw;
  try { raw = await request.text(); } catch { return { error: json({ error: "invalid request" }, 400) }; }
  if (encoder.encode(raw).length > MAX_BODY_BYTES) return { error: json({ error: "request too large" }, 413) };
  try { return { value: JSON.parse(raw) }; } catch { return { error: json({ error: "invalid request" }, 400) }; }
}

async function persistDecision(db, record, policy = POLICY) {
  await db.prepare(`INSERT INTO vortex_authorization_audit
    (event_id,request_id,trace_id,tenant_id,principal_id,operation,outcome,reason_code,policy_id,policy_version,
     payload_size,payload_integrity,telemetry_fresh,behavior_consistent,approval_context_complete,decided_at_ms)
    VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
    .bind(
      record.event_id, record.request_id, record.trace_id, record.tenant_id, record.principal_id,
      record.operation, record.outcome, record.reason_code, policy.id, policy.version,
      record.payload_size, Number(record.payload_integrity), Number(record.telemetry_fresh),
      Number(record.behavior_consistent), Number(record.approval_context_complete), record.decided_at_ms,
    ).run();
}

async function auditControlPlane(request, env, principal) {
  const parsed = await readBody(request);
  if (parsed.error) return parsed.error;
  const input = parsed.value;
  const decision = checkControlPlaneApproval(input, principal, env.CONTROL_PLANE_APPROVED_COMMIT,
    Math.floor(Date.now() / 1000));
  if (decision.status === 400) return json({ error: "invalid approval context" }, 400);
  const digest = await approvalFingerprint(input);
  const traceId = crypto.randomUUID();
  try {
    await persistDecision(env.DB, {
      event_id: crypto.randomUUID(), request_id: digest, trace_id: traceId,
      tenant_id: principal.tenant_id, principal_id: principal.principal_id,
      operation: CONTROL_POLICY.operation, outcome: decision.permitted ? "AUDIT" : "REJECT",
      reason_code: decision.reason_code, payload_size: encoder.encode(JSON.stringify(input)).length,
      payload_integrity: true, telemetry_fresh: input.expires > Math.floor(Date.now() / 1000),
      behavior_consistent: true, approval_context_complete: decision.permitted, decided_at_ms: Date.now(),
    }, CONTROL_POLICY);
  } catch {
    return json({ error: "runtime audit persistence unavailable" }, 503);
  }
  return json({
    outcome: decision.permitted ? "AUDIT" : "REJECT", reason_code: decision.reason_code,
    policy_id: CONTROL_POLICY.id, policy_version: CONTROL_POLICY.version, trace_id: traceId,
    approval_sha256: digest,
  }, decision.status);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === "GET" && url.pathname === "/health") {
      try {
        await env.DB.prepare("SELECT 1").first();
        return json({ status: "ok", service: "vortex-runtime-authorizer", policy_id: POLICY.id, policy_version: POLICY.version });
      } catch {
        return json({ status: "unavailable", service: "vortex-runtime-authorizer" }, 503);
      }
    }

    const control = url.pathname === "/v1/control-plane/codex-smoke";
    if (request.method !== "POST" || (!control && url.pathname !== "/v1/evaluate")) {
      return json({ error: "not found" }, 404);
    }

    const auth = authenticate(request, env);
    if (auth.error) return auth.error;
    if (control) return auditControlPlane(request, env, auth.principal);
    const parsed = await readBody(request);
    if (parsed.error) return parsed.error;
    const input = parsed.value;
    if (!validRequestShape(input)) return json({ error: "invalid request" }, 400);

    const decision = evaluateAgentTool(input, auth.principal);
    if (decision.reason_code === "UNSUPPORTED_OPERATION") {
      return json({ error: "unsupported operation" }, 400);
    }

    const requestId = crypto.randomUUID();
    const traceId = crypto.randomUUID();
    const decidedAtMs = Date.now();
    try {
      await persistDecision(env.DB, {
        event_id: crypto.randomUUID(),
        request_id: requestId,
        trace_id: traceId,
        tenant_id: auth.principal.tenant_id,
        principal_id: auth.principal.principal_id,
        operation: input.operation,
        outcome: decision.outcome,
        reason_code: decision.reason_code,
        payload_size: input.payload_size,
        payload_integrity: input.evidence.payload_integrity,
        telemetry_fresh: input.evidence.telemetry_fresh,
        behavior_consistent: input.evidence.behavior_consistent,
        approval_context_complete: input.evidence.approval_context_complete,
        decided_at_ms: decidedAtMs,
      });
    } catch {
      return json({ error: "runtime audit persistence unavailable" }, 503);
    }

    const response = {
      outcome: decision.outcome,
      reason_code: decision.reason_code,
      policy_id: POLICY.id,
      policy_version: POLICY.version,
      trace_id: traceId,
    };
    return json(response, decision.status);
  },
};
