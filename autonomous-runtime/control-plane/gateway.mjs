import { CONTROL_POLICY, approvalFingerprint } from "../vortex-authorizer/src/control-plane.js";
import { readBody } from "./mcp.mjs";
import { dispatchWithOutbox } from "./outbox.mjs";

const id = /^[a-f0-9]{32}$/;
const sha = /^[a-f0-9]{40}$/;
const scopeByTool = Object.freeze({
  services_get: "services:read", missions_get: "missions:read",
  codex_dispatch: "missions:dispatch", workers_get: "cloudflare:read",
  builds_diagnose: "builds:read", staging_validate: "staging:read", revenue_get: "revenue:read",
});
const executorStates = new Set(["queued", "running", "expired", "commit_denied",
  "executor_error", "interrupted", "codex_verified", "codex_failed", "codex_disabled"]);
const reply = (payload, status = 200) => Response.json(payload, { status, headers: { "Cache-Control": "no-store" } });
const now = () => Math.floor(Date.now() / 1000);
const canonical = value => JSON.stringify(value, Object.keys(value).sort());
const matches = (value, pattern) => typeof value === "string" && pattern.test(value) && !value.endsWith("\n");

async function signature(secret, timestamp, missionId, body) {
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey("raw", encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const mac = await crypto.subtle.sign("HMAC", key, encoder.encode(timestamp + "." + missionId + "." + canonical(body)));
  return "sha256=" + Array.from(new Uint8Array(mac), n => n.toString(16).padStart(2, "0")).join("");
}

export function privateGateway({ db, verifyIdentity, authorizeAndAudit, tenantId, readOperations = {}, clock = now }) {
  const dispatch = dispatchWithOutbox(db, clock);
  return async request => {
    const path = new URL(request.url).pathname;
    if (request.method !== "POST") return reply({ error: "method denied" }, 405);
    try {
      const actor = await verifyIdentity(request);
      if (!actor || typeof actor.subject !== "string" || !Array.isArray(actor.scopes)
          || typeof tenantId !== "string" || !tenantId || actor.tenant_id !== tenantId) {
        return reply({ error: "authentication required" }, 401);
      }
      const configured = Object.keys(readOperations).filter(name => Object.hasOwn(scopeByTool, name) && name !== "codex_dispatch");
      configured.push("missions_get", "codex_dispatch");
      if (path === "/authenticate") {
        return reply({ subject: actor.subject, scopes: actor.scopes.filter(
          scope => configured.some(name => scopeByTool[name] === scope)) });
      }
      if (path !== "/authorize" && path !== "/call") return reply({ error: "operation denied" }, 404);
      const { name, args } = await readBody(request);
      if (!configured.includes(name) || !actor.scopes.includes(scopeByTool[name]) ||
          !args || typeof args !== "object" || Array.isArray(args)) {
        return reply({ error: "scope denied" }, 403);
      }
      let grant;
      if (name === "codex_dispatch") {
        const { approval_id, commit, request_id } = args;
        if (Object.keys(args).length !== 3 || !matches(approval_id, id) ||
            !matches(commit, sha) || !matches(request_id, id)) return reply({ error: "invalid dispatch" }, 400);
        grant = await db.prepare(`SELECT id, expires FROM control_plane_approval
          WHERE id=? AND actor=? AND commit_sha=? AND expires>?`)
          .bind(approval_id, actor.subject, commit, clock()).first();
        if (!grant) return reply({ error: "approval denied" }, 403);
      }
      let mission;
      if (name === "missions_get") {
        if (Object.keys(args).length !== 1 || !matches(args.mission_id, id)) return reply({ error: "invalid mission" }, 400);
        mission = await db.prepare(`SELECT status FROM control_plane_dispatch d
          LEFT JOIN control_plane_receipt r ON d.request_id=r.request_id
          WHERE d.request_id=? AND d.actor=?`).bind(args.mission_id, actor.subject).first();
        if (!mission) return reply({ error: "mission unavailable" }, 404);
      }
      // The authorizer must confirm a durable audit bound to the exact
      // subject, action and arguments. Recheck on the execution boundary.
      if (await authorizeAndAudit(actor, name, args, grant) !== true) return reply({ error: "authorization denied" }, 403);
      if (path === "/authorize") return reply({ audited: true });
      if (name === "codex_dispatch") return reply(await dispatch(actor, args));
      if (name === "missions_get") return reply({ status: mission.status ?? "queued" });
      return reply(await readOperations[name](actor, args));
    } catch {
      return reply({ error: "private gateway unavailable" }, 503);
    }
  };
}

// This route belongs to the existing Runtime, separate from MCP identity.
// verifyExecutor must authenticate the host using a dedicated identity.
export function executorDelivery({ db, verifyExecutor, signingKey, approvedCommit, clock = now }) {
  return async request => {
    if (request.method !== "POST" || !await verifyExecutor(request)) return reply({ error: "executor denied" }, 401);
    if (typeof signingKey !== "string" || signingKey.length < 32 || !matches(approvedCommit, sha)) {
      return reply({ error: "delivery unavailable" }, 503);
    }
    const path = new URL(request.url).pathname;
    const timestamp = clock();
    if (path === "/pull" || path === "/control-plane/executor/pull") {
      const row = await db.prepare(`SELECT d.request_id, d.commit_sha, d.expires
        FROM control_plane_dispatch d LEFT JOIN control_plane_receipt r ON d.request_id=r.request_id
        WHERE d.commit_sha=? AND d.expires>? AND r.request_id IS NULL
        ORDER BY d.expires, d.request_id LIMIT 1`).bind(approvedCommit, timestamp).first();
      if (!row) return new Response(null, { status: 204 });
      const mission = { commit_sha: row.commit_sha, role: "codex_smoke", expires: row.expires };
      // Approval provisioning caps grant duration at one hour. Fail closed
      // on malformed approvals rather than issuing an invalid envelope.
      if (mission.expires > timestamp + 3600) return reply({ error: "invalid approval lifetime" }, 503);
      return reply({ id: row.request_id, timestamp, mission,
        signature: await signature(signingKey, timestamp, row.request_id, mission) });
    }
    if (path === "/receipt" || path === "/control-plane/executor/receipt") {
      let receiptBody;
      try { receiptBody = await readBody(request); } catch { return reply({ error: "invalid receipt" }, 400); }
      const { mission_id, status } = receiptBody ?? {};
      if (!matches(mission_id, id) || !executorStates.has(status) ||
          Object.keys(receiptBody).length !== 2) return reply({ error: "invalid receipt" }, 400);
      const row = await db.prepare(`INSERT INTO control_plane_receipt (request_id,status,updated_at)
        SELECT request_id,?,? FROM control_plane_dispatch WHERE request_id=? AND commit_sha=?
        ON CONFLICT(request_id) DO UPDATE SET status=excluded.status,updated_at=excluded.updated_at
        WHERE control_plane_receipt.status IN ('queued','running')
        AND (control_plane_receipt.status != 'running' OR excluded.status != 'queued')
        RETURNING request_id`).bind(status, timestamp, mission_id, approvedCommit).first();
      if (row) return reply({ accepted: true });
      const receipt = await db.prepare(`SELECT r.status FROM control_plane_receipt r
        JOIN control_plane_dispatch d ON d.request_id=r.request_id
        WHERE d.request_id=? AND d.commit_sha=?`).bind(mission_id, approvedCommit).first();
      return receipt?.status === status ? reply({ accepted: true }) : reply({ error: "receipt unavailable" }, 409);
    }
    return reply({ error: "route denied" }, 404);
  };
}

// Dedicated Vortex authorizer binding. Dispatch requires the policy-specific
// audit response for the same bounded approval, rather than a generic ALLOW.
export function vortexDispatchAudit({ binding, apiKey }) {
  return async (actor, name, args, grant) => {
    if (name !== "codex_dispatch" || !grant || !binding ||
        typeof apiKey !== "string" || apiKey.length < 32) return false;
    const approval = { actor: actor.subject, tenant_id: actor.tenant_id, approval_id: grant.id,
      commit_sha: args.commit, expires: grant.expires, request_id: args.request_id };
    const expected = await approvalFingerprint(approval);
    const response = await binding.fetch(new Request("https://vortex-authorizer.internal/v1/control-plane/codex-smoke", {
      method: "POST", headers: { Authorization: "Bearer " + apiKey, "Content-Type": "application/json" },
      body: JSON.stringify(approval),
    }));
    if (!response.ok) return false;
    const decision = await response.json();
    return decision.outcome === "AUDIT" && decision.reason_code === "AUDIT_REQUIRED" &&
      decision.policy_id === CONTROL_POLICY.id && decision.policy_version === CONTROL_POLICY.version &&
      decision.approval_sha256 === expected && typeof decision.trace_id === "string" && decision.trace_id.length > 0;
  };
}
