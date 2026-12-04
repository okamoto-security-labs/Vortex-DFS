import authorizer from "../vortex-authorizer/src/index.js";
import { executorDelivery, privateGateway, vortexDispatchAudit } from "./gateway.mjs";
import { oauthAccessToken } from "./oauth-access-token.mjs";

const encoder = new TextEncoder();
const unavailable = () => Response.json({ error: "staging gateway unavailable" }, {
  status: 503, headers: { "Cache-Control": "no-store" },
});

function transportIdentity(request, token) {
  const supplied = request.headers.get("Authorization") || "";
  const expected = "Bearer " + token;
  if (supplied.length !== expected.length) return false;
  let difference = 0;
  for (let i = 0; i < expected.length; i++) difference |= supplied.charCodeAt(i) ^ expected.charCodeAt(i);
  return difference === 0;
}

function validSecret(value) {
  return typeof value === "string" && value.length >= 32 && value.length <= 512;
}

async function auditRead(db, actor, name, args) {
  if (Object.keys(args).length !== 1) return false;
  const allowed = (name === "workers_get" && args.target === "authorizer" && actor.scopes.includes("cloudflare:read")) ||
    (name === "missions_get" && typeof args.mission_id === "string" &&
      /^[a-f0-9]{32}$/.test(args.mission_id) && actor.scopes.includes("missions:read"));
  if (!allowed) return false;

  const bytes = encoder.encode(JSON.stringify([actor.subject, actor.tenant_id, name, args]));
  const digest = Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)),
    byte => byte.toString(16).padStart(2, "0")).join("");
  const audit = await db.prepare(`INSERT INTO vortex_authorization_audit
    (event_id,request_id,trace_id,tenant_id,principal_id,operation,outcome,reason_code,policy_id,policy_version,
     payload_size,payload_integrity,telemetry_fresh,behavior_consistent,approval_context_complete,decided_at_ms)
    VALUES(?,?,?,?,?,?,'AUDIT','AUDIT_REQUIRED','control-plane.staging-read','0.1.0',?,1,1,1,1,?)`)
    .bind(crypto.randomUUID(), digest, crypto.randomUUID(), actor.tenant_id, actor.subject, name,
      bytes.length, Date.now()).run();
  return audit.success === true;
}

export default {
  async fetch(request, env) {
    const path = new URL(request.url).pathname;
    try {
      if (path === "/control-plane/executor/pull" || path === "/control-plane/executor/receipt") {
        const token = env.FACTORY_DELIVERY_TOKEN;
        const key = env.FACTORY_DELIVERY_SIGNING_KEY;
        if (!validSecret(token) || !validSecret(key) || token === key ||
            token === env.CONTROL_PLANE_VORTEX_API_KEY || key === env.CONTROL_PLANE_VORTEX_API_KEY) {
          return unavailable();
        }
        return await executorDelivery({
          db: env.DB, verifyExecutor: req => transportIdentity(req, token),
          signingKey: key, approvedCommit: env.CONTROL_PLANE_APPROVED_COMMIT,
        })(request);
      }
      if (!["/authenticate", "/authorize", "/call"].includes(path)) return new Response(null, { status: 404 });

      const tenantId = env.CONTROL_PLANE_TENANT_ID;
      const apiKey = env.CONTROL_PLANE_VORTEX_API_KEY;
      const vortex = { fetch: req => authorizer.fetch(req, {
        DB: env.DB,
        CONTROL_PLANE_APPROVED_COMMIT: env.CONTROL_PLANE_APPROVED_COMMIT,
        VORTEX_API_CLIENTS_JSON: JSON.stringify([{
          api_key: apiKey, tenant_id: tenantId, principal_id: "control-plane-gateway-staging",
          scopes: ["control-plane:codex-smoke:audit"],
        }]),
      }) };
      const verifyIdentity = oauthAccessToken({
        issuer: env.CONTROL_PLANE_OAUTH_ISSUER,
        jwksUrl: env.CONTROL_PLANE_OAUTH_JWKS_URL,
        audience: env.CONTROL_PLANE_OAUTH_RESOURCE,
        tenantId,
      });
      const authorizeDispatch = vortexDispatchAudit({ binding: vortex, apiKey: validSecret(apiKey) ? apiKey : null });
      return await privateGateway({
        db: env.DB, tenantId, verifyIdentity,
        authorizeAndAudit: (actor, name, args, grant) => name === "codex_dispatch"
          ? authorizeDispatch(actor, name, args, grant) : auditRead(env.DB, actor, name, args),
        readOperations: {
          workers_get: async () => {
            const response = await vortex.fetch(new Request("https://vortex-authorizer.internal/health"));
            return { status: response.ok ? "healthy" : "unhealthy" };
          },
        },
      })(request);
    } catch {
      return unavailable();
    }
  },
};
