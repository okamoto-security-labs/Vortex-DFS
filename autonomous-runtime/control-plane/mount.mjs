import { controlPlane } from "./mcp.mjs";

const route = "/control-plane/mcp";
const discovery = "/.well-known/oauth-protected-resource" + route;

function publicHttps(value) {
  if (typeof value !== "string" || /[\s"\\]/.test(value)) return null;
  try {
    const url = new URL(value);
    return url.protocol === "https:" && !url.username && !url.password && !url.search && !url.hash
      ? url : null;
  } catch {
    return null;
  }
}
const tools = ["services_get", "missions_get", "codex_dispatch", "workers_get",
  "builds_diagnose", "staging_validate", "revenue_get"];

async function gateway(binding, path, payload, bearer) {
  const headers = { "Content-Type": "application/json" };
  if (bearer) headers.Authorization = bearer;
  const response = await binding.fetch(new Request("https://control-plane.internal/" + path, {
    method: "POST", headers, body: JSON.stringify(payload),
  }));
  if (path === "authenticate" && (response.status === 401 || response.status === 403)) return null;
  if (path === "authorize" && response.status === 403) return { audited: false };
  if (!response.ok) throw new Error("private control plane unavailable");
  return response.json();
}

export function mountControlPlane(legacy) {
  return {
    ...legacy,
    async fetch(request, env, context) {
      const url = new URL(request.url);
      if (url.pathname !== route && url.pathname !== discovery) return legacy.fetch(request, env, context);
      const binding = env.CONTROL_PLANE_GATEWAY;
      const resource = publicHttps(env.CONTROL_PLANE_OAUTH_RESOURCE);
      const issuer = publicHttps(env.CONTROL_PLANE_OAUTH_ISSUER);
      if (!binding || typeof binding.fetch !== "function" || !issuer ||
          !resource || resource.origin !== url.origin || resource.pathname !== route) {
        return new Response(null, { status: 503 });
      }
      if (url.pathname === discovery) {
        if (request.method !== "GET") return new Response(null, { status: 405, headers: { Allow: "GET" } });
        return Response.json({ resource: resource.href, authorization_servers: [env.CONTROL_PLANE_OAUTH_ISSUER],
          bearer_methods_supported: ["header"] }, { headers: { "Cache-Control": "no-store" } });
      }
      const authorization = request.headers.get("Authorization");
      const handler = controlPlane({
        resourceMetadata: resource.origin + discovery,
        authenticate: async () => authorization && /^Bearer [^\s]+$/.test(authorization)
          ? gateway(binding, "authenticate", {}, authorization) : null,
        authorizeAndAudit: async (_actor, name, args) =>
          (await gateway(binding, "authorize", { name, args }, authorization)).audited === true,
        operations: Object.fromEntries(tools.map(name => [
          name, (_actor, args) => gateway(binding, "call", { name, args }, authorization),
        ])),
      });
      return handler(request);
    },
  };
}
