import { controlPlane } from "./mcp.mjs";

const route = "/control-plane/mcp";
const tools = ["services_get", "missions_get", "codex_dispatch", "workers_get",
  "builds_diagnose", "staging_validate", "revenue_get"];

async function gateway(binding, path, payload, bearer) {
  const headers = { "Content-Type": "application/json" };
  if (bearer) headers.Authorization = bearer;
  const response = await binding.fetch(new Request("https://control-plane.internal/" + path, {
    method: "POST", headers, body: JSON.stringify(payload),
  }));
  if (path === "authenticate" && (response.status === 401 || response.status === 403)) return null;
  if (!response.ok) throw new Error("private control plane unavailable");
  return response.json();
}

export function mountControlPlane(legacy) {
  return {
    ...legacy,
    async fetch(request, env, context) {
      if (new URL(request.url).pathname !== route) return legacy.fetch(request, env, context);
      const binding = env.CONTROL_PLANE_GATEWAY;
      if (!binding || typeof binding.fetch !== "function") return new Response(null, { status: 503 });
      const authorization = request.headers.get("Authorization");
      const handler = controlPlane({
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
