import { mountControlPlane } from "./mount.mjs";

export default mountControlPlane({
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.origin + "/control-plane/mcp" !== env.CONTROL_PLANE_OAUTH_RESOURCE ||
        !["/control-plane/executor/pull", "/control-plane/executor/receipt"].includes(url.pathname)) {
      return new Response(null, { status: 404 });
    }
    if (request.method !== "POST") return new Response(null, { status: 405, headers: { Allow: "POST" } });
    try {
      return await env.CONTROL_PLANE_GATEWAY.fetch(request);
    } catch {
      return new Response(null, { status: 503, headers: { "Cache-Control": "no-store" } });
    }
  },
});
