const MAX_BODY_BYTES = 4096;

function backend(env, path) {
  const base = env.VORTEX_BACKEND_BASE_URL;
  if (!base || !/^https:\/\/[a-zA-Z0-9.-]+(?::443)?\/?$/.test(base)) return null;
  return base.replace(/\/$/, "") + path;
}

export async function onRequestPost({ request, env }) {
  const url = backend(env, "/v1/scans");
  const secret = env.VORTEX_PROXY_SHARED_SECRET;
  const ip = request.headers.get("CF-Connecting-IP");
  if (!url || !secret || secret.length < 24 || !ip) {
    return Response.json({ error: "Scanner backend not configured" }, { status: 503 });
  }
  if (Number(request.headers.get("Content-Length")) > MAX_BODY_BYTES) {
    return Response.json({ error: "Request too large" }, { status: 413 });
  }
  const reader = request.body?.getReader();
  const bytes = new Uint8Array(MAX_BODY_BYTES);
  let length = 0;
  if (reader) {
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value.byteLength > MAX_BODY_BYTES - length) {
          // A slow cancellation must not delay the rejection.
          void reader.cancel().catch(() => {});
          return Response.json({ error: "Request too large" }, { status: 413 });
        }
        bytes.set(value, length);
        length += value.byteLength;
      }
    } catch (_) {
      return Response.json({ error: "Unable to read request body" }, { status: 400 });
    } finally {
      reader.releaseLock();
    }
  }
  let body;
  try {
    body = new TextDecoder("utf-8", { fatal: true }).decode(bytes.subarray(0, length));
  } catch (_) {
    return Response.json({ error: "Request body must be valid UTF-8" }, { status: 400 });
  }
  const headers = {
    "Content-Type": "application/json",
    "X-Vortex-Client-IP": ip,
    "X-Vortex-Proxy-Secret": secret
  };
  const authorization = request.headers.get("Authorization");
  if (authorization) headers["Authorization"] = authorization;
  try {
    const upstream = await fetch(url, { method: "POST", headers, body, redirect: "manual" });
    return new Response(upstream.body, {
      status: upstream.status,
      headers: { "Content-Type": upstream.headers.get("Content-Type") || "application/json", "Cache-Control": "no-store" }
    });
  } catch (_) {
    return Response.json({ error: "Scanner backend unavailable" }, { status: 502 });
  }
}
