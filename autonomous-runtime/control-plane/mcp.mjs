// Mount this handler on the existing MCP Worker after its OAuth verifier.
const sha = { type: "string", pattern: "^[a-f0-9]{40}$" };
const identifier = { type: "string", pattern: "^[a-f0-9]{32}$" };
const targets = ["runtime", "authorizer", "intelligence"];
const object = (properties = {}, required = Object.keys(properties)) =>
  ({ type: "object", properties, required, additionalProperties: false });

const specifications = {
  services_get: ["services:read", "Read sanitized local service states.", object()],
  missions_get: ["missions:read", "Read the state of one authorized mission.", object({ mission_id: identifier })],
  codex_dispatch: ["missions:dispatch", "Dispatch the fixed Codex smoke mission for an approved commit.",
    object({ request_id: identifier, commit: sha, approval_id: identifier })],
  workers_get: ["cloudflare:read", "Read the health of a configured Worker.", object({
    target: { type: "string", enum: targets },
  })],
  builds_diagnose: ["builds:read", "Read sanitized build findings for an approved commit.", object({ commit: sha })],
  staging_validate: ["staging:read", "Check the staging evidence for a commit.", object({ commit: sha })],
  revenue_get: ["revenue:read", "Read reconciled aggregate metrics for an authorized cohort.",
    object({ cohort_id: identifier })],
};

function valid(value, schema) {
  if (schema.type === "object") {
    return value !== null && typeof value === "object" && !Array.isArray(value) &&
      Object.keys(value).length === schema.required.length &&
      schema.required.every(key => Object.hasOwn(value, key) && valid(value[key], schema.properties[key]));
  }
  if (typeof value !== "string") return false;
  if (schema.enum) return schema.enum.includes(value);
  return new RegExp(schema.pattern).test(value) && !value.endsWith("\n");
}

const missionStates = ["queued", "running", "validated", "expired", "commit_denied",
  "executor_error", "validation_failed", "interrupted", "codex_verified", "codex_failed", "codex_disabled"];
const serviceStates = ["active", "inactive", "failed", "unavailable", "activating", "deactivating"];
const select = (record, keys, values) => Object.fromEntries(
  keys.map(key => [key, values.includes(record[key]) ? record[key] : "unavailable"]),
);

function sanitize(name, result, input) {
  switch (name) {
    case "services_get":
      return select(result, ["executor", "telemetry", "legacy"], serviceStates);
    case "missions_get":
      return { mission_id: input.mission_id, ...select(result, ["status"], missionStates) };
    case "codex_dispatch":
      if (!valid(result.mission_id, identifier) || !["queued", "duplicate"].includes(result.status)) {
        throw new Error("invalid dispatch acknowledgement");
      }
      return { mission_id: result.mission_id, status: result.status };
    case "workers_get":
      return { target: input.target, ...select(result, ["status"], ["healthy", "unhealthy"]) };
    case "builds_diagnose":
      return { commit: input.commit, ...select(result, ["status"], ["success", "failed", "pending"]),
        ...select(result, ["category"], ["configuration", "dependencies", "build", "tests", "unknown"]) };
    case "staging_validate":
      return { commit: input.commit, ...select(result, ["status"], ["verified", "failed", "pending"]) };
    case "revenue_get": {
      const { sent, delivered, replies, conversions } = result;
      if (result.reconciled !== true ||
          ![sent, delivered, replies, conversions].every(n => Number.isSafeInteger(n) && n >= 0) ||
          !(sent >= delivered && delivered >= replies && replies >= conversions)) {
        throw new Error("reconciled aggregates unavailable");
      }
      return { sent, delivered, replies, conversions };
    }
    default:
      throw new Error("unknown operation");
  }
}

const versions = ["2025-03-26", "2025-06-18", "2025-11-25"];
const requestLimit = 8192;
const json = (body, status = 200) => Response.json(body, {
  status, headers: { "Cache-Control": "no-store" },
});

export async function readBody(request) {
  const reader = request.body?.getReader();
  if (!reader) throw new Error("missing body");
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let size = 0;
  let body = "";
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > requestLimit) throw new Error("body too large");
      body += decoder.decode(value, { stream: true });
    }
    return JSON.parse(body + decoder.decode());
  } catch (error) {
    await reader.cancel();
    throw error;
  }
}

export function controlPlane({ authenticate, allowedOrigins = [], authorizeAndAudit, operations, resourceMetadata }) {
  return async (request) => {
    if (request.method !== "POST") return new Response(null, { status: 405, headers: { Allow: "POST" } });
    const origin = request.headers.get("Origin");
    if (origin && !allowedOrigins.includes(origin)) return json({ error: "origin denied" }, 403);
    let actor;
    try { actor = await authenticate(request); } catch { return json({ error: "authentication unavailable" }, 503); }
    if (!actor || typeof actor.subject !== "string" || !Array.isArray(actor.scopes)) {
      return new Response(null, { status: 401, headers: { "WWW-Authenticate": resourceMetadata
        ? `Bearer resource_metadata="${resourceMetadata}"` : "Bearer" } });
    }
    let message;
    try { message = await readBody(request); } catch {
      return json({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Invalid request body" } }, 400);
    }
    if (!message || message.jsonrpc !== "2.0") {
      return json({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid request" } }, 400);
    }
    const id = message.id;
    if (id === undefined && message.method === "notifications/initialized") return new Response(null, { status: 202 });
    if (typeof id !== "string" && !Number.isSafeInteger(id)) {
      return json({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid request ID" } }, 400);
    }
    const reply = result => json({ jsonrpc: "2.0", id, result });
    const error = (code, reason) => json({ jsonrpc: "2.0", id, error: { code, message: reason } });
    if (message.method === "initialize") {
      const version = message.params?.protocolVersion;
      return reply({ protocolVersion: versions.includes(version) ? version : versions.at(-1),
        capabilities: { tools: {} }, serverInfo: { name: "okamoto-control-plane", version: "0.1.0" } });
    }
    if (message.method === "ping") return reply({});
    if (message.method === "tools/list") {
      return reply({ tools: Object.entries(specifications)
        .filter(([name, [scope]]) => actor.scopes.includes(scope) && typeof operations[name] === "function")
        .map(([name, [scope, description, inputSchema]]) => {
          const tool = { name, description, inputSchema };
          if (!resourceMetadata) return tool;
          const securitySchemes = [{ type: "oauth2", scopes: [scope] }];
          return { ...tool, securitySchemes, _meta: { securitySchemes } };
        }) });
    }
    if (message.method !== "tools/call") return error(-32601, "Method not found");
    const name = message.params?.name;
    if (!Object.hasOwn(specifications, name)) return error(-32602, "Unknown tool");
    const [scope, , schema] = specifications[name];
    const args = message.params?.arguments ?? {};
    if (!valid(args, schema)) return error(-32602, "Invalid tool arguments");
    if (!actor.scopes.includes(scope)) return error(-32003, "Scope denied");
    if (typeof operations[name] !== "function") return error(-32000, "Authorized backend unavailable");
    try {
      // This dependency must bind the authorization decision to actor, tool
      // and arguments and confirm that the Vortex audit was committed.
      if (await authorizeAndAudit(actor, name, args) !== true) {
        return error(-32003, "Vortex authorization denied");
      }
      const data = sanitize(name, await operations[name](actor, args), args);
      return reply({ structuredContent: data, content: [{ type: "text", text: JSON.stringify(data) }] });
    } catch {
      return error(-32000, "Authorized backend unavailable");
    }
  };
}
