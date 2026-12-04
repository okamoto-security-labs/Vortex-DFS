import assert from "node:assert/strict";
import test from "node:test";
import { controlPlane } from "./mcp.mjs";

const args = { request_id: "a".repeat(32), approval_id: "b".repeat(32), commit: "c".repeat(40) };
const req = (method, params, token = "test-identity") => new Request("https://example.test/mcp", {
  method: "POST", headers: { Authorization: token },
  body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
});
const call = (name, arguments_) => req("tools/call", { name, arguments: arguments_ });

test("initialize, advertise only scoped tools, enforce scope and reject input extensions", async () => {
  const handler = controlPlane({
    authenticate: async request => request.headers.get("Authorization") === "test-identity"
      ? { subject: "test-operator", scopes: ["services:read"] } : null,
    authorizeAndAudit: async () => true,
    operations: { services_get: async () => ({ executor: "active", private: "hidden" }) },
  });
  assert.equal((await handler(req("initialize", {}, "wrong"))).status, 401);
  assert.equal((await (await handler(req("initialize", { protocolVersion: "2025-11-25" }))).json())
    .result.serverInfo.name, "okamoto-control-plane");
  const { result } = await (await handler(req("tools/list"))).json();
  assert.deepEqual(result.tools.map(tool => tool.name), ["services_get"]);
  assert.equal((await (await handler(call("codex_dispatch", args))).json()).error.code, -32003);
  assert.equal((await (await handler(call("services_get", { shell: "invalid" }))).json()).error.code, -32602);
  const service = (await (await handler(call("services_get", {}))).json()).result.structuredContent;
  assert.deepEqual(service, { executor: "active", telemetry: "unavailable", legacy: "unavailable" });
});

test("dispatch requires committed Vortex audit before invoking the operation", async () => {
  let permit = false;
  let called = 0;
  const handler = controlPlane({
    authenticate: async () => ({ subject: "operator", scopes: ["missions:dispatch"] }),
    authorizeAndAudit: async (_, name, input) => {
      assert.equal(name, "codex_dispatch");
      assert.deepEqual(input, args);
      return permit;
    },
    operations: { codex_dispatch: async () => {
      called++;
      return { status: "queued", mission_id: args.request_id, private: "ignored" };
    } },
  });
  assert.equal((await (await handler(call("codex_dispatch", args))).json()).error.code, -32003);
  assert.equal(called, 0);
  permit = true;
  const result = (await (await handler(call("codex_dispatch", args))).json()).result.structuredContent;
  assert.deepEqual(result, { status: "queued", mission_id: args.request_id });
  assert.equal(called, 1);
});

test("D1 SQL consumes a grant once and rejects collisions, expiry, and other actors", async () => {
  const { DatabaseSync } = await import("node:sqlite");
  const { readFileSync } = await import("node:fs");
  const { dispatchWithOutbox } = await import("./outbox.mjs");
  const db = new DatabaseSync(":memory:");
  try {
    db.exec(readFileSync(new URL("../cloudflare-worker/migrations/0003_control_plane.sql", import.meta.url), "utf8"));
    db.prepare("INSERT INTO control_plane_approval VALUES (?, ?, ?, ?)").run(
      args.approval_id, "operator", args.commit, 20);
    const d1 = { prepare: sql => ({ bind: (...values) => ({
      first: () => db.prepare(sql).get(...values),
    }) }) };
    const dispatch = dispatchWithOutbox(d1, () => 10);
    const actor = { subject: "operator" };
    await assert.rejects(dispatch({ subject: "unauthorized" }, args));
    await assert.rejects(dispatch(actor, { ...args, commit: "d".repeat(40) }));
    assert.equal((await dispatch(actor, args)).status, "queued");
    assert.equal((await dispatch(actor, args)).status, "duplicate");
    await assert.rejects(dispatch(actor, { ...args, request_id: "d".repeat(32) }));
    await assert.rejects(dispatchWithOutbox(d1, () => 20)(actor, args));
    assert.equal(db.prepare("SELECT count(*) AS n FROM control_plane_dispatch").get().n, 1);
  } finally {
    db.close();
  }
});

test("gateway requires an authorized identity and audited approval; executor uses a separate channel", async () => {
  const { DatabaseSync } = await import("node:sqlite");
  const { readFileSync } = await import("node:fs");
  const { createHmac } = await import("node:crypto");
  const { privateGateway, executorDelivery } = await import("./gateway.mjs");
  const db = new DatabaseSync(":memory:");
  const key = "fixture-signing-key-not-a-credential";
  const connect = (path, token, data = {}) => new Request("https://gateway.invalid" + path, {
    method: "POST", headers: { Authorization: token }, body: JSON.stringify(data),
  });
  try {
    for (const migration of ["0003_control_plane.sql", "0004_control_plane_receipts.sql"]) {
      db.exec(readFileSync(new URL("../cloudflare-worker/migrations/" + migration, import.meta.url), "utf8"));
    }
    db.prepare("INSERT INTO control_plane_approval VALUES (?, ?, ?, ?)").run(args.approval_id, "operator", args.commit, 20);
    const d1 = { prepare: sql => ({ bind: (...values) => ({ first: () => db.prepare(sql).get(...values) }) }) };
    let audited = false;
    const gateway = privateGateway({ db: d1, clock: () => 10, tenantId: "fixture-tenant",
      verifyIdentity: async request => request.headers.get("Authorization") === "mcp-identity"
        ? { subject: "operator", tenant_id: "fixture-tenant", scopes: ["missions:dispatch", "missions:read"] } : null,
      authorizeAndAudit: async () => audited });
    const deliver = executorDelivery({ db: d1, clock: () => 11, approvedCommit: args.commit,
      verifyExecutor: async request => request.headers.get("Authorization") === "executor-identity",
      signingKey: key });
    const dispatch = token => connect("/call", token, { name: "codex_dispatch", args });
    assert.equal((await gateway(dispatch("executor-identity"))).status, 401);
    assert.equal((await gateway(dispatch("mcp-identity"))).status, 403);
    audited = true;
    assert.equal((await (await gateway(dispatch("mcp-identity"))).json()).status, "queued");
    assert.equal((await deliver(connect("/pull", "mcp-identity"))).status, 401);
    const envelope = await (await deliver(connect("/pull", "executor-identity"))).json();
    const payload = JSON.stringify({ commit_sha: args.commit, expires: 20, role: "codex_smoke" });
    const expected = createHmac("sha256", key).update("11." + args.request_id + "." + payload).digest("hex");
    assert.equal(envelope.signature, "sha256=" + expected);
    const receipt = { mission_id: args.request_id, status: "codex_verified" };
    assert.equal((await deliver(connect("/receipt", "executor-identity", receipt))).status, 200);
    assert.equal((await deliver(connect("/receipt", "executor-identity", receipt))).status, 200);
    assert.equal((await deliver(connect("/receipt", "executor-identity", { ...receipt, status: "queued" }))).status, 409);
    assert.equal((await deliver(connect("/pull", "executor-identity"))).status, 204);
    const query = { name: "missions_get", args: { mission_id: args.request_id } };
    assert.equal((await (await gateway(connect("/call", "mcp-identity", query))).json()).status, "codex_verified");
  } finally {
    db.close();
  }
});

test("Vortex canary audit binds scope, tenant, commit and approval and fails closed on audit error", async () => {
  const { default: authorizer } = await import("../vortex-authorizer/src/index.js");
  const { vortexDispatchAudit } = await import("./gateway.mjs");
  const key = "synthetic-audit-service-key-not-a-credential";
  const expires = Math.floor(Date.now() / 1000) + 60;
  const grant = { id: args.approval_id, expires };
  const actor = { subject: "fixture", tenant_id: "tenant-a" };
  const auditRows = [];
  let fail = false;
  const env = {
    CONTROL_PLANE_APPROVED_COMMIT: args.commit,
    VORTEX_API_CLIENTS_JSON: JSON.stringify([{ api_key: key, principal_id: "gateway",
      tenant_id: "tenant-a", scopes: ["control-plane:codex-smoke:audit"] }]),
    DB: { prepare: () => ({ bind: (...fields) => ({ run: async () => {
      if (fail) throw new Error("D1 unavailable");
      auditRows.push(fields);
    } }) }) },
  };
  const authorize = vortexDispatchAudit({
    apiKey: key, binding: { fetch: request => authorizer.fetch(request, env) },
  });
  assert.equal(await authorize(actor, "codex_dispatch", args, grant), true);
  assert.equal(auditRows[0][8], "control-plane.codex-smoke");
  assert.equal(await authorize({ ...actor, tenant_id: "tenant-b" }, "codex_dispatch", args, grant), false);
  assert.equal(await authorize(actor, "codex_dispatch", { ...args, commit: "d".repeat(40) }, grant), false);
  assert.equal(await authorize(actor, "services_get", args, grant), false);
  fail = true;
  assert.equal(await authorize(actor, "codex_dispatch", args, grant), false);
});

test("mount publishes OAuth discovery on the fixed HTTPS staging origin", async () => {
  const { mountControlPlane } = await import("./mount.mjs");
  const worker = mountControlPlane({ fetch: () => new Response("legacy") });
  const origin = "https://staging.example.test";
  const issuer = "https://identity.example.test";
  const route = "/control-plane/mcp";
  const discovery = "/.well-known/oauth-protected-resource" + route;
  const env = { CONTROL_PLANE_OAUTH_RESOURCE: origin + route, CONTROL_PLANE_OAUTH_ISSUER: issuer,
    CONTROL_PLANE_GATEWAY: { fetch: async () => Response.json({ subject: "test", scopes: ["services:read"] }) } };
  assert.equal(await (await worker.fetch(new Request(origin + "/mcp"), {})).text(), "legacy");
  assert.equal((await worker.fetch(new Request(origin + discovery), {})).status, 503);
  assert.equal((await worker.fetch(new Request("https://wrong.example.test" + discovery), env)).status, 503);
  const metadata = await (await worker.fetch(new Request(origin + discovery), env)).json();
  assert.deepEqual(metadata.authorization_servers, [issuer]);
  assert.equal(metadata.resource, origin + route);
  const response = await worker.fetch(new Request(origin + route, { method: "POST", body: "{}" }), env);
  assert.equal(response.status, 401);
  assert.equal(response.headers.get("www-authenticate"), `Bearer resource_metadata="${origin + discovery}"`);
  const invoke = () => worker.fetch(new Request(origin + route, { method: "POST",
    headers: { Authorization: "Bearer synthetic" }, body: JSON.stringify({
      jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "services_get" },
    }) }), env);
  const gatewayCalls = [];
  env.CONTROL_PLANE_GATEWAY.fetch = async request => {
    const path = new URL(request.url).pathname;
    gatewayCalls.push(path);
    return path === "/authenticate" ? Response.json({ subject: "test", scopes: ["services:read"] })
      : new Response(null, { status: 403 });
  };
  assert.equal((await (await invoke()).json()).error.code, -32003);
  assert.deepEqual(gatewayCalls, ["/authenticate", "/authorize"]);
  env.CONTROL_PLANE_GATEWAY.fetch = async () => { throw new Error("test internal detail"); };
  const unavailable = await invoke();
  assert.equal(unavailable.status, 503);
  assert.deepEqual(await unavailable.json(), { error: "authentication unavailable" });
});
