import assert from "node:assert/strict";
import { createHmac, generateKeyPairSync, sign } from "node:crypto";
import { readFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";
import gateway from "./staging-gateway.mjs";
import mcp from "./staging.mjs";

const issuer = "https://identity.example.test";
const jwksUrl = issuer + "/jwks";
const origin = "https://staging.example.test";
const resource = origin + "/control-plane/mcp";
const tenant = "fixture-tenant";
const transportToken = "synthetic-courier-transport-token-for-tests";
const signingKey = "synthetic-courier-signing-key-for-tests";
const args = { approval_id: "a".repeat(32), request_id: "b".repeat(32), commit: "c".repeat(40) };
const keys = generateKeyPairSync("rsa", { modulusLength: 2048 });
const signingJwk = { ...keys.publicKey.export({ format: "jwk" }), kid: "fixture-key", use: "sig", alg: "RS256" };
const timestamp = () => Math.floor(Date.now() / 1000);

function jwt(overrides = {}, header = {}) {
  const body = {
    iss: issuer, aud: resource, sub: "operator", tenant_id: tenant,
    scope: "missions:dispatch missions:read", exp: timestamp() + 120, ...overrides,
  };
  const encode = value => Buffer.from(JSON.stringify(value)).toString("base64url");
  const unsigned = encode({ alg: "RS256", typ: "at+jwt", kid: signingJwk.kid, ...header }) + "." + encode(body);
  return unsigned + "." + sign("RSA-SHA256", Buffer.from(unsigned), keys.privateKey).toString("base64url");
}

function request(url, token, payload) {
  return new Request(url, { method: "POST", headers: {
    Authorization: "Bearer " + token, "Content-Type": "application/json",
  }, body: JSON.stringify(payload) });
}

function fixture(t) {
  const db = new DatabaseSync(":memory:");
  t.after(() => db.close());
  for (const migration of ["0002_vortex_authorization.sql", "0003_control_plane.sql", "0004_control_plane_receipts.sql"]) {
    db.exec(readFileSync(new URL("./migrations/" + migration, import.meta.url), "utf8"));
  }
  const expires = timestamp() + 180;
  db.prepare("INSERT INTO control_plane_approval VALUES (?, ?, ?, ?)").run(args.approval_id, "operator", args.commit, expires);
  const jwksCalls = [];
  t.mock.method(globalThis, "fetch", async (input, options) => {
    const url = input instanceof Request ? input.url : String(input);
    jwksCalls.push([url, input instanceof Request ? input.redirect : options?.redirect]);
    if (url !== jwksUrl) throw new Error("Unexpected HTTP endpoint");
    return Response.json({ keys: [signingJwk] });
  });
  const env = {
    DB: { prepare: sql => ({ bind: (...values) => ({
      first: () => db.prepare(sql).get(...values),
      run: () => {
        db.prepare(sql).run(...values);
        return { success: true };
      },
    }) }) },
    CONTROL_PLANE_OAUTH_ISSUER: issuer,
    CONTROL_PLANE_OAUTH_JWKS_URL: jwksUrl,
    CONTROL_PLANE_OAUTH_RESOURCE: resource,
    CONTROL_PLANE_TENANT_ID: tenant,
    CONTROL_PLANE_APPROVED_COMMIT: args.commit,
    CONTROL_PLANE_VORTEX_API_KEY: "synthetic-vortex-gateway-key-for-tests",
    FACTORY_DELIVERY_TOKEN: transportToken,
    FACTORY_DELIVERY_SIGNING_KEY: signingKey,
  };
  env.CONTROL_PLANE_GATEWAY = { fetch: incoming => gateway.fetch(incoming, env) };
  const invoke = (token, method, params) => mcp.fetch(request(resource, token, {
    jsonrpc: "2.0", id: 7, method, params,
  }), env);
  const courier = (path, token, payload = {}) => mcp.fetch(
    request(origin + "/control-plane/executor/" + path, token, payload), env,
  );
  return { db, env, expires, invoke, courier, jwksCalls };
}

test("staging MCP accepts the scoped OAuth token and denies invalid claims or signatures", async t => {
  const { invoke, jwksCalls } = fixture(t);
  const valid = jwt({ scope: "missions:read" });
  const result = await (await invoke(valid, "tools/list")).json();
  assert.deepEqual(result.result.tools.map(tool => tool.name), ["missions_get"]);
  assert.ok(jwksCalls.length > 0);
  assert.ok(jwksCalls.every(([url, redirect]) => url === jwksUrl && redirect === "error"));

  const [header, payload, signature] = valid.split(".");
  const invalidSignature = [header, payload, (signature.startsWith("A") ? "B" : "A") + signature.slice(1)].join(".");
  const invalidTokens = {
    issuer: jwt({ iss: "https://other.example.test" }),
    audience: jwt({ aud: "https://other.example.test/control-plane/mcp" }),
    additionalAudience: jwt({ aud: [resource, "https://other.example.test/control-plane/mcp"] }),
    tenant: jwt({ tenant_id: "other-tenant" }),
    expired: jwt({ exp: timestamp() - 120 }),
    notYetValid: jwt({ nbf: timestamp() + 120 }),
    tokenType: jwt({}, { typ: "JWT" }),
    algorithm: jwt({}, { alg: "HS256" }),
    keyId: jwt({}, { kid: "unknown-key" }),
    signature: invalidSignature,
    executorToken: transportToken,
  };
  for (const [label, token] of Object.entries(invalidTokens)) {
    assert.equal((await invoke(token, "tools/list")).status, 401, label);
  }
  const unauthorized = (await (await invoke(valid, "tools/call", {
    name: "codex_dispatch", arguments: args,
  })).json()).error;
  assert.equal(unauthorized.code, -32003);
});

test("staging dispatch requires a durable Vortex audit before scheduling a mission", async t => {
  const { db, invoke } = fixture(t);
  const call = async token => (await (await invoke(token, "tools/call", {
    name: "codex_dispatch", arguments: args,
  })).json());
  const token = jwt();
  db.exec("CREATE TRIGGER deny_audit BEFORE INSERT ON vortex_authorization_audit BEGIN SELECT RAISE(ABORT, 'fixture outage'); END;");
  assert.equal((await call(token)).error.code, -32003);
  assert.equal(db.prepare("SELECT COUNT(*) AS count FROM control_plane_dispatch").get().count, 0);
  db.exec("DROP TRIGGER deny_audit");
  const queued = await call(token);
  assert.deepEqual(queued.result.structuredContent, { mission_id: args.request_id, status: "queued" });
  const audits = db.prepare("SELECT tenant_id, outcome, reason_code, policy_id FROM vortex_authorization_audit").all()
    .map(row => ({ ...row }));
  assert.ok(audits.length > 0);
  for (const audit of audits) {
    assert.deepEqual(audit, { tenant_id: tenant, outcome: "AUDIT",
      reason_code: "AUDIT_REQUIRED", policy_id: "control-plane.codex-smoke" });
  }
});

test("courier authenticates separately and exposes only the approved signed canary", async t => {
  const { db, env, expires, invoke, courier } = fixture(t);
  const token = jwt();
  const query = missionToken => invoke(missionToken, "tools/call", {
    name: "missions_get", arguments: { mission_id: args.request_id },
  });
  db.prepare("INSERT INTO control_plane_dispatch VALUES (?, ?, ?, ?, ?)")
    .run(args.request_id, args.approval_id, "operator", args.commit, expires);
  assert.equal((await courier("pull", token)).status, 401);
  assert.equal((await courier("pull", signingKey)).status, 401);
  env.FACTORY_DELIVERY_SIGNING_KEY = transportToken;
  assert.equal((await courier("pull", transportToken)).status, 503);
  env.FACTORY_DELIVERY_SIGNING_KEY = signingKey;
  const envelope = await (await courier("pull", transportToken)).json();
  const mission = { commit_sha: args.commit, expires, role: "codex_smoke" };
  const expected = createHmac("sha256", signingKey)
    .update(envelope.timestamp + "." + args.request_id + "." + JSON.stringify(mission)).digest("hex");
  assert.equal(envelope.id, args.request_id);
  assert.deepEqual(envelope.mission, mission);
  assert.equal(envelope.signature, "sha256=" + expected);

  const receipt = { mission_id: args.request_id, status: "codex_verified" };
  assert.equal((await courier("receipt", token, receipt)).status, 401);
  for (let attempt = 0; attempt < 2; attempt++) {
    assert.deepEqual(await (await courier("receipt", transportToken, receipt)).json(), { accepted: true });
  }
  assert.equal((await courier("receipt", transportToken, { ...receipt, status: "queued" })).status, 409);
  assert.equal((await courier("pull", transportToken)).status, 204);
  assert.deepEqual((await (await query(token)).json()).result.structuredContent, receipt);
  assert.ok((await (await query(jwt({ sub: "another-operator" }))).json()).error);
});
