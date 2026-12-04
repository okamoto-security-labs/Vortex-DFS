import { test } from "node:test";
import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { readFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import worker from "./staging.mjs";

const secret = "whsec_local_fixture";
const link = "plink_Fixture1";
const event = (fields = {}, wrapper = {}) => ({
  type: "checkout.session.completed", id: "evt_Fixture1", livemode: false,
  data: { object: { id: "cs_test_Fixture1", object: "checkout.session", livemode: false,
    payment_link: link, mode: "payment", status: "complete", payment_status: "paid",
    currency: "usd", amount_total: 49900, ...fields } }, ...wrapper
});
function setup() {
  const db = new DatabaseSync(":memory:");
  db.exec(readFileSync(new URL("./schema.sql", import.meta.url), "utf8"));
  const env = { SPRINT_ENV: "staging", SPRINT_PAYMENT_LINK: link, SPRINT_WEBHOOK_SECRET: secret,
    SPRINT_INTAKE_DB: { prepare(sql) { return { bind(...values) { return {
      async run() { return { success: true, meta: db.prepare(sql).run(...values) }; }
    }; } }; } } };
  const count = () => db.prepare("SELECT COUNT(*) AS n FROM sprint_orders").get().n;
  const call = async (fixture, { signing = secret, ts = Math.floor(Date.now() / 1000), ...overrides } = {}) => {
    const body = JSON.stringify(fixture);
    const mac = createHmac("sha256", signing).update(ts + "." + body).digest("hex");
    const r = await worker.fetch(new Request("https://example.com/stripe/sprint-webhook", {
      method: "POST", body, headers: { "Stripe-Signature": "t=" + ts + ",v1=" + mac }
    }), { ...env, ...overrides });
    return [r.status, (await r.json()).result];
  };
  return { count, call };
}

test("concurrent and reissued events queue the same checkout once", async () => {
  const { count, call } = setup();
  const outcomes = await Promise.all([call(event()), call(event()), call(event({}, { id: "evt_Fixture2" }))]);
  assert.deepEqual(outcomes.map(x => x[1]).sort(), ["duplicate", "duplicate", "queued"]);
  assert.equal(count(), 1);
});
test("another checkout queues independently", async () => {
  const { count, call } = setup();
  assert.deepEqual(await call(event()), [200, "queued"]);
  assert.deepEqual(await call(event({ id: "cs_test_Fixture2" }, { id: "evt_Fixture2" })), [200, "queued"]);
  assert.equal(count(), 2);
});
test("invalid signatures and stale or future timestamps cannot write", async () => {
  const { count, call } = setup();
  const now = Math.floor(Date.now() / 1000);
  for (const options of [{ signing: "other" }, { ts: now - 301 }, { ts: now + 301 }]) {
    assert.deepEqual(await call(event(), options), [400, "invalid_signature"]);
  }
  assert.equal(count(), 0);
});
test("live, other links, unpaid, wrong totals and unrelated events are ignored", async () => {
  const { count, call } = setup();
  for (const fields of [{ livemode: true }, { payment_link: "plink_Other" }, { payment_status: "unpaid" },
    { amount_total: 49901 }, { status: "open" }, { mode: "subscription" }, { currency: "brl" }]) {
    assert.deepEqual(await call(event(fields)), [200, "ignored"]);
  }
  for (const fields of [{ livemode: true }, { type: "payment_intent.succeeded" }]) {
    assert.deepEqual(await call(event({}, fields)), [200, "ignored"]);
  }
  assert.equal(count(), 0);
});
test("missing configuration and storage failure do not acknowledge delivery", async () => {
  const { count, call } = setup();
  assert.deepEqual(await call(event(), { SPRINT_ENV: "production" }), [503, "not_configured"]);
  assert.deepEqual(await call(event(), { SPRINT_INTAKE_DB: { prepare() { throw Error(); } } }), [503, "retry"]);
  assert.equal(count(), 0);
  assert.deepEqual(await call(event()), [200, "queued"]);
});
test("malformed IDs and oversized bodies do not write", async () => {
  const { count, call } = setup();
  assert.deepEqual(await call(event({ id: "invalid" })), [400, "invalid_identifier"]);
  assert.deepEqual(await call(event({}, { extra: "x".repeat(66000) })), [413, "body_too_large"]);
  assert.equal(count(), 0);
});
