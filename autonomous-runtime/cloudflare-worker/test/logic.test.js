import test from "node:test";
import assert from "node:assert/strict";
import { ROUTES, containsSecret, makeEvidence, planValidationError, salesDraftValidationError, validateEvent, validatePlan } from "../src/logic.js";
import { verifySignature } from "../src/index.js";

test("routes each supported event to one fixed specialist action", () => {
  assert.equal(ROUTES["security.alert"][0], "security");
  assert.equal(ROUTES["revenue.prospect"][1], "draft_outreach");
  assert.deepEqual(ROUTES["engineering.review"], ["devops", "review_change_risk", "engineering_plan_context"]);
});

test("event schema rejects unknowns, malformed counts and credentials", () => {
  assert.equal(validateEvent("sales.no_conversion", { sent: 12, delivered: 10, replies: 2, conversions: 1 }), true);
  assert.equal(validateEvent("sales.no_conversion", { sent: 1, delivered: 2, replies: 0, conversions: 0 }), false);
  assert.equal(validateEvent("growth.request", { topic: "x", api_key: "secret" }), false);
  assert.equal(validateEvent("email.send", {}), false);
  assert.equal(containsSecret({ text: "Authorization: Bearer sensitive" }), true);
});

test("evidence tools summarize only bounded, labeled event data", () => {
  const e = makeEvidence("sales.no_conversion", { sent: 10, delivered: 8, replies: 2, conversions: 1 });
  assert.equal(e.reply_rate, 0.25);
  assert.match(e.source, /not independently verified/);
});

test("model output cannot request a different action or add executable fields", () => {
  assert.equal(validatePlan({ action: "draft_reply", summary: "Review", steps: ["Check context"] }, "draft_reply"), true);
  assert.equal(validatePlan({ action: "send_email", summary: "Send", steps: ["send"] }, "draft_reply"), false);
  assert.equal(validatePlan({ action: "draft_reply", summary: "ok", steps: ["x"], command: "shell" }, "draft_reply"), false);
  assert.equal(planValidationError({ action: "other", summary: "x", steps: ["y"] }, "draft_reply"), "plan_action_mismatch");
  assert.equal(planValidationError({ action: "draft_reply", summary: "x", steps: [] }, "draft_reply"), "plan_steps_invalid");
  assert.equal(planValidationError({ action: "draft_reply", summary: "x", steps: ["safe"] }, "draft_reply"), null);
});

test("HMAC webhook authentication binds the timestamp, event ID, and raw body", async () => {
  const secret = "test-secret", timestamp = String(Math.floor(Date.now() / 1000)), id = "event-1";
  const body = new TextEncoder().encode('{"kind":"growth.request","payload":{"topic":"runtime security"}}');
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const prefix = new TextEncoder().encode(`${timestamp}.${id}.`), all = new Uint8Array(prefix.length + body.length);
  all.set(prefix); all.set(body, prefix.length);
  const sig = "sha256=" + [...new Uint8Array(await crypto.subtle.sign("HMAC", key, all))].map(x => x.toString(16).padStart(2, "0")).join("");
  assert.equal(await verifySignature(secret, timestamp, id, sig, body), true);
  assert.equal(await verifySignature(secret, timestamp, id, sig, new TextEncoder().encode("different")), false);
  assert.equal(await verifySignature(secret, timestamp, id, sig, body, Date.now() + 600_000), false);
});

test("sales drafts reject sensitive text, send directives, and malformed subjects", () => {
  assert.equal(salesDraftValidationError({ subject: "Intro", body: "May we talk?" }), null);
  assert.equal(salesDraftValidationError({ subject: "Intro", body: "Bearer synthetic-token" }), "draft_contains_secret");
  assert.equal(salesDraftValidationError({ subject: "Intro", body: "Hello", send: true }), "draft_shape_invalid");
  assert.equal(salesDraftValidationError({ subject: "Intro\nBcc: test", body: "Hello" }), "draft_subject_invalid");
});
