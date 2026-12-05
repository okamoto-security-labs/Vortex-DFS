import { buyerPortal } from "./buyer-ui.mjs";
import { recordRefund } from "./refund.mjs";
import { fulfillment, settleCase } from "./fulfillment.mjs";
import { sendStagingConfirmation } from "./confirmation.mjs";
const encoder = new TextEncoder();
const id = (value, pattern) => typeof value === "string" && pattern.test(value);
const response = (status, result) => Response.json({ result }, { status });

async function authentic(body, header, secret, now) {
  const fields = header.split(",").map(x => x.trim());
  const times = fields.filter(x => /^t=\d{1,12}$/.test(x));
  if (times.length !== 1 || Math.abs(now - Number(times[0].slice(2))) > 300) return false;
  const key = await crypto.subtle.importKey("raw", encoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
  const payload = new Uint8Array(encoder.encode(times[0].slice(2) + ".").length + body.length);
  const prefix = encoder.encode(times[0].slice(2) + ".");
  payload.set(prefix);
  payload.set(body, prefix.length);
  for (const field of fields) {
    if (!/^v1=[a-f0-9]{64}$/.test(field)) continue;
    const digest = Uint8Array.from(field.slice(3).match(/../g), pair => Number.parseInt(pair, 16));
    if (await crypto.subtle.verify("HMAC", key, digest, payload)) return true;
  }
  return false;
}

export default {
  async fetch(request, env, ctx) {
    if (new URL(request.url).pathname === "/sprint/portal") return buyerPortal(request, env);
    if (new URL(request.url).pathname.startsWith("/sprint/")) {
      try { return await fulfillment(request, env); } catch { return response(503, "retry"); }
    }
    if (request.method !== "POST" || new URL(request.url).pathname !== "/stripe/sprint-webhook") {
      return response(404, "not_found");
    }
    if (env.SPRINT_ENV !== "staging" || !id(env.SPRINT_PAYMENT_LINK, /^plink_[A-Za-z0-9]+$/) ||
        typeof env.SPRINT_WEBHOOK_SECRET !== "string" || !env.SPRINT_WEBHOOK_SECRET.startsWith("whsec_") ||
        !env.SPRINT_INTAKE_DB) return response(503, "not_configured");
    const header = request.headers.get("stripe-signature") ?? "";
    if (!header || header.length > 2048) return response(400, "invalid_signature");
    const reader = request.body?.getReader();
    if (!reader) return response(400, "missing_body");
    const chunks = [];
    let size = 0;
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      size += value.length;
      if (size > 65536) {
        await reader.cancel();
        return response(413, "body_too_large");
      }
      chunks.push(value);
    }
    const body = new Uint8Array(size);
    let i = 0;
    for (const chunk of chunks) {
      body.set(chunk, i);
      i += chunk.length;
    }
    const now = Math.floor(Date.now() / 1000);
    if (!await authentic(body, header, env.SPRINT_WEBHOOK_SECRET, now)) return response(400, "invalid_signature");
    let event;
    try { event = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(body)); }
    catch { return response(400, "invalid_json"); }
    if (event?.type === "charge.refunded") {
      try {
        const result=await recordRefund(env.SPRINT_INTAKE_DB,event,{sandboxAccount:env.SPRINT_SANDBOX_ACCOUNT},now);
        return response(200,result);
      } catch { return response(503,"retry"); }
    }
    const session = event?.data?.object;
    if (event?.type !== "checkout.session.completed" || event.livemode !== false ||
        session?.livemode !== false || session.object !== "checkout.session" ||
        session.mode !== "payment" ||
        session.status !== "complete" || session.payment_status !== "paid" ||
        session.currency !== "usd" || session.amount_total !== 49900) return response(200, "ignored");
    if (!id(session.id, /^cs_test_[A-Za-z0-9]+$/) || !id(event.id, /^evt_[A-Za-z0-9]+$/)) {
      return response(400, "invalid_identifier");
    }
    if (session.payment_link === null && env.SPRINT_ADMIN_TOKEN) {
      try {
        const settled = await settleCase(event, session, env);
        if (ctx?.waitUntil && session.client_reference_id === env.SPRINT_CONFIRM_CASE_ID &&
            env.SPRINT_CONFIRM_ENABLED === "verified-test-only" && settled.ok) {
          const { result } = await settled.clone().json();
          if (result === "case_paid" || result === "duplicate") {
            ctx.waitUntil(sendStagingConfirmation(env, session.client_reference_id).catch(() => {
              // A repeated exact event may recover before a claim; after a claim, never resend.
              console.error("sprint_confirmation_needs_review");
            }));
          }
        }
        return settled;
      } catch { return response(503, "retry"); }
    }
    if (session.payment_link !== env.SPRINT_PAYMENT_LINK) return response(200, "ignored");
    try {
      const result = await env.SPRINT_INTAKE_DB.prepare(
        "INSERT INTO sprint_orders (checkout_id, first_event_id, amount_minor, currency, received_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT DO NOTHING"
      ).bind(session.id, event.id, session.amount_total, session.currency, now).run();
      if (result?.success !== true || ![0, 1].includes(result.meta?.changes)) return response(503, "retry");
      return response(200, result.meta.changes === 1 ? "queued" : "duplicate");
    } catch {
      return response(503, "retry");
    }
  }
};

