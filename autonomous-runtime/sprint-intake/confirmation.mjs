import { REFUND_SAFE_SQL } from "./refund.mjs";

const RECIPIENT_FORMAT = /^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9.-]+\.[a-z]{2,}$/i;
const FROM = "sprint@mail-staging.vortexdfs.com";
const SUBJECT = "[TEST] AI Agent Security Sprint: payment confirmation";
const BODY = [
  "A simulated US$499 payment was recorded in the Stripe sandbox. No money was charged. To continue the test, open the staging portal and use the access details provided separately. Do not email credentials or real client materials.",
  "https://okamoto-sprint-intake-staging.gugaokamoto1.workers.dev/sprint/portal",
  "Okamoto Security Labs"
].join("\n\n");

const ELIGIBLE = "state IN ('paid','intake_received','report_ready','delivered') AND payment_event IS NOT NULL AND buyer_expires>=? AND " + REFUND_SAFE_SQL;

export async function sendStagingConfirmation(env, id, now = () => Math.floor(Date.now()/1000)) {
  const to = env.SPRINT_CONFIRM_TEST_TO;
  if (env.SPRINT_ENV !== "staging" || env.SPRINT_CONFIRM_ENABLED !== "verified-test-only" ||
      !env.SPRINT_EMAIL || typeof env.SPRINT_EMAIL.send !== "function" ||
      typeof to !== "string" || to.length > 254 || !RECIPIENT_FORMAT.test(to)) return "disabled";
  if (typeof id !== "string" || !/^case_[a-f0-9]{32}$/.test(id) || id !== env.SPRINT_CONFIRM_CASE_ID) return "not_eligible";

  const db = env.SPRINT_INTAKE_DB.withSession("first-primary");
  const q = (sql, ...args) => db.prepare(sql).bind(...args);
  const stamp = now();
  const claimed = await q("INSERT INTO sprint_test_confirmation (case_id,state,claimed_at) " +
    "SELECT id,'claimed',? FROM sprint_cases WHERE id=? AND " + ELIGIBLE +
    " ON CONFLICT (case_id) DO NOTHING", stamp, id, stamp).run();
  if (claimed?.success !== true || ![0,1].includes(claimed.meta?.changes)) throw Error("storage");
  if (claimed.meta.changes === 0) {
    const prior = await q("SELECT state FROM sprint_test_confirmation WHERE case_id=?",id).first();
    return prior?.state ?? "not_eligible";
  }

  const finish = async (state, providerId = null) => {
    const r = await q("UPDATE sprint_test_confirmation SET state=?,finished_at=?,provider_id=? WHERE case_id=? AND state='claimed'",state,now(),providerId,id).run();
    if (r?.success !== true || r.meta?.changes !== 1) throw Error("storage");
    return state;
  };

  // Recheck on the primary before the external side effect. Refund and delivery are not
  // an atomic operation across systems. The message contains no access grant or case data.
  const eligible = await env.SPRINT_INTAKE_DB.withSession("first-primary")
    .prepare("SELECT 1 FROM sprint_cases WHERE id=? AND " + ELIGIBLE).bind(id,now()).first();
  if (!eligible) return finish("canceled");
  let sent;
  try {
    sent = await env.SPRINT_EMAIL.send({
      from: { email: FROM, name: "Okamoto Security Labs" },
      to, subject: SUBJECT, text: BODY
    });
  } catch {
    // Unknown provider outcome: do not replay, even if the operator repeats the call.
    return finish("needs_reconciliation");
  }
  if (typeof sent?.messageId !== "string" || !sent.messageId || sent.messageId.length > 512) return finish("needs_reconciliation");
  return finish("provider_accepted", sent.messageId);
}
