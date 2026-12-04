const ident = (x, re) => typeof x === "string" && re.test(x);
const PI_RE = /^pi_[A-Za-z0-9]{1,100}$/;
const piId = (x) => ident(x, PI_RE) ? x : x?.object === "payment_intent" && ident(x?.id, PI_RE) ? x.id : null;
const validAccount = (x) => ident(x, /^acct_[A-Za-z0-9]{1,100}$/);
const matchesAccount = (e, acct) => (e?.account == null || e.account === acct) && (e?.context == null || e.context === acct);
const eventId = (x) => ident(x, /^evt_[A-Za-z0-9]{1,100}$/);
export const REFUND_SAFE_SQL = "checkout_id IN (SELECT checkout_id FROM sprint_refund_open_checkouts)";
export function refundCheckoutBinding(db, event, { sandboxAccount, caseId }) {
  if (!validAccount(sandboxAccount) || !ident(caseId, /^case_[a-f0-9]{32}$/)) throw new TypeError("invalid sandbox configuration");
  const s = event?.data?.object;
  if (event?.type !== "checkout.session.completed" || !eventId(event.id) || !matchesAccount(event, sandboxAccount) || event.livemode !== false || s?.livemode !== false || s.object !== "checkout.session" || !ident(s.id, /^cs_test_[A-Za-z0-9]{1,120}$/) || s.payment_link !== null || s.client_reference_id !== caseId || s.mode !== "payment" || s.status !== "complete" || s.payment_status !== "paid" || s.currency !== "usd" || s.amount_total !== 49900) return null;
  const intent = piId(s.payment_intent);
  if (!intent) return null;
  return db.prepare(`INSERT INTO sprint_payment_map(checkout_id,sandbox_account_id,payment_intent_id,case_id)
    SELECT checkout_id, ?, ?, id FROM sprint_cases WHERE id = ? AND checkout_id = ?
    ON CONFLICT(checkout_id) DO UPDATE SET payment_intent_id = CASE
      WHEN sandbox_account_id = excluded.sandbox_account_id AND payment_intent_id = excluded.payment_intent_id
       AND case_id = excluded.case_id THEN sprint_payment_map.payment_intent_id ELSE NULL END`
  ).bind(sandboxAccount, intent, caseId, s.id);
}
export async function recordRefund(db, event, { sandboxAccount }, now) {
  if (!validAccount(sandboxAccount) || !Number.isSafeInteger(now) || now < 0) throw new TypeError("invalid refund ledger configuration");
  const c = event?.data?.object;
  if (event?.type !== "charge.refunded" || !eventId(event.id) || !matchesAccount(event, sandboxAccount) || event.livemode !== false || c?.livemode !== false || c.object !== "charge" || !ident(c.id, /^ch_[A-Za-z0-9]{1,100}$/) || c.paid !== true || c.captured !== true || c.currency !== "usd" || c.amount !== 49900 || !Number.isSafeInteger(c.amount_refunded) || c.amount_refunded < 1 || c.amount_refunded > c.amount) return "ignored";
  const intent = piId(c.payment_intent);
  if (!intent) return "ignored";
  const r = await db.prepare(`INSERT INTO sprint_refund_ledger(sandbox_account_id,event_id,payment_intent_id,charge_id,refund_amount,recorded_at)
    VALUES (?,?,?,?,?,?) ON CONFLICT(sandbox_account_id,event_id) DO NOTHING`)
    .bind(sandboxAccount,event.id,intent,c.id,c.amount_refunded,now).run();
  if (r?.success !== true || ![0,1].includes(r.meta?.changes)) throw new Error("refund ledger unavailable");
  return r.meta.changes === 1 ? "refund_recorded" : "refund_duplicate";
}
