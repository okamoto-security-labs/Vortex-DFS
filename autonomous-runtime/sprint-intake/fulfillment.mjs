import { sendStagingConfirmation } from "./confirmation.mjs";
import { REFUND_SAFE_SQL, refundCheckoutBinding } from "./refund.mjs";
const enc = new TextEncoder();
const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, "0")).join("");
const sha = async t => hex(await crypto.subtle.digest("SHA-256", enc.encode(t)));
const token = () => hex(crypto.getRandomValues(new Uint8Array(32)));
const reCase = /^case_[a-f0-9]{32}$/;
const reToken = /^[a-f0-9]{64}$/;
const reSession = /^cs_test_[A-Za-z0-9]+$/;
const reply = (s, data) => Response.json(data, {
  status: s, headers: { "Cache-Control": "no-store", "Referrer-Policy": "no-referrer" }
});
const now = () => Math.floor(Date.now()/1000);
function requiredText(v,max) {
  return typeof v === "string" && v.trim().length > 0 && enc.encode(v).length <= max;
}
async function readJSON(req, max=24576) {
  const reader=req.body?.getReader();
  if (!reader) return null;
  const parts=[]; let n=0;
  for (;;) {
    const {value,done}=await reader.read();
    if (done) break;
    n+=value.length;
    if(n>max){await reader.cancel();return null;}
    parts.push(value);
  }
  const b=new Uint8Array(n);let off=0;
  for(const p of parts){b.set(p,off);off+=p.length;}
  try { return JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(b)); } catch { return null; }
}
async function adminAuth(supplied, expected) {
  if (!reToken.test(supplied) || !reToken.test(expected ?? "")) return false;
  const key = await crypto.subtle.importKey("raw", enc.encode(expected), {name:"HMAC",hash:"SHA-256"},false,["sign","verify"]);
  const proof = await crypto.subtle.sign("HMAC",key,enc.encode(expected));
  return crypto.subtle.verify("HMAC",key,proof,enc.encode(supplied));
}
function sql(env,q,...args) { return env.SPRINT_INTAKE_DB.prepare(q).bind(...args); }
async function changed(stmt) {
  const r=await stmt.run();
  if(r?.success!==true || ![0,1].includes(r.meta?.changes)) throw Error("storage");
  return r.meta.changes===1;
}
export async function settleCase(event,s,env) {
  const id=s.client_reference_id;
  if (!reCase.test(id ?? "") || !reSession.test(s.id ?? "") || !/^evt_[A-Za-z0-9]+$/.test(event.id ?? "")) return reply(200,{result:"ignored"});
  const map=refundCheckoutBinding(env.SPRINT_INTAKE_DB,event,{sandboxAccount:env.SPRINT_SANDBOX_ACCOUNT,caseId:id});
  if (!map) return reply(200,{result:"ignored"});
  const update=sql(env,"UPDATE sprint_cases SET state='paid',payment_event=? WHERE id=? AND checkout_id=? AND state='checkout_bound' AND checkout_id IN (SELECT checkout_id FROM sprint_payment_map)",event.id,id,s.id);
  const results=await env.SPRINT_INTAKE_DB.batch([map,update]);
  if(results.length!==2||results.some(r=>r?.success!==true)||![0,1].includes(results[1].meta?.changes))throw Error("storage");
  if(results[1].meta.changes===1)return reply(200,{result:"case_paid"});
  const row=await sql(env,"SELECT payment_event,state,checkout_id FROM sprint_cases WHERE id=?",id).first();
  if (row?.checkout_id===s.id && row.payment_event===event.id) return reply(200,{result:"duplicate"});
  if (row?.state==="approved") return reply(503,{result:"retry_unbound"});
  return reply(200,{result:"ignored"});
}
export async function fulfillment(req,env) {
  if (env.SPRINT_ENV!=="staging" || !env.SPRINT_INTAKE_DB || !reToken.test(env.SPRINT_ADMIN_TOKEN ?? "")) return reply(503,{result:"not_configured"});
  const path=new URL(req.url).pathname;
  if (path==="/sprint/checkout-return" && req.method==="GET") {
    return reply(200,{message:"Checkout finished. Your private case shows status after payment verification."});
  }
  const bearer=(req.headers.get("Authorization") ?? "").match(/^Bearer ([a-f0-9]{64})$/)?.[1] ?? "";
  const post=req.method==="POST";
  if(path.startsWith("/sprint/ops/")) {
    if (!await adminAuth(bearer,env.SPRINT_ADMIN_TOKEN)) return reply(404,{result:"not_found"});
    if (post && path==="/sprint/ops/approve") {
      const d=await readJSON(req,4096);
      if (d?.synthetic!==true || !requiredText(d.scope,2048)) return reply(400,{result:"invalid_scope"});
      const id="case_"+token().slice(0,32), key=token(), expires=now()+86400;
      if (!await changed(sql(env,"INSERT INTO sprint_cases (id,buyer_hash,scope,state,buyer_expires) VALUES (?,?,?,'approved',?)",id,await sha(key),d.scope.trim(),expires))) throw Error("storage");
      return reply(201,{id,buyer_token:key,expires});
    }
    if (post && path==="/sprint/ops/bind") {
      const d=await readJSON(req,4096);
      if (!reCase.test(d?.id ?? "") || !reSession.test(d?.checkout_id ?? "")) return reply(400,{result:"invalid_binding"});
      const ok=await changed(sql(env,"UPDATE sprint_cases SET checkout_id=?,state='checkout_bound' WHERE id=? AND state='approved' AND buyer_expires>=?",d.checkout_id,d.id,now()));
      return reply(ok?200:409,{result:ok?"bound":"not_approved"});
    }
    if (post && path==="/sprint/ops/confirm-payment-test") {
      const d=await readJSON(req,1024);
      if (d?.approved_test_send!==true || !reCase.test(d?.id ?? "")) return reply(400,{result:"invalid_test"});
      const result=await sendStagingConfirmation(env,d.id,now);
      return reply(result==="disabled"?503:result==="not_eligible"?409:200,{result});
    }
    if (post && path==="/sprint/ops/reissue-access") {
      const d=await readJSON(req,4096);
      if (d?.recipient_verified!==true || !reCase.test(d?.id ?? "")) return reply(400,{result:"invalid_reissue"});
      const key=token(), expires=now()+86400;
      const ok=await changed(sql(env,"UPDATE sprint_cases SET buyer_hash=?,buyer_expires=? WHERE id=? AND state IN ('paid','intake_received','report_ready','delivered')"+" AND "+REFUND_SAFE_SQL,await sha(key),expires,d.id));
      return reply(ok?200:409,ok?{result:"access_reissued",buyer_token:key,expires}:{result:"not_eligible"});
    }
    if (post && path==="/sprint/ops/release") {
      const d=await readJSON(req);
      if (d?.reviewed!==true || !reCase.test(d?.id ?? "") || !requiredText(d.report,16384)) return reply(400,{result:"invalid_report"});
      const digest=await sha(d.report);
      const ok=await changed(sql(env,"UPDATE sprint_cases SET report=?,report_digest=?,state='report_ready' WHERE id=? AND state='intake_received' AND buyer_expires>=?"+" AND "+REFUND_SAFE_SQL,d.report,digest,d.id,now()));
      return reply(ok?200:409,ok?{result:"report_ready",version:digest}:{result:"not_ready"});
    }
    if (post && path==="/sprint/ops/hold") {
      const d=await readJSON(req,4096);
      if (!reCase.test(d?.id ?? "")) return reply(400,{result:"invalid_case"});
      await changed(sql(env,"UPDATE sprint_cases SET state='held' WHERE id=? AND state!='held'",d.id));
      return reply(200,{result:"hold_recorded"});
    }
    const receipt=path.match(/^\/sprint\/ops\/receipt\/(case_[a-f0-9]{32})$/);
    if (req.method==="GET" && receipt) {
      const row=await sql(env,"SELECT state,checkout_id,payment_event,report_digest,delivered_at, CASE WHEN payment_event IS NOT NULL AND NOT (" + REFUND_SAFE_SQL + ") THEN 1 ELSE 0 END AS payment_gate_closed FROM sprint_cases WHERE id=?",receipt[1]).first();
      return row?reply(200,row):reply(404,{result:"not_found"});
    }
    return reply(404,{result:"not_found"});
  }
  const m=path.match(/^\/sprint\/buyer\/(case_[a-f0-9]{32})(?:\/(intake|report))?$/);
  if (!m || !reToken.test(bearer)) return reply(404,{result:"not_found"});
  const digest=await sha(bearer), id=m[1];
  const row=await sql(env,"SELECT state,scope,report,report_digest FROM sprint_cases WHERE id=? AND buyer_hash=? AND buyer_expires>=? AND (state IN ('approved','checkout_bound') OR "+REFUND_SAFE_SQL+")",id,digest,now()).first();
  if (!row || row.state==="held") return reply(404,{result:"not_found"});
  if (req.method==="GET" && !m[2]) return reply(200,{state:row.state,scope:row.scope});
  if (post && m[2]==="intake") {
    const d=await readJSON(req,4096);
    if (d?.authorized!==true || !requiredText(d.synthetic_reference,1024)) return reply(400,{result:"invalid_intake"});
    const ok=await changed(sql(env,"UPDATE sprint_cases SET intake=?,state='intake_received' WHERE id=? AND buyer_hash=? AND state='paid' AND buyer_expires>=?"+" AND "+REFUND_SAFE_SQL,d.synthetic_reference,id,digest,now()));
    return reply(ok?200:409,{result:ok?"intake_received":"not_paid_or_already_received"});
  }
  if (req.method==="GET" && m[2]==="report") {
    if(!["report_ready","delivered"].includes(row.state)) return reply(409,{result:"report_not_ready"});
    const stamp=now();
    const confirmed=await changed(sql(env,"UPDATE sprint_cases SET state='delivered',delivered_at=coalesce(delivered_at,?) WHERE id=? AND buyer_hash=? AND state IN ('report_ready','delivered') AND buyer_expires>=?"+" AND "+REFUND_SAFE_SQL,stamp,id,digest,stamp));
    if(!confirmed)return reply(404,{result:"not_found"});
    return reply(200,{report:row.report,version:row.report_digest});
  }
  return reply(404,{result:"not_found"});
}

