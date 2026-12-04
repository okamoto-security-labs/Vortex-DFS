import {test} from "node:test";
import assert from "node:assert/strict";
import {DatabaseSync} from "node:sqlite";
import {readFileSync} from "node:fs";
import {createHmac,createHash} from "node:crypto";
import worker from "./staging.mjs";
const admin="a".repeat(64), other="b".repeat(64), hook="whsec_fulfillment_fixture";
function fixture() {
  const db=new DatabaseSync(":memory:");
  for(const f of ["schema.sql","fulfillment.sql","refund.sql"])db.exec(readFileSync(new URL(f,import.meta.url),"utf8"));
  const env={SPRINT_ENV:"staging",SPRINT_SANDBOX_ACCOUNT:"acct_FixtureSandbox",SPRINT_INTAKE_DB:{async batch(stmts){db.exec("BEGIN"); try {const out=[];for(const m of stmts)out.push(await m.run());db.exec("COMMIT");return out;}catch(e){db.exec("ROLLBACK");throw e;}},prepare(q){return {bind(...p){return {
    async run(){return {success:true,meta:db.prepare(q).run(...p)};},
    async first(){return db.prepare(q).get(...p)??null;}
  };}};}},SPRINT_ADMIN_TOKEN:admin,SPRINT_WEBHOOK_SECRET:hook,SPRINT_PAYMENT_LINK:"plink_Original"};
  const call=async(path,key,data,headers={})=>{
    const req=new Request("https://example.test"+path,{method:data===undefined?"GET":"POST",
      headers:{Authorization:"Bearer "+key,...headers},...(data===undefined?{}:{body:JSON.stringify(data)})});
    const r=await worker.fetch(req,env);
    return {status:r.status,data:await r.json(),cache:r.headers.get("cache-control")};
  };
  const approve=async()=>{const r=await call("/sprint/ops/approve",admin,{synthetic:true,scope:"One fictional calendar deployment"});assert.equal(r.status,201);return r.data;};
  const stripe=async(id,session="cs_test_Case1",fields={})=>{
    const data={id:"evt_"+session.slice(8),type:"checkout.session.completed",livemode:false,data:{object:{
      livemode:false,object:"checkout.session",payment_link:null,client_reference_id:id,id:session,
      mode:"payment",status:"complete",payment_status:"paid",currency:"usd",amount_total:49900,payment_intent:"pi_Case1",...fields}}};
    const t=Math.floor(Date.now()/1000), signed=createHmac("sha256",hook).update(t+"."+JSON.stringify(data)).digest("hex");
    return call("/stripe/sprint-webhook","",data,{"stripe-signature":`t=${t},v1=${signed}`});
  };
  const refund=async(fields={},event={})=>{
    const data={id:"evt_Refund1",type:"charge.refunded",livemode:false,data:{object:{
      livemode:false,object:"charge",id:"ch_Test",paid:true,captured:true,currency:"usd",amount:49900,
      amount_refunded:100,refunded:false,payment_intent:"pi_Case1",...fields}},...event};
    const t=Math.floor(Date.now()/1000),signed=createHmac("sha256",hook).update(t+"."+JSON.stringify(data)).digest("hex");
    return call("/stripe/sprint-webhook","",data,{"stripe-signature":`t=${t},v1=${signed}`});
  };
  return {db,call,approve,stripe,refund};
}
test("approved scope → exact paid session → authorized intake → reviewed private report",async()=>{
  const {db,approve,call,stripe}=fixture();
  const {id,buyer_token:b}=await approve(), path="/sprint/buyer/"+id;
  assert.equal((await call(path,b)).data.state,"approved");
  assert.equal((await call(path+"/intake",b,{authorized:true,synthetic_reference:"ref"})).status,409);
  assert.equal((await stripe(id)).status,503);
  assert.equal((await call("/sprint/ops/bind",admin,{id,checkout_id:"cs_test_Case1"})).status,200);
  assert.equal((await call("/sprint/ops/bind",admin,{id,checkout_id:"cs_test_Other"})).status,409);
  assert.equal((await stripe(id,"cs_test_Other")).data.result,"ignored");
  assert.equal((await stripe(id,"cs_test_Case1",{payment_status:"unpaid"})).data.result,"ignored");
  assert.equal((await stripe(id)).data.result,"case_paid");
  assert.equal((await stripe(id)).data.result,"duplicate");
  assert.equal((await call(path+"/report",b)).status,409);
  assert.equal((await call(path+"/intake",b,{authorized:false,synthetic_reference:"ref"})).status,400);
  assert.equal((await call(path+"/intake",b,{authorized:true,synthetic_reference:"synthetic-only"})).status,200);
  assert.equal((await call(path+"/intake",b,{authorized:true,synthetic_reference:"duplicate"})).status,409);
  const report="Synthetic findings and prioritized remediation.";
  assert.equal((await call("/sprint/ops/release",admin,{id,reviewed:false,report})).status,400);
  const published=await call("/sprint/ops/release",admin,{id,reviewed:true,report});
  assert.equal(published.status,200);
  const digest=createHash("sha256").update(report).digest("hex");
  assert.equal(published.data.version,digest);
  assert.equal((await call("/sprint/ops/release",admin,{id,reviewed:true,report:"overwrite"})).status,409);
  assert.equal((await call(path+"/report",other)).status,404);
  const received=await call(path+"/report",b);
  assert.equal(received.status,200);assert.equal(received.cache,"no-store");
  assert.deepEqual(received.data,{report,version:digest});
  const receipt=(await call("/sprint/ops/receipt/"+id,admin)).data;
  assert.equal(receipt.state,"delivered");assert.equal(receipt.report_digest,digest);assert.ok(receipt.delivered_at);
  assert.deepEqual((await call(path+"/report",b)).data,received.data);
  assert.equal((await call("/sprint/ops/receipt/"+id,admin)).data.delivered_at,receipt.delivered_at);
  assert.equal(db.prepare("SELECT buyer_hash FROM sprint_cases").get().buyer_hash,createHash("sha256").update(b).digest("hex"));
  assert.equal((await call("/sprint/ops/hold",admin,{id})).status,200);
  assert.equal((await call(path+"/report",b)).status,404);
});
test("wrong admin, wrong buyer and expired grants fail closed",async()=>{
  const {db,approve,call}=fixture();
  assert.equal((await call("/sprint/ops/approve",other,{synthetic:true,scope:"x"})).status,404);
  assert.equal((await call("/sprint/ops/approve",admin,{scope:"not synthetic"})).status,400);
  const {id,buyer_token}=await approve();
  assert.equal((await call("/sprint/buyer/"+id,other)).status,404);
  db.exec("UPDATE sprint_cases SET buyer_expires=0");
  assert.equal((await call("/sprint/buyer/"+id,buyer_token)).status,404);
});

test("authorized reissue restores an expired paid case and revokes the prior token",async()=>{
  const {db,approve,call,stripe}=fixture();
  const {id,buyer_token}=await approve(), path="/sprint/buyer/"+id;
  const reissue="/sprint/ops/reissue-access";
  const data={id,recipient_verified:true};
  assert.equal((await call(reissue,admin,data)).status,409);
  assert.equal((await call("/sprint/ops/bind",admin,{id,checkout_id:"cs_test_Case1"})).status,200);
  assert.equal((await stripe(id)).data.result,"case_paid");
  db.exec("UPDATE sprint_cases SET buyer_expires=0");
  assert.equal((await call(path,buyer_token)).status,404);
  assert.equal((await call(reissue,admin,{id})).status,400);
  const fresh=(await call(reissue,admin,data)).data.buyer_token;
  assert.ok(fresh && fresh!==buyer_token);
  assert.equal((await call(path,buyer_token)).status,404);
  assert.equal((await call(path,fresh)).data.state,"paid");
  assert.equal((await call("/sprint/ops/hold",admin,{id})).status,200);
  assert.equal((await call(reissue,admin,data)).status,409);
});

test("partial and full refund deny subsequent access, leaving a different paid case open",async()=>{
  const {approve,call,stripe,refund}=fixture();
  async function pay(session,intent) {
    const c=await approve();
    assert.equal((await call("/sprint/ops/bind",admin,{id:c.id,checkout_id:session})).status,200);
    assert.equal((await stripe(c.id,session,{payment_intent:intent})).data.result,"case_paid");
    return c;
  }
  const a=await pay("cs_test_Case1","pi_Case1"), b=await pay("cs_test_Case2","pi_Case2");
  const path="/sprint/buyer/"+a.id;
  assert.equal((await call(path+"/intake",a.buyer_token,{authorized:true,synthetic_reference:"demo"})).status,200);
  assert.equal((await call("/sprint/ops/release",admin,{id:a.id,reviewed:true,report:"Synthetic memo"})).status,200);
  assert.equal((await call(path+"/report",a.buyer_token)).status,200);
  assert.equal((await refund({}, {account:"acct_Another"})).data.result,"ignored");
  assert.equal((await call(path+"/report",a.buyer_token)).status,200);
  assert.equal((await refund()).data.result,"refund_recorded");
  assert.equal((await refund()).data.result,"refund_duplicate");
  assert.equal((await call(path+"/report",a.buyer_token)).status,404);
  assert.equal((await call(path+"/intake",a.buyer_token,{authorized:true,synthetic_reference:"demo"})).status,404);
  assert.equal((await call("/sprint/ops/reissue-access",admin,{id:a.id,recipient_verified:true})).status,409);
  assert.equal((await call("/sprint/ops/receipt/"+a.id,admin)).data.payment_gate_closed,1);
  assert.equal((await call("/sprint/buyer/"+b.id,b.buyer_token)).data.state,"paid");
  assert.equal((await refund({payment_intent:"pi_Case2",amount_refunded:49900,refunded:true},{id:"evt_Full"})).data.result,"refund_recorded");
  assert.equal((await call("/sprint/buyer/"+b.id,b.buyer_token)).status,404);
});

test("refund before checkout delivery wins over later paid events and prevents report release",async()=>{
  const {approve,call,stripe,refund}=fixture();
  const a=await approve();
  assert.equal((await call("/sprint/ops/bind",admin,{id:a.id,checkout_id:"cs_test_Case1"})).status,200);
  assert.equal((await refund()).data.result,"refund_recorded");
  assert.equal((await stripe(a.id)).data.result,"case_paid");
  assert.equal((await stripe(a.id)).data.result,"duplicate");
  assert.equal((await call("/sprint/ops/release",admin,{id:a.id,reviewed:true,report:"Synthetic memo"})).status,409);
  assert.equal((await call("/sprint/buyer/"+a.id,a.buyer_token)).status,404);
});

test("worker routes the buyer portal and does not cache access",async()=>{
 const {call}=fixture();
 const response=await worker.fetch(new Request("https://example.test/sprint/portal"),{SPRINT_ENV:"staging"});
 assert.equal(response.status,200);
 assert.match(response.headers.get("cache-control")??"",/no-store/i);
 assert.match(await response.text(),/sprint/i);
});
