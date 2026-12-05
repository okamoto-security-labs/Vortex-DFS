import {test} from "node:test";
import assert from "node:assert/strict";
import {DatabaseSync} from "node:sqlite";
import {readFileSync} from "node:fs";
import {createHmac,createHash} from "node:crypto";
import worker from "./staging.mjs";
const admin="a".repeat(64), other="b".repeat(64), hook="whsec_fulfillment_fixture";
function fixture() {
  const db=new DatabaseSync(":memory:");
  for(const f of ["schema.sql","fulfillment.sql","refund.sql","confirmation.sql"])db.exec(readFileSync(new URL(f,import.meta.url),"utf8"));
  const env={SPRINT_ENV:"staging",SPRINT_SANDBOX_ACCOUNT:"acct_FixtureSandbox",SPRINT_INTAKE_DB:{async batch(stmts){db.exec("BEGIN"); try {const out=[];for(const m of stmts)out.push(await m.run());db.exec("COMMIT");return out;}catch(e){db.exec("ROLLBACK");throw e;}},prepare(q){return {bind(...p){return {
    async run(){return {success:true,meta:db.prepare(q).run(...p)};},
    async first(){return db.prepare(q).get(...p)??null;}
  };}};}},SPRINT_ADMIN_TOKEN:admin,SPRINT_WEBHOOK_SECRET:hook,SPRINT_PAYMENT_LINK:"plink_Original"};
  const call=async(path,key,data,headers={})=>{
    const req=new Request("https://example.test"+path,{method:data===undefined?"GET":"POST",
      headers:{Authorization:"Bearer "+key,...headers},...(data===undefined?{}:{body:JSON.stringify(data)})});
    const r=await worker.fetch(req,env,env.fixtureContext);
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
  env.SPRINT_INTAKE_DB.withSession=(mode)=>{ assert.equal(mode,"first-primary"); return env.SPRINT_INTAKE_DB; };
  return {db,call,approve,stripe,refund,env};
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


const sendPath="/sprint/ops/confirm-payment-test";
function mailFixture(handler) {
  const f=fixture(), messages=[];
  f.env.SPRINT_CONFIRM_TEST_TO="owner@example.test";
  f.env.SPRINT_EMAIL={async send(msg){messages.push(msg); return handler ? handler(msg) : {messageId:"provider-result"};}};
  const enable=()=>{ f.env.SPRINT_CONFIRM_ENABLED="verified-test-only"; };
  const confirm=(id,extra={})=>{ f.env.SPRINT_CONFIRM_CASE_ID ??= id; return f.call(sendPath,admin,{id,approved_test_send:true,...extra}); };
  const settle=async()=>{
    const c=await f.approve();
    assert.equal((await f.call("/sprint/ops/bind",admin,{id:c.id,checkout_id:"cs_test_Case1"})).status,200);
    assert.equal((await f.stripe(c.id)).data.result,"case_paid");
    return c;
  };
  return {...f,messages,enable,confirm,settle};
}

test("confirmation stays off by default, outside staging, and without operator approval",async()=>{
  const f=mailFixture(), {id}=await f.settle();
  assert.equal((await f.confirm(id)).status,503);
  f.enable();
  assert.equal((await f.call(sendPath,other,{id,approved_test_send:true})).status,404);
  assert.equal((await f.confirm(id,{approved_test_send:false})).status,400);
  f.env.SPRINT_ENV="production";
  assert.equal((await f.confirm(id)).status,503);
  assert.equal(f.messages.length,0);
});

test("only one email to the configured inbox after signed checkout; message contains no access data",async()=>{
  const f=mailFixture();
  f.enable();
  const {id,buyer_token}=await f.settle();
  assert.equal((await f.stripe(id)).data.result,"duplicate");
  assert.equal(f.messages.length,0);
  const results=await Promise.all([f.confirm(id,{to:"other@example.test"}),f.confirm(id)]);
  assert.ok(results.some(x=>x.data.result==="provider_accepted"),JSON.stringify(results));
  assert.equal((await f.confirm(id)).data.result,"provider_accepted");
  assert.equal(f.messages.length,1);
  assert.equal(f.db.prepare("SELECT provider_id FROM sprint_test_confirmation").get().provider_id,"provider-result");
  const [m]=f.messages;
  assert.equal(m.to,"owner@example.test");
  assert.equal(m.from.email,"sprint@mail-staging.vortexdfs.com");
  assert.ok(m.subject.startsWith("[TEST]"));
  assert.match(m.text,/No money was charged/);
  assert.match(m.text,/workers\.dev\/sprint\/portal/);
  for(const v of [id,buyer_token,admin,"cs_test_Case1"]) assert.ok(!m.text.includes(v));
});

test("unpaid, held, expired and refunded cases do not notify",async()=>{
  for(const state of ["unpaid","held","expired","refunded"]){
    const f=mailFixture(); f.enable();
    const {id}=state==="unpaid"?await f.approve():await f.settle();
    if(state==="held") await f.call("/sprint/ops/hold",admin,{id});
    if(state==="expired") f.db.exec("UPDATE sprint_cases SET buyer_expires=0");
    if(state==="refunded") assert.equal((await f.refund()).data.result,"refund_recorded");
    assert.equal((await f.confirm(id)).status,409,state);
    assert.equal(f.messages.length,0,state);
  }
});

test("provider timeout after attempt is recorded for reconciliation, never retried",async()=>{
  const f=mailFixture(()=>{throw Error("provider timeout");});
  f.enable();
  const {id}=await f.settle();
  assert.equal((await f.confirm(id)).data.result,"needs_reconciliation");
  assert.equal((await f.confirm(id)).data.result,"needs_reconciliation");
  assert.equal(f.messages.length,1);
});

test("refund written after claim but before send cancels the attempt",async()=>{
  const f=mailFixture(); f.enable();
  const {id}=await f.settle();
  f.db.exec(`CREATE TRIGGER fixture_refund AFTER INSERT ON sprint_test_confirmation BEGIN
    INSERT INTO sprint_refund_ledger VALUES ('acct_FixtureSandbox','evt_Race','pi_Case1','ch_Test',100,1);
  END`);
  assert.equal((await f.confirm(id)).data.result,"canceled");
  assert.equal(f.messages.length,0);
});

test("signed checkout enqueues the pinned test case once without manual dispatch",async()=>{
  const f=mailFixture(); f.enable();
  const tasks=[];
  f.env.fixtureContext={waitUntil(job){tasks.push(job);}};
  const c=await f.approve(), otherCase=await f.approve();
  f.env.SPRINT_CONFIRM_CASE_ID=c.id;
  await f.call("/sprint/ops/bind",admin,{id:c.id,checkout_id:"cs_test_Case1"});
  await f.call("/sprint/ops/bind",admin,{id:otherCase.id,checkout_id:"cs_test_Other"});
  assert.equal((await f.stripe(otherCase.id,"cs_test_Other",{payment_intent:"pi_Other"})).data.result,"case_paid");
  assert.equal((await f.stripe(c.id,"cs_test_Case1",{payment_status:"unpaid"})).data.result,"ignored");
  assert.equal(tasks.length,0);
  assert.equal((await f.stripe(c.id)).data.result,"case_paid");
  assert.equal((await f.stripe(c.id)).data.result,"duplicate");
  await Promise.all(tasks);
  assert.equal(f.messages.length,1);
  assert.equal(f.db.prepare("SELECT state FROM sprint_test_confirmation WHERE case_id=?").get(c.id).state,"provider_accepted");
  assert.equal((await f.confirm(otherCase.id)).status,409);
  assert.equal(f.messages.length,1);
});
