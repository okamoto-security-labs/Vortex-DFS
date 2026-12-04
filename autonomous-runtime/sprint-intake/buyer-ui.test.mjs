import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { runInNewContext } from "node:vm";
import { test } from "node:test";
import { buyerPortal } from "./buyer-ui.mjs";

const base = "https://stage.example.com/sprint/portal";
const env = { SPRINT_ENV: "staging" };
const token = "abcdef1234567890FixtureToken";
const response = body => Response.json(body);

async function browser(fetchImpl = async () => response({ state: "paid" })) {
  const res = await buyerPortal(new Request(base), env);
  const page = await res.text();
  const script = page.match(/<script>([\s\S]*?)<\/script>/)[1];
  const elements = new Map();
  const pageEvents = {};
  function el(id) {
    if (!elements.has(id)) elements.set(id, { value: "", hidden: true, checked: false, textContent: "", handlers: {},
      addEventListener(name, fn) { this.handlers[name] = fn; },
      set innerHTML(value) { assert.fail("HTML sink used"); }
    });
    return elements.get(id);
  }
  const calls = [];
  runInNewContext(script, {
    document: { getElementById: el }, AbortController,
    fetch: (path, opts) => { calls.push({ path, opts }); return fetchImpl(path, opts); },
    addEventListener: (name, handler) => { pageEvents[name] = handler; }
  });
  function click(id, name = "click") {
    let prevented = false;
    const result = el(id).handlers[name]({ preventDefault() { prevented = true; } });
    if (name === "submit") assert.equal(prevented, true);
    return result;
  }
  async function open(id = "sprint_987", supplied = token) {
    el("case").value = id;
    el("token").value = supplied;
    await click("open-case", "submit");
  }
  return { res, page, script, calls, el, click, open, pageEvents };
}

test("exact path, GET only, staging only, never consumes query secrets", async () => {
  const url = "https://stage.example.com/sprint/buyer/sprint_987";
  assert.equal(await buyerPortal(new Request(url), env), null);
  for (const [request, vars] of [
    [new Request(base), { SPRINT_ENV: "production" }],
    [new Request(base, {method: "POST"}), env],
    [new Request(base + "?token=not-accepted"), env]
  ]) {
    const r = await buyerPortal(request, vars);
    assert.equal(r.status, 404);
    assert.equal(await r.text(), "");
  }
});

test("isolated CSP hash, no cache or referrer, synthetic wording", async () => {
  const { res, page, script } = await browser();
  const expected = createHash("sha256").update(script).digest("base64");
  const csp = res.headers.get("content-security-policy");
  assert.ok(csp.includes("'sha256-" + expected + "'"));
  assert.match(csp, /default-src 'none'.*connect-src 'self'.*form-action 'none'; frame-ancestors 'none'/);
  assert.equal(res.headers.get("cache-control"), "private, no-store");
  assert.equal(res.headers.get("referrer-policy"), "no-referrer");
  assert.match(page, /Staging only/);
  assert.match(page, /not an email confirmation/);
  assert.doesNotMatch(page, /localStorage|sessionStorage|document\.cookie|URLSearchParams|location\.hash|console\./);
});

test("credentials are absent from URLs and form body, token cleared then held in memory", async () => {
  const b = await browser();
  await b.open();
  assert.equal(b.el("token").value, "");
  assert.equal(b.el("case").value, "");
  assert.equal(b.el("actions").hidden, false);
  const { path, opts } = b.calls[0];
  assert.equal(path, "/sprint/buyer/sprint_987");
  assert.equal(opts.headers.Authorization, "Bearer " + token);
  assert.equal(opts.body, undefined);
  assert.equal(opts.credentials, "omit");
  assert.equal(opts.redirect, "error");
  assert.equal(opts.cache, "no-store");
  assert.match(b.el("status").textContent, /payment verified/);
});

test("only synthetic, explicitly authorized intake matches API contract", async () => {
  const b = await browser(path => response(path.endsWith("/intake") ? {result:"intake_received"} : {state:"paid"}));
  await b.open();
  b.el("reference").value = "fixture-v1";
  await b.click("intake", "submit");
  assert.equal(b.calls.length, 1);
  b.el("authorized").checked = true;
  await b.click("intake", "submit");
  const { path, opts } = b.calls[1];
  assert.equal(path, "/sprint/buyer/sprint_987/intake");
  assert.equal(opts.method, "POST");
  assert.deepEqual(JSON.parse(opts.body), { authorized:true, synthetic_reference:"fixture-v1" });
  assert.equal(b.el("status").textContent, "Synthetic intake received.");
});

test("report is literal text, not markup; lock clears case and blocks further calls", async () => {
  const fixture = "<img src=x onerror=alert(1)> <script>untrusted</script>";
  const b = await browser(path => response(path.endsWith("/report") ? { report:fixture,version:2 } : {state:"report_ready"}));
  await b.open();
  await b.click("report-button");
  assert.equal(b.el("report").textContent, fixture);
  assert.match(b.el("status").textContent, /version 2/);
  b.click("lock");
  assert.equal(b.el("report").textContent, "");
  assert.equal(b.el("actions").hidden, true);
  await b.click("report-button");
  assert.equal(b.calls.length, 2);
});

test("invalid ID does not fetch; stale response cannot redraw after page hides", async () => {
  let resolve;
  const b = await browser(() => new Promise(r => { resolve = r; }));
  await b.open("../other");
  assert.equal(b.calls.length, 0);
  const waiting = b.open();
  b.pageEvents.pagehide();
  resolve(response({state:"delivered"}));
  await waiting;
  assert.equal(b.el("actions").hidden, true);
  assert.equal(b.calls[0].opts.signal.aborted, true);
});

