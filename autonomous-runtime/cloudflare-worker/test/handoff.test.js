import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import runtime from "../src/index.js";

function createQueue({ failAudit = false } = {}) {
  const sqlite = new DatabaseSync(":memory:");
  sqlite.exec(readFileSync(new URL("../migrations/0001_init.sql", import.meta.url), "utf8"));
  let shouldFailAudit = failAudit;
  const statement = (sql, args = []) => ({
    bind: (...args) => statement(sql, args),
    all: async () => ({ results: sqlite.prepare(sql).all(...args) }),
    first: async () => sqlite.prepare(sql).get(...args) ?? null,
    run: async () => {
      if (shouldFailAudit && /^INSERT INTO audit/.test(sql.trim())) throw new Error("injected audit failure");
      const result = sqlite.prepare(sql).run(...args);
      return { meta: { changes: Number(result.changes), last_row_id: Number(result.lastInsertRowid) } };
    },
  });
  const DB = {
    prepare: statement,
    batch: async statements => {
      sqlite.exec("BEGIN");
      try {
        const results = [];
        for (const query of statements) results.push(await query.run());
        sqlite.exec("COMMIT");
        return results;
      } catch (error) {
        sqlite.exec("ROLLBACK");
        throw error;
      }
    },
  };
  return { sqlite, DB, setAuditFailure: value => { shouldFailAudit = value; } };
}

async function tick(env) {
  let work;
  await runtime.scheduled({ scheduledTime: Date.now() }, env, { waitUntil: promise => { work = promise; } });
  await work;
}

async function signedEventRequest(eventId, data, secret) {
  const timestamp = String(Math.floor(Date.now() / 1000));
  const raw = new TextEncoder().encode(JSON.stringify(data));
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const prefix = new TextEncoder().encode(timestamp + "." + eventId + ".");
  const message = new Uint8Array(prefix.length + raw.length);
  message.set(prefix); message.set(raw, prefix.length);
  const signature = "sha256=" + [...new Uint8Array(await crypto.subtle.sign("HMAC", key, message))]
    .map(value => value.toString(16).padStart(2, "0")).join("");
  return new Request("https://runtime.test/v1/events", { method: "POST", headers: {
    "content-type": "application/json", "x-event-id": eventId, "x-event-timestamp": timestamp, "x-event-signature": signature,
  }, body: raw });
}

test("Revenue saves an outreach draft and Engineering queues one separate DevOps review", async () => {
  const { sqlite, DB } = createQueue();
  sqlite.exec(`INSERT INTO jobs (id,kind,payload,agent,status,created_at,updated_at)
    VALUES ('github-ci-123-1','ci.failed','{"exit_code":1}','engineering','queued',0,0)`);
  sqlite.exec(`INSERT INTO jobs (id,kind,payload,agent,status,created_at,updated_at)
    VALUES ('prospect-1','revenue.prospect','{"company":"Example","need":"reliable agent audit"}','revenue','queued',0,0)`);
  const calls = [];
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (_url, request) => {
    const task = JSON.parse(JSON.parse(request.body).messages[1].content);
    calls.push(task);
    return Response.json({ choices: [{ message: { content: JSON.stringify({
      action: task.action, summary: "Review the supplied evidence", steps: ["Inspect evidence"],
      ...(task.action === "draft_outreach" && { draft: { subject: "Agent audit", body: "Could we discuss your audit requirements?" } }),
    }) } }] });
  };
  try {
    const env = { DB, LLM_BASE_URL: "https://llm.example", LLM_MODEL: "test", LLM_API_KEY: "test" };
    await tick(env);
    await tick(env);
    assert.deepEqual(calls.map(task => task.agent), ["revenue", "engineering", "devops"]);
    assert.equal(calls[2].evidence.fields.parent_job, "github-ci-123-1");
    assert.match(calls[2].evidence.source, /unverified/);
    const jobs = sqlite.prepare("SELECT id,status,result FROM jobs ORDER BY id").all();
    assert.equal(jobs.length, 3);
    assert.deepEqual(JSON.parse(jobs[2].result).sales_draft, {
      subject: "Agent audit", body: "Could we discuss your audit requirements?", status: "ready_for_review",
    });
    assert.equal(JSON.parse(jobs[2].result).external_execution, false);
    assert.equal(JSON.parse(jobs[0].result).follow_up_job, jobs[1].id);
    assert.ok(jobs.every(job => job.status === "planned"));
    assert.equal(sqlite.prepare("SELECT COUNT(*) AS n FROM audit WHERE detail LIKE 'handoff:%'").get().n, 1);
  } finally {
    globalThis.fetch = originalFetch;
    sqlite.close();
  }
});

test("event acceptance and ingress audit are atomic; duplicates repair missing queue audits", async () => {
  const { sqlite, DB, setAuditFailure } = createQueue({ failAudit: true });
  const secret = "webhook-secret-for-test-only";
  const event = { kind: "growth.request", payload: { topic: "audit retention" } };
  const env = { DB, RUNTIME_WEBHOOK_SECRET: secret };
  try {
    await assert.rejects(runtime.fetch(await signedEventRequest("atomic-event", event, secret), env), /injected audit failure/);
    assert.equal(sqlite.prepare("SELECT COUNT(*) AS n FROM jobs").get().n, 0);
    assert.equal(sqlite.prepare("SELECT COUNT(*) AS n FROM audit").get().n, 0);

    setAuditFailure(false);
    const accepted = await runtime.fetch(await signedEventRequest("atomic-event", event, secret), env);
    assert.equal(accepted.status, 202);
    assert.equal(sqlite.prepare("SELECT COUNT(*) AS n FROM jobs").get().n, 1);
    assert.equal(sqlite.prepare("SELECT COUNT(*) AS n FROM audit WHERE job=? AND detail='queued'").get("atomic-event").n, 1);

    const duplicate = await runtime.fetch(await signedEventRequest("atomic-event", event, secret), env);
    assert.equal(duplicate.status, 202);
    assert.equal((await duplicate.json()).duplicate, true);
    assert.equal(sqlite.prepare("SELECT COUNT(*) AS n FROM audit WHERE job=? AND detail='queued'").get("atomic-event").n, 1);

    sqlite.prepare("INSERT INTO jobs(id,kind,payload,agent,status,created_at,updated_at,event_timestamp) VALUES(?,?,?,?,?,?,?,?)")
      .run("legacy-orphan", "growth.request", JSON.stringify(event.payload), "growth", "queued", 0, 0, Math.floor(Date.now() / 1000));
    const repaired = await runtime.fetch(await signedEventRequest("legacy-orphan", event, secret), env);
    assert.equal(repaired.status, 202);
    assert.equal((await repaired.json()).duplicate, true);
    assert.equal(sqlite.prepare("SELECT COUNT(*) AS n FROM audit WHERE job=? AND detail='queued'").get("legacy-orphan").n, 1);
  } finally {
    sqlite.close();
  }
});

test("cron recovers expired claims once, even while the LLM is unconfigured", async () => {
  const { sqlite, DB } = createQueue();
  try {
    const seed = sqlite.prepare(`INSERT INTO jobs(id,kind,payload,agent,status,lease,lease_until,attempts,created_at,updated_at)
      VALUES (?, 'research.request', '{}', 'research', 'running', 'old-worker', ?, ?, 0, 0)`);
    seed.run("retry", 1, 1);
    seed.run("exhausted", 1, 3);
    seed.run("active", Date.now() / 1000 + 300, 2);
    await tick({ DB });
    await tick({ DB });
    const job = sqlite.prepare("SELECT status,lease,result FROM jobs WHERE id=?");
    assert.equal(job.get("retry").status, "queued");
    assert.equal(job.get("retry").lease, null);
    assert.equal(job.get("exhausted").status, "failed");
    assert.equal(job.get("exhausted").lease, null);
    assert.equal(JSON.parse(job.get("exhausted").result).reason, "lease_expired_attempt_limit");
    assert.equal(job.get("active").status, "running");
    assert.deepEqual(sqlite.prepare("SELECT detail FROM audit ORDER BY detail").all().map(row => row.detail),
                     ["lease_expired:failed", "lease_expired:requeued"]);
  } finally {
    sqlite.close();
  }
});
