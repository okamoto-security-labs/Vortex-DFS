import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import runtime from "../src/index.js";

function createQueue() {
  const sqlite = new DatabaseSync(":memory:");
  sqlite.exec(readFileSync(new URL("../migrations/0001_init.sql", import.meta.url), "utf8"));
  const statement = (sql, args = []) => ({
    bind: (...args) => statement(sql, args),
    all: async () => ({ results: sqlite.prepare(sql).all(...args) }),
    run: () => sqlite.prepare(sql).run(...args),
  });
  const DB = {
    prepare: statement,
    batch: async statements => {
      sqlite.exec("BEGIN");
      try {
        const results = statements.map(query => query.run());
        sqlite.exec("COMMIT");
        return results;
      } catch (error) {
        sqlite.exec("ROLLBACK");
        throw error;
      }
    },
  };
  return { sqlite, DB };
}

async function tick(env) {
  let work;
  await runtime.scheduled({ scheduledTime: Date.now() }, env, { waitUntil: promise => { work = promise; } });
  await work;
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
    assert.ok(request.signal instanceof AbortSignal);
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
