import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import runtime from "../src/index.js";

test("a planned CI failure queues one separate DevOps review", async () => {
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
  sqlite.exec(`INSERT INTO jobs (id,kind,payload,agent,status,created_at,updated_at)
    VALUES ('github-ci-123-1','ci.failed','{"exit_code":1}','engineering','queued',0,0)`);
  const calls = [];
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (_url, request) => {
    const task = JSON.parse(JSON.parse(request.body).messages[1].content);
    calls.push(task);
    return Response.json({ choices: [{ message: { content: JSON.stringify({
      action: task.action, summary: "Review the failing checks", steps: ["Inspect CI metadata"],
    }) } }] });
  };
  try {
    const env = { DB, LLM_BASE_URL: "https://llm.example", LLM_MODEL: "test", LLM_API_KEY: "test" };
    const tick = async () => {
      let work;
      await runtime.scheduled({ scheduledTime: Date.now() }, env, { waitUntil: promise => { work = promise; } });
      await work;
    };
    await tick();
    await tick();
    assert.deepEqual(calls.map(task => task.agent), ["engineering", "devops"]);
    assert.equal(calls[1].evidence.fields.parent_job, "github-ci-123-1");
    assert.match(calls[1].evidence.source, /unverified/);
    const jobs = sqlite.prepare("SELECT id,status,result FROM jobs ORDER BY id").all();
    assert.equal(jobs.length, 2);
    assert.equal(JSON.parse(jobs[0].result).follow_up_job, jobs[1].id);
    assert.ok(jobs.every(job => job.status === "planned"));
    assert.equal(sqlite.prepare("SELECT COUNT(*) AS n FROM audit WHERE detail LIKE 'handoff:%'").get().n, 1);
  } finally {
    globalThis.fetch = originalFetch;
    sqlite.close();
  }
});
