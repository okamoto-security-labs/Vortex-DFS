const REPOSITORY = "okamoto-security-labs/Vortex-DFS";
const LOOKBACK_MS = 24 * 60 * 60 * 1000;
const MAX_RUNS = 5;

export async function readMainCIFailures(now, request = fetch) {
  const url = new URL(`https://api.github.com/repos/${REPOSITORY}/actions/workflows/ci.yml/runs`);
  url.search = new URLSearchParams({
    branch: "main",
    event: "push",
    status: "failure",
    per_page: String(MAX_RUNS),
  }).toString();
  const response = await request(url, {
    headers: { accept: "application/vnd.github+json", "user-agent": "okamoto-autonomous-runtime" },
    redirect: "error",
    signal: AbortSignal.timeout(5000),
  });
  if (!response.ok) throw new Error(`GitHub CI HTTP ${response.status}`);
  const { workflow_runs: runs } = await response.json();
  if (!Array.isArray(runs)) throw new Error("Invalid GitHub CI response");

  const events = [];
  for (const run of runs.slice(0, MAX_RUNS)) {
    if (run?.head_branch !== "main" || run.event !== "push" || run.conclusion !== "failure") continue;
    if (![run.id, run.run_attempt].every(value => Number.isSafeInteger(value) && value > 0)) continue;
    if (typeof run.head_sha !== "string" || !/^[0-9a-f]{40}$/.test(run.head_sha)) continue;
    const updated = Date.parse(run.updated_at);
    if (!Number.isFinite(updated) || updated < now - LOOKBACK_MS || updated > now) continue;
    events.push({
      id: `github-ci-${run.id}-${run.run_attempt}`,
      payload: {
        exit_code: 1,
        log: `GitHub Actions reported failure for main commit ${run.head_sha}, attempt ${run.run_attempt}. Exit code 1 denotes a workflow failure here; process exit codes were not collected. Run: https://github.com/${REPOSITORY}/actions/runs/${run.id}/attempts/${run.run_attempt}`,
      },
    });
  }
  return events;
}
