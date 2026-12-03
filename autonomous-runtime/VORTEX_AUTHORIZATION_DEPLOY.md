# Cloudflare Vortex authorizer deployment

This adds a separate Cloudflare Worker that implements the Vortex policy contract used for the single read-only runtime evidence tool. It is a small edge authorization adapter in this repository; it is not the original Rust Vortex DFS service. It shares the existing `okamoto-runtime` D1 database and creates only the additive `vortex_authorization_audit` table. It does not change Vortex Sales or its database.

## Prerequisites

- Wrangler is installed and already authenticated in the local terminal with `npx wrangler login`.
- From `cloudflare-worker/`, `wrangler.toml` exists and points to the existing `okamoto-runtime` D1 database. Do not create a second database.
- The Gemini, webhook, and admin secrets already configured for the runtime remain in Cloudflare and are not read or printed by the script.

## Deploy and connect

After pulling the latest branch, run:

```sh
cd ~/Vortex-DFS
git pull --ff-only origin codex/okamoto-autonomous-runtime-v1
cd autonomous-runtime/cloudflare-worker
bash deploy-vortex-authorizer.sh
```

The script applies any pending additive D1 migrations, generates a fresh scoped credential locally, uploads it as Cloudflare Worker secrets via stdin, deploys the separate authorizer, configures the existing runtime Worker to call it, redeploys that runtime, then checks both health endpoints. The generated credential is never printed or committed. The script does not read, replace, or display other Worker secrets.

Expected health responses are JSON with `status: "ok"`; the runtime response should also report `vortex_configured: true`. A successful deploy should expose the authorizer URL at `https://vortex-dfs-runtime-authorizer.<account-subdomain>.workers.dev`. The main runtime remains at its existing Worker URL.

## Authorization contract

The adapter accepts only the `AgentToolExecution` operation and requires a bearer client with the `agent:tool:execute` scope, valid payload integrity, fresh telemetry, consistent behavior, and explicit approval context. It writes a D1 audit record before returning a permit. It returns `AUDIT / AUDIT_REQUIRED` for a permitted request; the main Worker is configured to accept only that exact audited result or a policy-matched explicit `ALLOW`. Any other outcome, mismatch, missing credential, bad response, unavailable authorizer, or audit write failure denies the read tool.

The currently exposed tool returns a bounded evidence summary derived from the authenticated event. It does not execute shell commands, change code, send email, deploy application changes, or contact prospects. The event values remain labeled as unverified source claims. No arbitrary LLM-selected tools are accepted.

## Validation

The repository's Cloudflare Worker suite includes the existing ingress, schema, and HMAC tests plus policy and caller decision tests for authorization, missing scope, failed evidence, unsupported operations, and fail-closed decisions. It was run from the branch with Node's test runner: 10 tests passed, 0 failed. The deployment script also passes `bash -n`. This checks code and script syntax; the deployment script checks both health endpoints after publishing from the authenticated account.


## Run a real authorization smoke test

With the same local shell variables already used by the sender and report commands (`RUNTIME_WEBHOOK_SECRET` and `RUNTIME_ADMIN_TOKEN`), run this after deployment:

```sh
cd ~/Vortex-DFS
git pull --ff-only origin codex/okamoto-autonomous-runtime-v1
cd autonomous-runtime/cloudflare-worker
bash smoke-vortex-e2e.sh
```

The script submits a new signed research event, waits for the scheduled Gemini plan, explicitly approves only the bounded read-only evidence summarizer, checks that the decision matches the Vortex policy ID and version, and confirms the runtime audit row. It prints no credential. It exits nonzero if planning, authorization, or audit verification fails. Do not paste secret values into chat; the JSON result and event ID are enough to share for diagnosis.


## Production verification (2026-12-02)

The authenticated deployment transcript and smoke test confirmed the following:

| Item | Evidence |
| --- | --- |
| Source commit | `6fb1b22f6dd6008d8c8bfe076dfcd4d868b0d4a0` |
| Runtime Worker version | `11438670-45eb-433c-90ab-c6b0d0815c38` |
| Runtime | https://okamoto-autonomous-runtime.gugaokamoto1.workers.dev/healthz |
| Vortex policy adapter | https://vortex-dfs-runtime-authorizer.gugaokamoto1.workers.dev/health |
| Deployment | Wrangler listed the `VORTEX_AUTHORIZER` service binding, existing D1 database, and one-minute cron |
| Tests before deployment | 10 passed, 0 failed |
| Signed research event | `vortex-e2e-ff848da747be4d37a9422f729633e7ff`, HTTP 202 |
| Scheduled plan | `planned`, using `gemini-3.5-flash-lite` |
| Authorized read | `executed: true`, `AUDIT / AUDIT_REQUIRED`, policy `runtime.agent_tool_execution` version `0.1.0` |
| Decision trace | `7c98dc9d-e962-4731-b9b6-3e6bce2ce510` |
| Runtime audit | `Runtime audit: verified` |

The deployed runtime processed a real signed event and executed the bounded evidence summarizer after explicit admin approval and a decision from the separate Vortex policy adapter. Its cron processes incoming jobs without an open terminal. This run did not exercise engineering changes, rollback, live commercial integrations, or the native Vortex DFS backend. Billing was not measured by the smoke test.

For the existing deployment, publish only the runtime with `bash deploy-vortex-authorizer.sh --runtime-only`, then run `bash smoke-vortex-e2e.sh`. The runtime-only path adds the service binding to the local configuration and uses the authorizer and credentials already deployed.


## Engineering CI intake deployment (2026-12-02)

- Deployed source: `4aa20d610eb895f0821d75084bd49bb929090538`.
- Cloudflare runtime version: `d9264efc-6ac3-40d0-8926-8e8b1a8cb4dc`.
- Wrangler deployed with `--var GITHUB_CI_POLL:true` and listed the D1 database, Vortex service binding, and one-minute cron.
- The collector checks at minute 00 and 30 UTC for recent failures in the `main` push workflow. A real GitHub failure reaching the Engineering queue is still unverified in production. The earlier authorization smoke test was run on the previous runtime version.
- Preserve `GITHUB_CI_POLL = "true"` in the runtime's ignored local `wrangler.toml` under `[vars]`, or pass `--var GITHUB_CI_POLL:true` when deploying.


## Engineering to DevOps handoff deployment (2026-12-02)

- Deployed source: `23d3a827f88e09143a2d5a82166b0a1a6576595f`.
- Cloudflare runtime version: `824229ad-1b9d-4c7a-8a5a-0dce66774eb1`.
- Wrangler listed the existing D1 database, Vortex service binding, Gemini configuration, CI polling flag, and one-minute cron.
- Local code validation: 11 tests passed, including the handoff with SQLite and a simulated LLM response.
- Live CI check: the GitHub Actions API returned no eligible failure within the collector's 24-hour window. The most recent failed push workflow on `main` returned by the API was run `31854494593`, updated on `2026-08-15T00:45:48Z`. The production handoff still needs a qualifying event and confirmation from the runtime's protected report.


## Revenue draft deployment (2026-12-02)

- Deployed source: `570640d30fb41e50c0f654a97b552746b1e28a91`.
- Cloudflare runtime version: `9981a996-dfd2-43bc-a55f-96f6a84ce45e`.
- Wrangler reported a successful deployment, one-minute cron, the existing D1 database and Vortex service binding, and the CI polling variable.
- Local validation: 12 tests passed with a simulated provider. The production transcript confirms deployment only. A signed lead event and Gemini-generated `sales_draft` in `/v1/report` still need to be verified. Vortex Sales delivery and pipeline integration remain pending.


### Revenue production smoke test

Event `revenue-smoke-1796247576` was submitted with a test company and returned HTTP 202. The authenticated production report subsequently showed `planned` with a populated subject and body and `sales_draft.status = ready_for_review`. This confirms signed intake, cron processing, live provider draft generation, and readback through the admin report. The test did not send a message, ingest a live lead from Vortex Sales, or record a sale.


### Revenue draft for a public prospect

The signed event `sales-n8n-mcp-20261202` returned HTTP 202. A subsequent authorized report showed `planned`, a draft subject and body, and `ready_for_review`. This was an outbound prospect selected from public product documentation. It was not an inbound assessment request, authorized contact, sent message, or sale. The draft exposed internal first-sale language, so the prompt was clarified to exclude it from recipient-facing copy. This prompt change is separate from the deployed result.
