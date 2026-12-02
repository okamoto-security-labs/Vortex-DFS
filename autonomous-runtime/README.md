# Okamoto Autonomous Runtime

Persistent, event-driven planning service for Okamoto Security Labs. This service is isolated from Vortex DFS and Vortex Sales. It does not send email, change production systems, merge code, or deploy patches.

## What is operational in this implementation

- A continuously running HTTP service with a SQLite WAL queue, idempotent event IDs, bounded retries, leases, recovery after worker restarts, and an audit trail.
- Six named specialist agents: Engineering, Revenue, Growth, Research, Security, and DevOps. Each event is routed to a fixed agent/action allowlist.
- OpenAI-compatible LLM inference. Google Gemini and a loopback Ollama server are supported by configuration; the application sends bounded prompts and accepts JSON plans only.
- Read-only evidence summarizers for funnel counts, CI fields, security alerts, service health, and research/content requests. Inbound payload values are authenticated and still labeled as unverified evidence.
- Authenticated inter-agent handoffs. A message is stored durably and shown to the receiving agent as untrusted context.
- Signed webhook ingress with a five-minute timestamp window, constant-time HMAC comparison, duplicate detection, request limits, queue limits, and sensitive-field rejection.
- Admin-protected report endpoint. Health checks expose configuration booleans only.
- A separate Cloudflare Vortex policy adapter for `POST /v1/evaluate`. The adapter writes a D1 decision audit before permitting the bounded read-only tool, and the caller accepts only policy-matched `AUDIT / AUDIT_REQUIRED` or explicit `ALLOW`. Network errors, redirects, audit failures, mismatched policy, and rejections fail closed.
- A separately admin-authenticated `POST /v1/tools/execute` endpoint for one bounded read-only evidence summarizer. It requires explicit `approval_context_complete: true`, an event accepted with a valid recent webhook signature, schema-valid evidence, and a policy-matched Vortex permit.
- A Docker image running as a non-root user, health check, and Railway service configuration. Persistent SQLite storage requires an attached persistent volume at `/data`.
- A Cloudflare Workers + D1 variant with a once-per-minute queue worker, signed ingress, the same six agent roles, Gemini-compatible planning, durable D1 audit/job tables, inter-agent handoffs, and the fail-closed Vortex authorization path.

## Explicit limits

The LLM produces plans; it cannot issue tool calls. The included engineering agent does not make a branch, run candidate code, commit, merge, or roll back. The Vortex edge policy adapter and its D1 audit migration are implemented and unit-tested, but they are not yet deployed, so no live authorization decision has been observed. The adapter is connected only to one read-only evidence tool. No email is sent and no prospect is contacted.

The event “tools” summarize fields supplied by a signed integration. They do not independently fetch GitHub, Cloudflare, Railway, Zoho, or CRM data. The system must not describe a plan as completed work.

## Zero-cost deployment target

The Cloudflare Worker variant is the intended $0 deployment path. Cloudflare's current Workers Free allowance includes 100,000 requests/day and up to five Cron Triggers per account. D1 Free includes 5 million rows read/day, 100,000 rows written/day, 5 GB total storage, and 10 databases. On the free plan, exceeding the daily D1 quota blocks further queries rather than silently switching to paid usage; monitor storage and account plan before deployment. See the official [Workers limits](https://developers.cloudflare.com/workers/platform/limits/) and [D1 pricing](https://developers.cloudflare.com/d1/platform/pricing/).

The Cloudflare runtime and separate Vortex policy adapter code and D1 migration are in `cloudflare-worker/` and `vortex-authorizer/`. `wrangler.toml.example` is a template; the existing Worker and D1 IDs are kept in local ignored config. The runtime and LLM have been deployed and exercised with a real event; the Vortex adapter is not yet deployed against the Cloudflare account. Use [the deployment guide](VORTEX_AUTHORIZATION_DEPLOY.md) and its one-command script to finish that link. The Python/Docker service is for local development or a host with durable storage; Railway is not selected for $0 operation because its current Free offer becomes paid after the trial.

### Deploy through GitHub Actions

The repository has a manual workflow at `.github/workflows/okamoto-runtime-deploy.yml`. It runs both test suites before applying the D1 migration and deploying. It does not run on every push.

To keep the deployment token least-privileged, first create an empty Worker named `okamoto-autonomous-runtime` and a D1 database named `okamoto-runtime` in the Cloudflare dashboard while confirming the account is on the Free plan. Creating a new Worker with an API token requires broad Workers Admin access; pre-creating it lets the pipeline use Worker-scoped Editor access instead. The workflow needs no R2 access.

Add these GitHub Actions repository variables:

- `CLOUDFLARE_ACCOUNT_ID`
- `CLOUDFLARE_D1_DATABASE_ID`
- `VORTEX_BASE_URL` — used by the runtime Worker for the separate authorizer URL; the deployment script configures it automatically.

Add these repository secrets:

- `CLOUDFLARE_API_TOKEN` — scoped to Editor for this Worker and D1 Edit for this database.
- `RUNTIME_WEBHOOK_SECRET` — a newly generated random secret.
- `RUNTIME_ADMIN_TOKEN` — a separate newly generated random secret.
- `GEMINI_API_KEY` — from Google AI Studio.
- `VORTEX_API_KEY` — the deployment script generates a fresh scoped client credential and stores it directly as a Worker secret; do not add it to the repository.

Then run **Actions → deploy-okamoto-runtime → Run workflow**. The workflow applies the checked-in D1 migration, deploys the Worker, and uploads configured secrets. Keep all secret values in GitHub's secret manager; do not place them in issues, commits, logs, or chat.

The account ID is shown in Cloudflare's account overview. The existing D1 ID is in the local `wrangler.toml`. The deployed marketing site `vortexdfs.com` is not the authorization API. No live Vortex authorization decision has been tested yet.

## Run locally

Python 3.12+, standard library only:

```sh
cd autonomous-runtime
python -m unittest discover -s tests -v
mkdir -p data
export RUNTIME_WEBHOOK_SECRET="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
export RUNTIME_ADMIN_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
export DATABASE_PATH=./data/runtime.db
export LLM_BASE_URL=https://generativelanguage.googleapis.com/v1beta/openai
export LLM_MODEL=gemini-2.5-flash
export LLM_API_KEY='set-this-in-your-shell-secret-store'
python app.py
```

Google AI Studio offers a no-cost API tier for some models, subject to current model availability and usage limits. Obtain a key from [Google AI Studio](https://aistudio.google.com/apikey); never put it in source control. On the free tier, Google may use submitted content to improve products, so only send sanitized, non-confidential evidence. Check current [Gemini API pricing and data terms](https://ai.google.dev/gemini-api/docs/pricing) before production use. API-tier access and model names can change.

An authenticated integration can submit an event with `sender.py`, which reads the HMAC secret from the environment and prints only the HTTP result:

```sh
export RUNTIME_URL=http://127.0.0.1:8080
python sender.py revenue.prospect --event-id prospect-001 --payload '{"company":"Example","need":"agent runtime security"}'
curl -H "Authorization: Bearer $RUNTIME_ADMIN_TOKEN" http://127.0.0.1:8080/v1/report
```

The sender and the server must use the same event secret. Never include credentials, private keys, or personal data in an event. Credential-like fields and strings are rejected before persistence. The event signature authenticates a sender; it does not prove that the event's claims are true.

The Docker container expects a mounted persistent volume at `/data`. For Railway, attach a volume to the service at `/data` before accepting production events. No Railway service or volume is created by this repository.

## Vortex DFS authorization

For the Cloudflare path, run `bash deploy-vortex-authorizer.sh` from `autonomous-runtime/cloudflare-worker`. It creates a fresh key with only `agent:tool:execute`, sets the HTTPS authorizer URL and credentials directly as Worker secrets, and deploys the adapter. The adapter records its decision before permitting execution and returns `AUDIT / AUDIT_REQUIRED` for a permitted request. The caller checks policy ID and version and still rejects incomplete evidence, policy rejection, outages, malformed responses, and redirects.

The runtime does not put the Vortex key into the LLM prompt, event store, report, or application logs.

To request one read-only summarizer, an authenticated operator must explicitly approve the event. The request is denied unless the signed event is still within the five-minute freshness window and Vortex returns a policy-matched audited permit:

```sh
curl -X POST http://127.0.0.1:8080/v1/tools/execute \
  -H "Authorization: Bearer $RUNTIME_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"event_id":"prospect-001","approval_context_complete":true}'
```

This approval authorizes only the selected local read-only summarizer; it does not authorize email, repository writes, code execution, or deployment.

## Persistence and recovery

Mount a durable volume at `/data` and set `DATABASE_PATH=/data/runtime.db`. SQLite uses WAL and full synchronous mode. Queued jobs survive process restarts; work claimed before a crash is returned to the queue after its lease expires, up to three attempts. Audit rows are application-level records, not immutable/WORM logs. Back up the volume and control access at the platform layer.

## Verification status

The automated suites use a stub LLM, local HTTP server, and Node's built-in test runner. They verify Python runtime behavior, Cloudflare-independent event logic, and HMAC ingress; they are not evidence of successful calls to Google, Vortex, Cloudflare, or a live production endpoint. Live external integration must be verified after credentials and deployment are configured.

## Queue commercial drafts from a qualified export

Use a UTF-8 CSV with the header `lead_id,company,need` and at most ten companies. Use a durable source identifier per lead and include only company-level facts suitable for the LLM provider. The importer hashes the source identifier, validates the entire batch before intake, and stops at the first failed request. Submitting the same unchanged row again uses the same runtime event ID. An edited row with the same ID may return a conflict. Keep the CSV outside the repository.

From `autonomous-runtime`, run `python3 import_sales_leads.py /path/to/qualified-leads.csv` to validate the batch. Add `--submit` to queue signed events using the existing `RUNTIME_URL` and `RUNTIME_WEBHOOK_SECRET` environment variables. Find each event's draft in the authenticated runtime report. No Worker redeploy is required for the importer. It does not query Vortex Sales or send messages.
