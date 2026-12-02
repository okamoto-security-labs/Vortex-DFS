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

The repository's Cloudflare Worker suite includes the existing ingress, schema, and HMAC tests plus policy and caller decision tests for authorization, missing scope, failed evidence, unsupported operations, and fail-closed decisions. It was run from the branch with Node's test runner: 10 tests passed, 0 failed. The deployment script also passes `bash -n`. This checks code and script syntax; live authorization health is validated by the script only after Wrangler deploys from the authenticated account.


## Run a real authorization smoke test

With the same local shell variables already used by the sender and report commands (`RUNTIME_WEBHOOK_SECRET` and `RUNTIME_ADMIN_TOKEN`), run this after deployment:

```sh
cd ~/Vortex-DFS
git pull --ff-only origin codex/okamoto-autonomous-runtime-v1
cd autonomous-runtime/cloudflare-worker
bash smoke-vortex-e2e.sh
```

The script submits a new signed research event, waits for the scheduled Gemini plan, explicitly approves only the bounded read-only evidence summarizer, checks that the decision matches the Vortex policy ID and version, and confirms the runtime audit row. It prints no credential. It exits nonzero if planning, authorization, or audit verification fails. Do not paste secret values into chat; the JSON result and event ID are enough to share for diagnosis.
