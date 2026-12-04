# Sprint intake (staging only)

Receives a signed Stripe `checkout.session.completed` for the dedicated test Payment Link and creates one durable pending intake record per paid USD 499 checkout. The queue contains Stripe references, not name, email or card data. It does not send mail, grant SaaS access, run a security assessment, or claim delivery of the service.

Run `node --experimental-sqlite --test sprint-intake/*.test.mjs` from `autonomous-runtime`. On a separately approved test deployment, apply `schema.sql` only to the dedicated Sprint staging database and bind it as `SPRINT_INTAKE_DB`. Set `SPRINT_ENV=staging`, pin the company sandbox Payment Link as `SPRINT_PAYMENT_LINK`, and add the dedicated sandbox endpoint signing secret as `SPRINT_WEBHOOK_SECRET` through the secret store. Subscribe that endpoint to `checkout.session.completed` only. Do not point the existing subscription webhook or a live Stripe account at this test Worker.

Before any production proposal, complete the company sandbox Payment Link with a test card, confirm one pending intake row for the paid session, and resend the signed event to confirm no duplicate. Configure and verify a separate intake workflow for scope confirmation and customer communication, including how to reconcile refunds and retries. An intake record is not a customer-facing deliverable or verified revenue.
