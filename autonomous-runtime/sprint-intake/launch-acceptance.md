# Sprint release acceptance

Synthetic staging only. Keep the older generic sandbox link out of the case-bound flow and never expose it in production. The checkout return page is not proof of payment; the private case recognizes only a verified Stripe event.

## Required staging evidence

1. Approve one synthetic deployment before generating the exact one-time USD 499 test Checkout Session; bind its ID to that case. Verify intake and report are unavailable before payment.
2. Complete the checkout with test card data. Correlate the exact Stripe account, Checkout Session, Payment Intent, signed event, and case status. Verify wrong case, wrong grant, and expiration are denied.
3. Submit only a synthetic reference. Verify the report is inaccessible until reviewer release, then retrieve exactly the reviewed version. Repeated reads must not alter the first-retrieval receipt. Server retrieval does not prove a person read the report or received an email.
4. Create a partial refund of 100 minor units on the exact sandbox charge, then verify Stripe delivery and hold. A partial refund can have `refunded=false`; `amount_refunded>0` is decisive. Try retrieval and mutating requests using the formerly valid access grant. Resend the same event; verify no state reopens. Repeat with a full refund on a separate case. Confirm an unrelated paid case stays accessible. A block does not recall previously downloaded bytes.
5. Exercise a refund delivered before checkout processing and delayed or duplicate events. Unsigned, wrong-account, or wrong-payment events must not open or block unrelated cases.

## Before a paid pilot

Approve scope, terms, refund policy, access and retention rules, reviewer, and rollback plan. Verify a company-authorized transactional sender and a controlled recipient. The payment notice may link to the portal origin only; it must not include a bearer credential. Verify inbox receipt separately from provider acceptance. Confirm the identity and secure handoff process for the initial or rotated buyer grant before activation. Never use a real client's materials in staging.

Email draft, not sent: *We received your US$499 payment for the AI Agent Security Sprint. Open the private portal and use the access details provided separately to share only the materials agreed for your deployment. Do not email credentials. We will post the reviewed report in the portal.*

Rollback starts by stopping new gated checkout issuance. Preserve the ledger and signed webhook ingestion; if necessary serve a hold-only portal while reconciling deliveries. Do not revert to code that can serve reports after a refund.
