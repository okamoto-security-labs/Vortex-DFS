# Factory report

## Cycle 1 · 2026-12-03

Baseline commit `556833d8ff12b8f33cf92a1b0694e7b2f164a276`. The working tree started clean. No previous `FACTORY_REPORT.md` appeared in the checkout or Git history. Reviewed the engineering quality gates, runtime verification playbook, and CI workflows when selecting the task.

### Finding and correction

The scanner Pages proxy buffered the full request before checking its size, then counted UTF-16 code units. A local check against the baseline returned 200 and called mocked upstream fetch for a 4,098-byte UTF-8 body with a declared length of 1.

The proxy now enforces the 4,096-byte limit on the incoming stream. It rejects oversized declarations before reading and cancels the stream when a chunk would exceed the limit. Body read failures return 400 before forwarding. The diff review checked that accepted bodies retain the existing text decoding, request headers, upstream redirect handling, and response handling.

### Verified locally

- Node v24.22.3 passed `node tests/scans-proxy-regression.cjs`. Coverage includes an exact-limit body with a multibyte character split across chunks, an oversized declaration, an understated declaration, an oversized stream without a length header, stream cancellation, a body read failure, and zero upstream calls for rejected bodies.
- `node tests/prompt-triage-regression.cjs`, syntax checks for all three Pages Functions, scanner UI inline-script and required-content checks, and `git diff --check` passed.
- The existing CI scanner step now runs the regression suite. Node used synthetic requests and mocked upstream fetch. Cloudflare request buffering and hosted behavior remain unverified.

### Next cycle

`cargo test --manifest-path backend/Cargo.toml --offline` could not start because rustup had no installed toolchain or configured default. Resume the runtime failure-conformance and audit-gate checks when a local toolchain is available. Use another locally testable reliability task if the toolchain remains unavailable.

## Cycle 2 · 2026-12-03

Baseline commit `556833d8ff12b8f33cf92a1b0694e7b2f164a276` with the uncommitted Cycle 1 changes present. Reviewed the previous report, engineering quality gates, scanner proxy, and CI validation step.

### Finding and correction

The scanner proxy's decoder silently replaced malformed UTF-8 before forwarding it. With a synthetic body containing an invalid byte inside a JSON string, the new regression test reproduced a 200 response from the mocked upstream where the proxy should have returned 400. The proxy now decodes with fatal UTF-8 validation and returns 400 before any upstream call when decoding fails.

### Verified locally

- Node v24.22.3 passed both JavaScript regression suites. The new cases cover an invalid byte inside a JSON string, an incomplete multibyte sequence, zero forwarding calls for both rejected bodies, and successful forwarding of an intentionally encoded replacement character. The existing exact-limit test still passes with a valid multibyte character split across chunks.
- All three Pages Functions passed Node syntax checks. `git diff --check` passed. Diff review confirmed that the correction leaves the byte-limit check ahead of decoding and preserves the request headers and upstream fetch options for accepted bodies. The previous cycle's CI step already invokes the extended suite.
- These tests used synthetic requests and mocked upstream fetch. Cloudflare and backend behavior remain unverified.

### Next cycle

Rust and Cargo 1.100.1 are now available. Offline Cargo metadata passed. The full backend test command and the focused `runtime_failure_conformance` and `audit_failure_prevents_executor_invocation` checks stopped before compilation because the local crates.io index lacked `actix-web`. Resume those checks when the offline dependency cache is available.
